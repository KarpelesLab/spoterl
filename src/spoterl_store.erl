%% @doc Disk-based key storage for Spot clients
%% Keys are stored in PEM-encoded format as id_<key_type>.key files.
-module(spoterl_store).

-include_lib("public_key/include/public_key.hrl").

-export([new/0, new/1]).
-export([keychain/1, path/1, add_key/2]).

-record(store, {
    path :: string(),
    keychain :: bottlerl:keychain()
}).

-opaque store() :: #store{}.
-export_type([store/0]).

%% @doc Create a new disk store using default config directory
-spec new() -> {ok, store()} | {error, term()}.
new() ->
    case get_default_path() of
        {ok, Path} -> new(Path);
        Error -> Error
    end.

%% @doc Create a new disk store at the specified path
-spec new(string()) -> {ok, store()} | {error, term()}.
new(Path) ->
    case filelib:ensure_dir(filename:join(Path, "dummy")) of
        ok ->
            Keychain = bottlerl:new_keychain(),
            Store = #store{path = Path, keychain = Keychain},
            case load_keys(Store) of
                {ok, Store2} ->
                    case keychain_empty(Store2) of
                        true ->
                            % Generate initial key if none exists
                            case generate_key(Store2) of
                                {ok, Store3} -> {ok, Store3};
                                Error -> Error
                            end;
                        false ->
                            {ok, Store2}
                    end;
                Error ->
                    Error
            end;
        {error, Reason} ->
            {error, {failed_to_create_dir, Reason}}
    end.

%% @doc Get the keychain from the store
-spec keychain(store()) -> bottlerl:keychain().
keychain(#store{keychain = KC}) ->
    KC.

%% @doc Get the path of the store
-spec path(store()) -> string().
path(#store{path = P}) ->
    P.

%% @doc Add a key to the store and save it to disk
-spec add_key(store(), term()) -> {ok, store()} | {error, term()}.
add_key(Store = #store{keychain = KC, path = Path}, Key) ->
    case bottlerl:add_key(KC, Key) of
        {ok, NewKC} ->
            KeyType = key_type(Key),
            case save_key(Path, Key, KeyType) of
                ok ->
                    {ok, Store#store{keychain = NewKC}};
                Error ->
                    Error
            end;
        Error ->
            Error
    end.

%% Internal functions

get_default_path() ->
    case os:getenv("HOME") of
        false ->
            {error, no_home_dir};
        Home ->
            ConfigDir = case os:type() of
                {unix, darwin} ->
                    filename:join([Home, "Library", "Application Support", "spot"]);
                {unix, _} ->
                    case os:getenv("XDG_CONFIG_HOME") of
                        false ->
                            filename:join([Home, ".config", "spot"]);
                        XdgConfig ->
                            filename:join([XdgConfig, "spot"])
                    end;
                {win32, _} ->
                    case os:getenv("APPDATA") of
                        false ->
                            filename:join([Home, "spot"]);
                        AppData ->
                            filename:join([AppData, "spot"])
                    end
            end,
            {ok, ConfigDir}
    end.

load_keys(Store = #store{path = Path}) ->
    case file:list_dir(Path) of
        {ok, Files} ->
            KeyFiles = [F || F <- Files,
                             lists:prefix("id_", F),
                             lists:suffix(".key", F)],
            load_key_files(Store, KeyFiles);
        {error, enoent} ->
            {ok, Store};
        {error, Reason} ->
            {error, {failed_to_list_dir, Reason}}
    end.

load_key_files(Store, []) ->
    {ok, Store};
load_key_files(Store = #store{path = Path, keychain = KC}, [File | Rest]) ->
    FilePath = filename:join(Path, File),
    case load_key_file(FilePath) of
        {ok, Key} ->
            case bottlerl:add_key(KC, Key) of
                {ok, NewKC} ->
                    load_key_files(Store#store{keychain = NewKC}, Rest);
                {error, _} ->
                    % Skip keys that fail to add
                    load_key_files(Store, Rest)
            end;
        {error, _} ->
            % Skip files that fail to load
            load_key_files(Store, Rest)
    end.

load_key_file(FilePath) ->
    case file:read_file(FilePath) of
        {ok, PemData} ->
            case public_key:pem_decode(PemData) of
                [PemEntry | _] ->
                    try
                        Key = public_key:pem_entry_decode(PemEntry),
                        {ok, Key}
                    catch
                        _:_ -> {error, decode_failed}
                    end;
                [] ->
                    {error, no_pem_entries}
            end;
        Error ->
            Error
    end.

generate_key(Store = #store{path = Path, keychain = KC}) ->
    % Generate ECDSA P-256 key
    PrivateKey = public_key:generate_key({namedCurve, secp256r1}),
    case save_key(Path, PrivateKey, "ecdsa") of
        ok ->
            case bottlerl:add_key(KC, PrivateKey) of
                {ok, NewKC} ->
                    {ok, Store#store{keychain = NewKC}};
                Error ->
                    Error
            end;
        Error ->
            Error
    end.

save_key(Path, Key, KeyType) ->
    % Encode to PEM format
    case encode_private_key_pem(Key) of
        {ok, PemData} ->
            Filename = find_unique_filename(Path, KeyType),
            FilePath = filename:join(Path, Filename),
            file:write_file(FilePath, PemData);
        Error ->
            Error
    end.

encode_private_key_pem(#'ECPrivateKey'{} = Key) ->
    Der = public_key:der_encode('ECPrivateKey', Key),
    PemEntry = {'ECPrivateKey', Der, not_encrypted},
    PemData = public_key:pem_encode([PemEntry]),
    {ok, PemData};
encode_private_key_pem(#'RSAPrivateKey'{} = Key) ->
    Der = public_key:der_encode('RSAPrivateKey', Key),
    PemEntry = {'RSAPrivateKey', Der, not_encrypted},
    PemData = public_key:pem_encode([PemEntry]),
    {ok, PemData};
encode_private_key_pem(_) ->
    {error, unsupported_key_type}.

find_unique_filename(Path, KeyType) ->
    Base = "id_" ++ KeyType ++ ".key",
    case filelib:is_file(filename:join(Path, Base)) of
        false ->
            Base;
        true ->
            find_unique_filename(Path, KeyType, 1)
    end.

find_unique_filename(Path, KeyType, N) ->
    Filename = "id_" ++ KeyType ++ "_" ++ integer_to_list(N) ++ ".key",
    case filelib:is_file(filename:join(Path, Filename)) of
        false ->
            Filename;
        true ->
            find_unique_filename(Path, KeyType, N + 1)
    end.

key_type(#'ECPrivateKey'{}) -> "ecdsa";
key_type(#'RSAPrivateKey'{}) -> "rsa";
key_type(_) -> "unknown".

keychain_empty(#store{keychain = KC}) ->
    bottlerl_keychain:size(KC) =:= 0.
