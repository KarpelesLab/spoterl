%% @doc Main Spot client gen_server
%% Manages cryptographic identity, connection state, message handlers,
%% and provides high-level methods for secure communication.
-module(spoterl_client).
-behaviour(gen_server).

%% API
-export([start_link/0, start_link/1, stop/1]).
-export([query/3, query/4, send_to/3, send_to/4]).
-export([target_id/1, id_card/1, wait_online/2]).
-export([set_handler/3, get_id_card/2, get_id_card_for_recipient/2]).
-export([store_blob/3, fetch_blob/2, get_time/1, get_group_members/2]).
-export([connection_count/1]).

%% Internal API (called by spoterl_conn)
-export([conn_online/1, conn_offline/1, conn_removed/2]).
-export([handle_message/2, get_handshake_response/2, update_groups/2]).

%% gen_server callbacks
-export([init/1, handle_call/3, handle_cast/2, handle_info/2, terminate/2]).

-include_lib("public_key/include/public_key.hrl").
-include_lib("bottlerl/include/bottlerl.hrl").

-record(state, {
    signer :: term(),                           % Main signing key
    keychain :: bottlerl:keychain(),            % Keychain for crypto ops
    id_card :: bottlerl:idcard(),               % Client identity card
    id_bin :: binary(),                         % Signed binary ID card
    conns = #{} :: #{pid() => binary()},        % Connection pid -> host
    online_count = 0 :: non_neg_integer(),
    min_conn = 1 :: pos_integer(),
    msg_write_queue :: pid(),                   % Message writer process
    handlers = #{} :: #{binary() => function()}, % Endpoint -> handler
    in_queue = #{} :: #{binary() => pid()},     % MsgId -> waiting process
    id_cache = #{} :: #{binary() => {bottlerl:idcard(), erlang:timestamp()}},
    online_waiters = [] :: [pid()]              % Processes waiting for online
}).

-define(API_URL, "https://api.atonline.com/_special/rest/Spot:connect").
-define(ID_CACHE_MAX, 1024).

%% API

-spec start_link() -> {ok, pid()} | {error, term()}.
start_link() ->
    start_link([]).

-spec start_link(list()) -> {ok, pid()} | {error, term()}.
start_link(Opts) ->
    gen_server:start_link(?MODULE, Opts, []).

-spec stop(pid()) -> ok.
stop(Pid) ->
    gen_server:stop(Pid).

-spec query(pid(), binary(), binary()) -> {ok, binary()} | {error, term()}.
query(Pid, Target, Body) ->
    query(Pid, Target, Body, 30000).

-spec query(pid(), binary(), binary(), timeout()) -> {ok, binary()} | {error, term()}.
query(Pid, Target, Body, Timeout) ->
    gen_server:call(Pid, {query, Target, Body}, Timeout).

-spec send_to(pid(), binary(), binary()) -> ok | {error, term()}.
send_to(Pid, Target, Payload) ->
    send_to(Pid, Target, Payload, <<>>).

-spec send_to(pid(), binary(), binary(), binary()) -> ok | {error, term()}.
send_to(Pid, Target, Payload, From) ->
    gen_server:call(Pid, {send_to, Target, Payload, From}).

-spec target_id(pid()) -> binary().
target_id(Pid) ->
    gen_server:call(Pid, target_id).

-spec id_card(pid()) -> bottlerl:idcard().
id_card(Pid) ->
    gen_server:call(Pid, id_card).

-spec wait_online(pid(), timeout()) -> ok | {error, timeout}.
wait_online(Pid, Timeout) ->
    try
        gen_server:call(Pid, wait_online, Timeout)
    catch
        exit:{timeout, _} ->
            {error, timeout}
    end.

-spec set_handler(pid(), binary(), function() | undefined) -> ok.
set_handler(Pid, Endpoint, Handler) ->
    gen_server:cast(Pid, {set_handler, Endpoint, Handler}).

-spec get_id_card(pid(), binary()) -> {ok, bottlerl:idcard()} | {error, term()}.
get_id_card(Pid, Hash) ->
    gen_server:call(Pid, {get_id_card, Hash}, 30000).

-spec get_id_card_for_recipient(pid(), binary()) -> {ok, bottlerl:idcard()} | {error, term()}.
get_id_card_for_recipient(Pid, Recipient) ->
    gen_server:call(Pid, {get_id_card_for_recipient, Recipient}, 30000).

-spec store_blob(pid(), binary(), binary()) -> ok | {error, term()}.
store_blob(Pid, Key, Value) ->
    gen_server:call(Pid, {store_blob, Key, Value}, 60000).

-spec fetch_blob(pid(), binary()) -> {ok, binary()} | {error, term()}.
fetch_blob(Pid, Key) ->
    gen_server:call(Pid, {fetch_blob, Key}, 60000).

-spec get_time(pid()) -> {ok, erlang:timestamp()} | {error, term()}.
get_time(Pid) ->
    gen_server:call(Pid, get_time, 30000).

-spec get_group_members(pid(), binary()) -> {ok, [binary()]} | {error, term()}.
get_group_members(Pid, GroupKey) ->
    gen_server:call(Pid, {get_group_members, GroupKey}, 30000).

-spec connection_count(pid()) -> {non_neg_integer(), non_neg_integer()}.
connection_count(Pid) ->
    gen_server:call(Pid, connection_count).

%% Internal API

conn_online(Pid) ->
    gen_server:cast(Pid, conn_online).

conn_offline(Pid) ->
    gen_server:cast(Pid, conn_offline).

conn_removed(Pid, ConnPid) ->
    gen_server:cast(Pid, {conn_removed, ConnPid}).

handle_message(Pid, Msg) ->
    gen_server:cast(Pid, {message, Msg}).

get_handshake_response(Pid, Nonce) ->
    try
        gen_server:call(Pid, {handshake_response, Nonce}, 5000)
    catch
        exit:{timeout, _} ->
            {error, timeout};
        exit:{noproc, _} ->
            {error, client_stopped};
        exit:_ ->
            {error, client_error}
    end.

update_groups(Pid, Groups) ->
    gen_server:call(Pid, {update_groups, Groups}, 5000).

%% gen_server callbacks

init(Opts) ->
    process_flag(trap_exit, true),

    % Get or create keychain
    Keychain = proplists:get_value(keychain, Opts, bottlerl:new_keychain()),
    Meta = proplists:get_value(meta, Opts, #{}),
    Handlers = proplists:get_value(handlers, Opts, #{}),

    % Get or generate signer
    {Signer, Keychain2} = case bottlerl_keychain:first_signer(Keychain) of
        {error, empty} ->
            % Generate ephemeral key
            Key = public_key:generate_key({namedCurve, secp256r1}),
            {ok, KC2} = bottlerl:add_key(Keychain, Key),
            {Key, KC2};
        {ok, Key} ->
            {Key, Keychain}
    end,

    % Get public key from signer
    PubKey = bottlerl_crypto:private_key_to_public_key(Signer),

    % Create ID card
    {ok, IDCard0} = bottlerl:new_idcard(PubKey),
    % Only set meta fields if provided (don't create empty nested structure)
    IDCard1 = maps:fold(fun(K, V, Acc) ->
        bottlerl_idcard:set_meta(Acc, K, V)
    end, IDCard0, Meta),
    IDCard2 = bottlerl_idcard:add_keychain(IDCard1, Keychain2),

    % Sign the ID card to get the binary representation
    {ok, IDBin} = bottlerl_idcard:sign(IDCard2, Signer),

    % Start message writer process
    WriterPid = spawn_link(fun() -> message_writer_loop() end),

    State = #state{
        signer = Signer,
        keychain = Keychain2,
        id_card = IDCard2,
        id_bin = IDBin,
        msg_write_queue = WriterPid,
        handlers = Handlers
    },

    % Set default handlers
    State2 = set_default_handlers(State),

    % Start connection process
    self() ! start_connections,

    {ok, State2}.

handle_call({query, Target, Body}, From, State) ->
    Self = self(),
    spawn_link(fun() ->
        Result = do_query(Self, Target, Body, State),
        gen_server:reply(From, Result)
    end),
    {noreply, State};

handle_call({send_to, Target, Payload, From}, _From, State) ->
    Result = do_send_to(Target, Payload, From, State),
    {reply, Result, State};

handle_call(target_id, _From, State = #state{id_card = IDCard}) ->
    #idcard{self = Self} = IDCard,
    Hash = crypto:hash(sha256, Self),
    TargetId = <<"k.", (base64url_encode(Hash))/binary>>,
    {reply, TargetId, State};

handle_call(id_card, _From, State = #state{id_card = IDCard}) ->
    {reply, IDCard, State};

handle_call(wait_online, From, State = #state{online_count = Count, online_waiters = Waiters}) ->
    case Count > 0 of
        true ->
            {reply, ok, State};
        false ->
            {noreply, State#state{online_waiters = [From | Waiters]}}
    end;

handle_call({get_id_card, Hash}, From, State) ->
    Self = self(),
    spawn_link(fun() ->
        Result = do_get_id_card(Self, Hash, State),
        gen_server:reply(From, Result)
    end),
    {noreply, State};

handle_call({get_id_card_for_recipient, Recipient}, From, State) ->
    Self = self(),
    spawn_link(fun() ->
        Result = do_get_id_card_for_recipient(Self, Recipient, State),
        gen_server:reply(From, Result)
    end),
    {noreply, State};

handle_call({store_blob, Key, Value}, From, State) ->
    Self = self(),
    spawn_link(fun() ->
        Result = do_store_blob(Self, Key, Value, State),
        gen_server:reply(From, Result)
    end),
    {noreply, State};

handle_call({fetch_blob, Key}, From, State) ->
    Self = self(),
    spawn_link(fun() ->
        Result = do_fetch_blob(Self, Key, State),
        gen_server:reply(From, Result)
    end),
    {noreply, State};

handle_call(get_time, From, State) ->
    Self = self(),
    spawn_link(fun() ->
        Result = do_get_time(Self, State),
        gen_server:reply(From, Result)
    end),
    {noreply, State};

handle_call({get_group_members, GroupKey}, From, State) ->
    Self = self(),
    spawn_link(fun() ->
        Result = do_get_group_members(Self, GroupKey, State),
        gen_server:reply(From, Result)
    end),
    {noreply, State};

handle_call(connection_count, _From, State = #state{conns = Conns, online_count = Online}) ->
    {reply, {maps:size(Conns), Online}, State};

handle_call({handshake_response, Nonce}, _From, State = #state{signer = Signer, id_bin = IDBin}) ->
    PubKey = bottlerl_crypto:private_key_to_public_key(Signer),
    PubKeyDer = bottlerl_crypto:public_key_to_der(PubKey),
    error_logger:info_msg("Signing ~p bytes of nonce data~n", [byte_size(Nonce)]),
    error_logger:info_msg("PubKey DER: ~p bytes~n", [byte_size(PubKeyDer)]),
    error_logger:info_msg("ID binary: ~p bytes~n", [byte_size(IDBin)]),
    case bottlerl_crypto:sign(Nonce, Signer, sha256) of
        {ok, Signature} ->
            error_logger:info_msg("Signature: ~p bytes~n", [byte_size(Signature)]),
            Response = spoterl_proto:encode_handshake_response(#{
                id => IDBin,
                key => PubKeyDer,
                sig => Signature
            }),
            {reply, {ok, Response}, State};
        {error, Reason} ->
            {reply, {error, {sign_failed, Reason}}, State}
    end;

handle_call({update_groups, Groups}, _From, State = #state{id_card = IDCard, signer = Signer}) ->
    % Update groups in ID card and re-sign
    case bottlerl_idcard:update_groups(IDCard, Groups) of
        {ok, IDCard2} ->
            case bottlerl_idcard:sign(IDCard2, Signer) of
                {ok, IDBin} ->
                    {reply, ok, State#state{id_card = IDCard2, id_bin = IDBin}};
                {error, Reason} ->
                    {reply, {error, Reason}, State}
            end;
        {error, Reason} ->
            {reply, {error, Reason}, State}
    end;

handle_call({register_waiter, Endpoint, Pid}, _From, State = #state{in_queue = InQ}) ->
    {reply, ok, State#state{in_queue = InQ#{Endpoint => Pid}}};

handle_call(_Request, _From, State) ->
    {reply, {error, unknown_call}, State}.

handle_cast(conn_online, State = #state{online_count = Count, online_waiters = Waiters}) ->
    NewCount = Count + 1,
    % Notify waiters if transitioning from 0 to 1
    case Count of
        0 ->
            [gen_server:reply(W, ok) || W <- Waiters],
            {noreply, State#state{online_count = NewCount, online_waiters = []}};
        _ ->
            {noreply, State#state{online_count = NewCount}}
    end;

handle_cast(conn_offline, State = #state{online_count = Count}) ->
    NewCount = max(0, Count - 1),
    {noreply, State#state{online_count = NewCount}};

handle_cast({conn_removed, ConnPid}, State = #state{conns = Conns}) ->
    {noreply, State#state{conns = maps:remove(ConnPid, Conns)}};

handle_cast({set_handler, Endpoint, undefined}, State = #state{handlers = Handlers}) ->
    {noreply, State#state{handlers = maps:remove(Endpoint, Handlers)}};

handle_cast({set_handler, Endpoint, Handler}, State = #state{handlers = Handlers}) ->
    {noreply, State#state{handlers = maps:put(Endpoint, Handler, Handlers)}};

handle_cast({message, Msg}, State) ->
    NewState = handle_incoming_message(Msg, State),
    {noreply, NewState};

handle_cast({unregister_waiter, Endpoint}, State = #state{in_queue = InQ}) ->
    {noreply, State#state{in_queue = maps:remove(Endpoint, InQ)}};

handle_cast({hosts_fetched, {ok, Hosts, MinConn}}, State) ->
    Hosts2 = lists:sublist(Hosts, 10),
    self() ! {start_next_connection, Hosts2},
    {noreply, State#state{min_conn = MinConn}};

handle_cast({hosts_fetched, {error, _Reason}}, State) ->
    erlang:send_after(30000, self(), check_connections),
    {noreply, State};

handle_cast(_Msg, State) ->
    {noreply, State}.

handle_info(start_connections, State) ->
    NewState = start_connections(State),
    {noreply, NewState};

handle_info(check_connections, State = #state{conns = Conns, min_conn = MinConn}) ->
    case maps:size(Conns) < MinConn of
        true ->
            NewState = start_connections(State),
            {noreply, NewState};
        false ->
            {noreply, State}
    end;

handle_info({'EXIT', Pid, _Reason}, State = #state{msg_write_queue = WriterPid}) when Pid =:= WriterPid ->
    % Writer process died, restart it
    NewWriterPid = spawn_link(fun() -> message_writer_loop() end),
    {noreply, State#state{msg_write_queue = NewWriterPid}};

handle_info({'EXIT', Pid, _Reason}, State = #state{conns = Conns}) ->
    % Connection died
    NewConns = maps:remove(Pid, Conns),
    erlang:send_after(30000, self(), check_connections),
    {noreply, State#state{conns = NewConns}};

handle_info({start_next_connection, []}, State) ->
    {noreply, State};
handle_info({start_next_connection, [Host | Rest]}, State) ->
    NewState = start_one_connection(Host, State),
    % Schedule next connection with 2s delay (non-blocking)
    case Rest of
        [] -> ok;
        _ -> erlang:send_after(2000, self(), {start_next_connection, Rest})
    end,
    {noreply, NewState};

handle_info(_Info, State) ->
    {noreply, State}.

terminate(_Reason, #state{conns = Conns}) ->
    % Kill all connections immediately (don't wait for graceful shutdown)
    [exit(Pid, shutdown) || Pid <- maps:keys(Conns)],
    ok.

%% Internal functions

start_connections(State) ->
    % Fetch hosts asynchronously to avoid blocking the gen_server
    Self = self(),
    spawn_link(fun() ->
        Result = fetch_hosts(),
        gen_server:cast(Self, {hosts_fetched, Result})
    end),
    State.

start_one_connection(Host, State = #state{conns = Conns}) ->
    HostBin = if is_list(Host) -> list_to_binary(Host); true -> Host end,
    case lists:any(fun(H) -> H =:= HostBin end, maps:values(Conns)) of
        true ->
            % Already connected to this host
            State;
        false ->
            case spoterl_conn:start_link(self(), HostBin) of
                {ok, Pid} ->
                    NewConns = maps:put(Pid, HostBin, Conns),
                    State#state{conns = NewConns};
                {error, _} ->
                    State
            end
    end.

fetch_hosts() ->
    case httpc:request(get, {?API_URL, []}, [{timeout, 30000}], [{body_format, binary}]) of
        {ok, {{_, 200, _}, _, Body}} ->
            case jiffy:decode(Body, [return_maps]) of
                #{<<"result">> := <<"success">>, <<"data">> := Data} ->
                    Hosts = maps:get(<<"hosts">>, Data, []),
                    MinConn = maps:get(<<"min_conn">>, Data, 1),
                    {ok, Hosts, MinConn};
                _ ->
                    {error, invalid_response}
            end;
        {ok, {{_, Code, _}, _, _}} ->
            {error, {http_error, Code}};
        {error, Reason} ->
            {error, Reason}
    end.

handle_incoming_message(Msg, State = #state{handlers = Handlers, in_queue = InQ}) ->
    Recipient = spoterl_proto:get_recipient(Msg),

    % Extract endpoint from recipient
    Endpoint = extract_endpoint(Recipient),

    % Check if there's a waiting query for this message
    case maps:get(Endpoint, InQ, undefined) of
        undefined ->
            % Check for handler
            case maps:get(Endpoint, Handlers, undefined) of
                undefined ->
                    % No handler, drop message
                    State;
                Handler ->
                    run_handler(Msg, Handler, State),
                    State
            end;
        WaitingPid ->
            % Deliver to waiting process
            WaitingPid ! {response, Msg},
            State#state{in_queue = maps:remove(Endpoint, InQ)}
    end.

extract_endpoint(Recipient) ->
    case binary:split(Recipient, <<"/">>, [global]) of
        [_, Endpoint | _] -> Endpoint;
        _ -> Recipient
    end.

run_handler(Msg, Handler, State = #state{keychain = KC}) ->
    spawn(fun() ->
        try
            % Decrypt if needed
            IsBottle = spoterl_proto:is_bottle(Msg),
            Body = spoterl_proto:get_body(Msg),

            _DecryptedBody = case IsBottle of
                true ->
                    Opener = bottlerl:new_opener(KC),
                    case bottlerl:open_cbor(Opener, Body) of
                        {ok, Data, _Info} -> Data;
                        _ -> Body
                    end;
                false ->
                    Body
            end,

            % Run handler with original message (TODO: pass decrypted body)
            case Handler(Msg) of
                {ok, Response} when is_binary(Response) ->
                    send_response(Msg, Response, false, State);
                {error, ErrorMsg} when is_binary(ErrorMsg) ->
                    send_response(Msg, ErrorMsg, true, State);
                ok ->
                    ok;
                _ ->
                    ok
            end
        catch
            _:Reason ->
                ErrorBin = iolist_to_binary(io_lib:format("~p", [Reason])),
                send_response(Msg, <<"handler error: ", ErrorBin/binary>>, true, State)
        end
    end).

send_response(OrigMsg, ResponseBody, IsError, #state{conns = Conns}) ->
    case spoterl_proto:is_response(OrigMsg) of
        true ->
            % Don't respond to responses
            ok;
        false ->
            ResponseMsg = case IsError of
                true -> spoterl_proto:new_error_response(OrigMsg, ResponseBody);
                false -> spoterl_proto:new_response(OrigMsg, ResponseBody)
            end,

            MsgBytes = spoterl_proto:message_bytes(ResponseMsg),

            % Send via first available connection
            case maps:keys(Conns) of
                [ConnPid | _] ->
                    spoterl_conn:send(ConnPid, MsgBytes);
                [] ->
                    ok
            end
    end.

set_default_handlers(State) ->
    Handlers = #{
        <<"ping">> => fun(Msg) ->
            Body = spoterl_proto:get_body(Msg),
            TruncBody = case byte_size(Body) > 128 of
                true -> binary:part(Body, 0, 128);
                false -> Body
            end,
            {ok, TruncBody}
        end,
        <<"version">> => fun(_Msg) ->
            Version = iolist_to_binary([<<"spoterl, Erlang ">>, erlang:system_info(otp_release)]),
            {ok, Version}
        end,
        <<"finger">> => fun(_Msg) ->
            {ok, State#state.id_bin}
        end,
        <<"check_update">> => fun(_Msg) ->
            ok
        end,
        <<"idcard_update">> => fun(_Msg) ->
            % Process ID card update (handled by client)
            ok
        end
    },
    State#state{handlers = maps:merge(Handlers, State#state.handlers)}.

do_query(ClientPid, Target, Body, State = #state{conns = Conns}) ->
    % Generate message ID
    MsgIdStr = uuid:uuid_to_string(uuid:get_v4_urandom(), binary_standard),
    Endpoint = MsgIdStr,

    % Prepare message (encrypt if target starts with k.)
    case prepare_message(Target, Body, State) of
        {ok, PreparedBody, RID} ->
            do_query_send(ClientPid, Target, PreparedBody, RID, Endpoint, false, State, Conns);
        {ok, PreparedBody, RID, not_bottle} ->
            do_query_send(ClientPid, Target, PreparedBody, RID, Endpoint, true, State, Conns);
        Error ->
            Error
    end.

do_query_send(ClientPid, Target, PreparedBody, RID, Endpoint, NotBottle, State, Conns) ->
    Msg0 = spoterl_proto:new_message(Target, <<"/", Endpoint/binary>>, PreparedBody),
    Msg = case NotBottle of
        true -> spoterl_proto:set_not_bottle(Msg0);
        false -> Msg0
    end,
    MsgBytes = spoterl_proto:message_bytes(Msg),

    % Send via first available connection
    case maps:keys(Conns) of
        [ConnPid | _] ->
            % Register ourselves to receive the response
            gen_server:call(ClientPid, {register_waiter, Endpoint, self()}),
            spoterl_conn:send(ConnPid, MsgBytes),
            % Wait for response
            Result = receive
                {response, RespMsg} ->
                    decode_response(RespMsg, RID, State)
            after 30000 ->
                {error, timeout}
            end,
            % Unregister
            gen_server:cast(ClientPid, {unregister_waiter, Endpoint}),
            Result;
        [] ->
            {error, not_connected}
    end.

prepare_message(<<"k.", _/binary>> = Target, Body, #state{signer = Signer}) ->
    % Need to encrypt
    case do_get_id_card_for_recipient_internal(Target) of
        {ok, RID} ->
            Bottle = bottlerl:new(Body),
            case bottlerl:encrypt(Bottle, [RID]) of
                {ok, Encrypted} ->
                    Bottled = bottlerl:bottle_up(Encrypted),
                    case bottlerl:sign(Bottled, Signer) of
                        {ok, Signed} ->
                            case bottlerl:to_cbor(Signed) of
                                {ok, CborData} ->
                                    {ok, CborData, RID};
                                Error ->
                                    Error
                            end;
                        Error ->
                            Error
                    end;
                Error ->
                    Error
            end;
        Error ->
            Error
    end;
prepare_message(<<"@", _/binary>>, Body, _State) ->
    % Server endpoints - send raw body without bottle wrapping
    {ok, Body, undefined, not_bottle};
prepare_message(_Target, Body, #state{signer = Signer}) ->
    % Sign only
    Bottle = bottlerl:new(Body),
    case bottlerl:sign(Bottle, Signer) of
        {ok, Signed} ->
            case bottlerl:to_cbor(Signed) of
                {ok, CborData} ->
                    {ok, CborData, undefined};
                Error ->
                    Error
            end;
        Error ->
            Error
    end.

decode_response(RespMsg, RID, #state{keychain = KC}) ->
    case spoterl_proto:is_error(RespMsg) of
        true ->
            {error, spoterl_proto:get_body(RespMsg)};
        false ->
            Body = spoterl_proto:get_body(RespMsg),
            case spoterl_proto:is_bottle(RespMsg) of
                true ->
                    Opener = bottlerl:new_opener(KC),
                    case bottlerl:open_cbor(Opener, Body) of
                        {ok, Data, _Info} ->
                            {ok, Data};
                        Error ->
                            Error
                    end;
                false ->
                    case RID of
                        undefined -> {ok, Body};
                        _ -> {error, unencrypted_response}
                    end
            end
    end.

do_send_to(Target, Payload, From, State = #state{conns = Conns}) ->
    case prepare_message(Target, Payload, State) of
        {ok, PreparedBody, _RID} ->
            MsgId = uuid:get_v4_urandom(),
            FromAddr = case From of
                <<>> -> <<"/", (uuid:uuid_to_string(MsgId, binary_standard))/binary>>;
                _ -> From
            end,
            Msg = spoterl_proto:new_message(Target, FromAddr, PreparedBody),
            MsgBytes = spoterl_proto:message_bytes(Msg),
            case maps:keys(Conns) of
                [ConnPid | _] ->
                    spoterl_conn:send(ConnPid, MsgBytes),
                    ok;
                [] ->
                    {error, not_connected}
            end;
        Error ->
            Error
    end.

do_get_id_card(ClientPid, Hash, State) ->
    % Check cache first
    case get_cached_id_card(Hash, State) of
        {ok, IDCard} ->
            {ok, IDCard};
        not_found ->
            % Query server
            case do_query(ClientPid, <<"@/idcard_find">>, Hash, State) of
                {ok, IDBin} ->
                    case bottlerl_idcard:from_binary(IDBin) of
                        {ok, IDCard} ->
                            % Cache it
                            cache_id_card(Hash, IDCard, State),
                            {ok, IDCard};
                        Error ->
                            Error
                    end;
                Error ->
                    Error
            end
    end.

do_get_id_card_for_recipient(ClientPid, Recipient, State) ->
    case parse_recipient(Recipient) of
        {ok, Hash} ->
            do_get_id_card(ClientPid, Hash, State);
        Error ->
            Error
    end.

do_get_id_card_for_recipient_internal(_Recipient) ->
    % This would need to use the client state properly
    % For now, return an error to be implemented
    {error, not_implemented}.

parse_recipient(Recipient) ->
    % Format: k.<base64url hash>/<endpoint> or k.<base64url hash>
    case binary:split(Recipient, <<"/">>) of
        [KeyPart | _] ->
            case binary:split(KeyPart, <<".">>) of
                [<<"k">>, HashB64 | _] ->
                    case base64url_decode(HashB64) of
                        {ok, Hash} -> {ok, Hash};
                        error -> {error, invalid_hash}
                    end;
                _ ->
                    {error, invalid_recipient}
            end;
        _ ->
            {error, invalid_recipient}
    end.

get_cached_id_card(Hash, #state{id_cache = Cache}) ->
    case maps:get(Hash, Cache, undefined) of
        undefined -> not_found;
        {IDCard, _Timestamp} -> {ok, IDCard}
    end.

cache_id_card(Hash, IDCard, State = #state{id_cache = Cache}) ->
    % Simple implementation - would need to clean cache when full
    NewCache = maps:put(Hash, {IDCard, erlang:timestamp()}, Cache),
    State#state{id_cache = NewCache}.

do_store_blob(ClientPid, Key, <<>>, State) ->
    % Delete blob
    do_query(ClientPid, <<"@/store_blob">>, <<Key/binary, 0>>, State);
do_store_blob(ClientPid, Key, Value, State = #state{id_card = IDCard, signer = Signer}) ->
    Bottle = bottlerl:new(Value),
    case bottlerl:encrypt(Bottle, [IDCard]) of
        {ok, Encrypted} ->
            Bottled = bottlerl:bottle_up(Encrypted),
            case bottlerl:sign(Bottled, Signer) of
                {ok, Signed} ->
                    case bottlerl:to_cbor(Signed) of
                        {ok, CborData} ->
                            do_query(ClientPid, <<"@/store_blob">>, <<Key/binary, 0, CborData/binary>>, State);
                        Error ->
                            Error
                    end;
                Error ->
                    Error
            end;
        Error ->
            Error
    end.

do_fetch_blob(ClientPid, Key, State = #state{keychain = KC, id_card = IDCard}) ->
    case do_query(ClientPid, <<"@/fetch_blob">>, Key, State) of
        {ok, Buf} ->
            Opener = bottlerl:new_opener(KC),
            case bottlerl:open_cbor(Opener, Buf) of
                {ok, Data, Info} ->
                    case bottlerl:signed_by(Info, IDCard) of
                        true ->
                            case Info of
                                #{decryption := D} when D > 0 -> {ok, Data};
                                _ -> {error, not_encrypted}
                            end;
                        false ->
                            {error, not_signed_by_us}
                    end;
                Error ->
                    Error
            end;
        Error ->
            Error
    end.

do_get_time(ClientPid, State) ->
    case do_query(ClientPid, <<"@/time">>, <<>>, State) of
        {ok, Res} when byte_size(Res) >= 12 ->
            <<Secs:64/big, Nsecs:32/big, _/binary>> = Res,
            {ok, {Secs div 1000000, Secs rem 1000000, Nsecs div 1000}};
        {ok, _} ->
            {error, invalid_response};
        Error ->
            Error
    end.

do_get_group_members(ClientPid, GroupKey, State) ->
    case do_query(ClientPid, <<"@/group_list">>, GroupKey, State) of
        {ok, Buf} ->
            Members = parse_group_members(Buf, []),
            {ok, Members};
        Error ->
            Error
    end.

parse_group_members(<<Hash:32/binary, Rest/binary>>, Acc) ->
    Member = <<"k.", (base64url_encode(Hash))/binary>>,
    parse_group_members(Rest, [Member | Acc]);
parse_group_members(_, Acc) ->
    lists:reverse(Acc).

message_writer_loop() ->
    receive
        {send, ConnPid, Data} ->
            spoterl_conn:send(ConnPid, Data),
            message_writer_loop();
        stop ->
            ok
    end.

%% Base64url encoding/decoding helpers

base64url_encode(Data) ->
    B64 = base64:encode(Data),
    << <<(b64_to_b64url(C))>> || <<C>> <= B64, C =/= $= >>.

base64url_decode(Data) ->
    % Add padding if needed
    Len = byte_size(Data),
    PaddingLen = (4 - (Len rem 4)) rem 4,
    Padded = <<Data/binary, (binary:copy(<<"=">>, PaddingLen))/binary>>,
    % Convert from URL-safe
    Standard = << <<(b64url_to_b64(C))>> || <<C>> <= Padded >>,
    try
        {ok, base64:decode(Standard)}
    catch
        _:_ -> error
    end.

b64_to_b64url($+) -> $-;
b64_to_b64url($/) -> $_;
b64_to_b64url(C) -> C.

b64url_to_b64($-) -> $+;
b64url_to_b64($_) -> $/;
b64url_to_b64(C) -> C.
