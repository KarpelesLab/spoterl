%% @doc Custom DNS resolver for g-dns.net domains
%% This module intercepts lookups for g-dns.net domains and decodes
%% base32-encoded IP addresses directly, avoiding actual DNS queries.
-module(spoterl_resolver).

-export([lookup_host/1, decode_gdns/1]).

%% Base32 alphabet (RFC 4648)
-define(B32_ALPHABET, "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567").

%% @doc Resolve a hostname. For g-dns.net domains, decode the base32
%% encoded IP addresses directly. For other domains, use standard DNS.
-spec lookup_host(binary() | string()) -> {ok, [inet:ip_address()]} | {error, term()}.
lookup_host(Host) when is_binary(Host) ->
    lookup_host(binary_to_list(Host));
lookup_host(Host) ->
    LowerHost = string:lowercase(Host),
    case string:find(LowerHost, ".g-dns.net", trailing) of
        ".g-dns.net" ->
            decode_gdns(Host);
        _ ->
            % Fall back to regular DNS
            case inet:getaddrs(Host, inet) of
                {ok, Addrs} -> {ok, Addrs};
                {error, _} ->
                    case inet:getaddrs(Host, inet6) of
                        {ok, Addrs6} -> {ok, Addrs6};
                        Error -> Error
                    end
            end
    end.

%% @doc Decode a g-dns.net hostname into IP addresses.
%% Format: <base32-ipv4>.g-dns.net or <base32-ipv4>-<base32-ipv6>.g-dns.net
-spec decode_gdns(string()) -> {ok, [inet:ip_address()]} | {error, term()}.
decode_gdns(Host) ->
    LowerHost = string:lowercase(Host),
    % Remove .g-dns.net suffix
    Encoded = string:trim(LowerHost, trailing, ".g-dns.net"),
    % Split by hyphen (may have both IPv4 and IPv6)
    Parts = string:split(Encoded, "-", all),
    decode_parts(Parts, []).

decode_parts([], []) ->
    {error, no_addresses};
decode_parts([], Acc) ->
    {ok, lists:reverse(Acc)};
decode_parts([Part | Rest], Acc) when Part =/= "" ->
    case decode_base32_ip(Part) of
        {ok, IP} ->
            decode_parts(Rest, [IP | Acc]);
        {error, _} ->
            % If decoding fails, fall back to regular DNS
            {error, invalid_encoding}
    end;
decode_parts([_ | Rest], Acc) ->
    decode_parts(Rest, Acc).

%% @doc Decode a base32-encoded IP address.
%% 4 bytes = IPv4, 16 bytes = IPv6
-spec decode_base32_ip(string()) -> {ok, inet:ip_address()} | {error, term()}.
decode_base32_ip(Encoded) ->
    UpperEncoded = string:uppercase(Encoded),
    % Add padding if needed
    PaddedLen = ((length(UpperEncoded) + 7) div 8) * 8,
    Padding = lists:duplicate(PaddedLen - length(UpperEncoded), $=),
    Padded = UpperEncoded ++ Padding,
    case base32_decode(Padded) of
        {ok, Data} when byte_size(Data) =:= 4 ->
            <<A:8, B:8, C:8, D:8>> = Data,
            {ok, {A, B, C, D}};
        {ok, Data} when byte_size(Data) =:= 16 ->
            <<A:16, B:16, C:16, D:16, E:16, F:16, G:16, H:16>> = Data,
            {ok, {A, B, C, D, E, F, G, H}};
        {ok, _} ->
            {error, invalid_ip_length};
        Error ->
            Error
    end.

%% Simple base32 decoder (RFC 4648)
base32_decode(Str) ->
    try
        Bytes = base32_decode_bytes(Str, <<>>),
        {ok, Bytes}
    catch
        _:_ -> {error, invalid_base32}
    end.

base32_decode_bytes([], Acc) ->
    Acc;
base32_decode_bytes(Str, Acc) ->
    % Process 8 characters at a time (5 bytes output)
    {Chunk, Rest} = lists:split(min(8, length(Str)), Str),
    Bits = lists:foldl(
        fun($=, BAcc) -> BAcc;
           (C, BAcc) ->
            Val = base32_char_value(C),
            <<BAcc/bits, Val:5>>
        end, <<>>, Chunk),
    % Trim to byte boundary
    ByteLen = (bit_size(Bits) div 8) * 8,
    <<Bytes:ByteLen/bits, _/bits>> = Bits,
    base32_decode_bytes(Rest, <<Acc/binary, Bytes/binary>>).

base32_char_value(C) when C >= $A, C =< $Z ->
    C - $A;
base32_char_value(C) when C >= $2, C =< $7 ->
    C - $2 + 26;
base32_char_value(_) ->
    throw(invalid_char).
