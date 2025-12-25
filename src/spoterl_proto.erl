%% @doc Spot protocol parsing and encoding
%% This module implements the spot protocol for real-time messaging between
%% clients and servers.
-module(spoterl_proto).

%% Parsing and encoding
-export([parse/2, encode_message/1, encode_handshake_response/1, encode_handshake_response_no_id/1]).
-export([message_bytes/1]).

%% Record field accessors
-export([is_ready/1, get_nonce/1, get_groups/1, get_client_id/1]).
-export([get_message_id/1, get_flags/1, get_recipient/1, get_sender/1, get_body/1]).
-export([is_response/1, is_error/1, is_bottle/1]).

%% Constructor functions
-export([new_message/3, new_response/2, new_error_response/2, set_not_bottle/1]).

%% Message flag constants
-export([msg_flag_response/0, msg_flag_error/0, msg_flag_not_bottle/0]).

%% Packet type identifiers (lower 4 bits of first byte)
-define(PKT_PING_PONG, 16#0).
-define(PKT_HANDSHAKE, 16#1).
-define(PKT_INSTANT_MSG, 16#2).

%% Message flags
-define(MSG_FLAG_RESPONSE, 1).
-define(MSG_FLAG_ERROR, 2).
-define(MSG_FLAG_NOT_BOTTLE, 4).

%% Protocol version
-define(PROTO_VERSION, 0).

%% Record definitions
-record(handshake_request, {
    ready = false :: boolean(),
    server_code :: binary(),
    client_id :: binary(),
    nonce :: binary(),
    groups = [] :: [binary()]
}).

-record(handshake_response, {
    id :: binary(),
    key :: binary(),
    sig :: binary()
}).

-record(message, {
    message_id :: binary(),  % 16 bytes UUID
    flags = 0 :: non_neg_integer(),
    recipient :: binary(),
    sender :: binary(),
    body :: binary()
}).

-export_type([handshake_request/0, handshake_response/0, message/0]).

-type handshake_request() :: #handshake_request{}.
-type handshake_response() :: #handshake_response{}.
-type message() :: #message{}.

%% ===================================================================
%% Parsing functions
%% ===================================================================

%% @doc Parse a raw binary packet into the appropriate packet type.
%% IsClient indicates whether this is being parsed on the client side.
-spec parse(binary(), boolean()) -> {ok, handshake_request() | message() | ping} | {error, term()}.
parse(<<>>, _IsClient) ->
    {error, empty_buffer};
parse(<<TypeByte:8, Rest/binary>>, IsClient) ->
    Version = TypeByte bsr 4,
    PacketType = TypeByte band 16#0F,
    case Version of
        ?PROTO_VERSION ->
            parse_packet(PacketType, Rest, IsClient);
        _ ->
            {error, invalid_version}
    end.

parse_packet(?PKT_PING_PONG, Data, _IsClient) ->
    {ok, {ping, Data}};
parse_packet(?PKT_HANDSHAKE, Data, true) ->
    % Client receives handshake request
    parse_handshake_request(Data);
parse_packet(?PKT_INSTANT_MSG, Data, _IsClient) ->
    parse_message(Data);
parse_packet(_, _, _) ->
    {error, unknown_packet_type}.

%% Parse handshake request (CBOR encoded)
%% Note: We preserve the raw CBOR data because the signature is over the full request
parse_handshake_request(Data) ->
    case bottlerl_cbor:decode(Data) of
        {ok, Map} when is_map(Map) ->
            Groups = case maps:get(<<"grp">>, Map, []) of
                null -> [];
                G when is_list(G) -> G;
                _ -> []
            end,
            Req = #handshake_request{
                ready = maps:get(<<"rdy">>, Map, false),
                server_code = maps:get(<<"srv">>, Map, <<>>),
                client_id = maps:get(<<"cid">>, Map, <<>>),
                nonce = Data,  % Store full CBOR data as "nonce" for signing
                groups = Groups
            },
            {ok, {handshake_request, Req}};
        {error, Reason} ->
            {error, {cbor_decode_error, Reason}}
    end.

%% Parse instant message (binary format)
parse_message(Data) ->
    case Data of
        <<MessageId:16/binary, Rest/binary>> ->
            case decode_varint(Rest) of
                {Flags, Rest2} ->
                    case decode_string(Rest2) of
                        {Recipient, Rest3} ->
                            case decode_string(Rest3) of
                                {Sender, Body} ->
                                    Msg = #message{
                                        message_id = MessageId,
                                        flags = Flags,
                                        recipient = Recipient,
                                        sender = Sender,
                                        body = Body
                                    },
                                    {ok, Msg};
                                error ->
                                    {error, invalid_sender}
                            end;
                        error ->
                            {error, invalid_recipient}
                    end;
                error ->
                    {error, invalid_flags}
            end;
        _ ->
            {error, message_too_short}
    end.

%% ===================================================================
%% Encoding functions
%% ===================================================================

%% @doc Encode a handshake response to binary
%% Note: Map keys must be text strings (major type 3) to match Go/fxamacker encoding
-spec encode_handshake_response(map()) -> binary().
encode_handshake_response(#{id := Id, key := Key, sig := Sig}) ->
    CborData = <<
        16#A3,  % map(3)
        (encode_text_string(<<"id">>))/binary, (encode_cbor_value(Id))/binary,
        (encode_text_string(<<"key">>))/binary, (encode_byte_string(Key))/binary,
        (encode_text_string(<<"sig">>))/binary, (encode_byte_string(Sig))/binary
    >>,
    <<?PKT_HANDSHAKE:8, CborData/binary>>.

%% @doc Encode a handshake response without ID (sends id: null)
encode_handshake_response_no_id(#{key := Key, sig := Sig}) ->
    CborData = <<
        16#A3,  % map(3)
        (encode_text_string(<<"id">>))/binary, 16#F6,  % id: null
        (encode_text_string(<<"key">>))/binary, (encode_byte_string(Key))/binary,
        (encode_text_string(<<"sig">>))/binary, (encode_byte_string(Sig))/binary
    >>,
    <<?PKT_HANDSHAKE:8, CborData/binary>>.

%% Encode a text string (major type 3)
encode_text_string(Bin) when is_binary(Bin) ->
    Len = byte_size(Bin),
    <<(encode_cbor_header(3, Len))/binary, Bin/binary>>.

%% Encode a byte string (major type 2)
encode_byte_string(Bin) when is_binary(Bin) ->
    Len = byte_size(Bin),
    <<(encode_cbor_header(2, Len))/binary, Bin/binary>>.

%% Encode any CBOR value (for ID which can be null or bytes)
encode_cbor_value(null) -> <<16#F6>>;
encode_cbor_value(Bin) when is_binary(Bin) -> encode_byte_string(Bin).

%% Encode CBOR header with major type and length
encode_cbor_header(Major, Len) when Len < 24 ->
    <<(Major bsl 5 bor Len)>>;
encode_cbor_header(Major, Len) when Len < 256 ->
    <<(Major bsl 5 bor 24), Len:8>>;
encode_cbor_header(Major, Len) when Len < 65536 ->
    <<(Major bsl 5 bor 25), Len:16>>;
encode_cbor_header(Major, Len) ->
    <<(Major bsl 5 bor 26), Len:32>>.

%% @doc Encode a message to binary (without packet type prefix)
-spec encode_message(message()) -> binary().
encode_message(#message{message_id = MsgId, flags = Flags, recipient = Recipient, sender = Sender, body = Body}) ->
    FlagsEnc = encode_varint(Flags),
    RecipientEnc = encode_string(Recipient),
    SenderEnc = encode_string(Sender),
    <<MsgId/binary, FlagsEnc/binary, RecipientEnc/binary, SenderEnc/binary, Body/binary>>.

%% @doc Get message bytes with packet type prefix
-spec message_bytes(message()) -> binary().
message_bytes(Msg) ->
    MsgData = encode_message(Msg),
    <<?PKT_INSTANT_MSG:8, MsgData/binary>>.

%% Encode a variable-length integer (Go-style varint)
encode_varint(N) when N < 128 ->
    <<N:8>>;
encode_varint(N) ->
    encode_varint(N, <<>>).

encode_varint(0, Acc) ->
    Acc;
encode_varint(N, Acc) when N < 128 ->
    <<Acc/binary, N:8>>;
encode_varint(N, Acc) ->
    Byte = (N band 16#7F) bor 16#80,
    encode_varint(N bsr 7, <<Acc/binary, Byte:8>>).

%% Decode a variable-length integer
decode_varint(Bin) ->
    decode_varint(Bin, 0, 0).

decode_varint(<<>>, _Acc, _Shift) ->
    error;
decode_varint(<<Byte:8, Rest/binary>>, Acc, Shift) when Byte < 128 ->
    {Acc bor (Byte bsl Shift), Rest};
decode_varint(<<Byte:8, Rest/binary>>, Acc, Shift) ->
    NewAcc = Acc bor ((Byte band 16#7F) bsl Shift),
    decode_varint(Rest, NewAcc, Shift + 7).

%% Encode a length-prefixed string
encode_string(Str) when is_binary(Str) ->
    Len = byte_size(Str),
    LenEnc = encode_varint(Len),
    <<LenEnc/binary, Str/binary>>.

%% Decode a length-prefixed string
decode_string(Bin) ->
    case decode_varint(Bin) of
        {Len, Rest} when byte_size(Rest) >= Len ->
            <<Str:Len/binary, Remaining/binary>> = Rest,
            {Str, Remaining};
        _ ->
            error
    end.

%% ===================================================================
%% Record accessor functions
%% ===================================================================

-spec is_ready(handshake_request()) -> boolean().
is_ready(#handshake_request{ready = Ready}) -> Ready.

-spec get_nonce(handshake_request()) -> binary().
get_nonce(#handshake_request{nonce = Nonce}) -> Nonce.

-spec get_groups(handshake_request()) -> [binary()].
get_groups(#handshake_request{groups = Groups}) -> Groups.

-spec get_client_id(handshake_request()) -> binary().
get_client_id(#handshake_request{client_id = ClientId}) -> ClientId.

-spec get_message_id(message()) -> binary().
get_message_id(#message{message_id = MsgId}) -> MsgId.

-spec get_flags(message()) -> non_neg_integer().
get_flags(#message{flags = Flags}) -> Flags.

-spec get_recipient(message()) -> binary().
get_recipient(#message{recipient = Recipient}) -> Recipient.

-spec get_sender(message()) -> binary().
get_sender(#message{sender = Sender}) -> Sender.

-spec get_body(message()) -> binary().
get_body(#message{body = Body}) -> Body.

-spec is_response(message()) -> boolean().
is_response(#message{flags = Flags}) -> (Flags band ?MSG_FLAG_RESPONSE) =/= 0.

-spec is_error(message()) -> boolean().
is_error(#message{flags = Flags}) -> (Flags band ?MSG_FLAG_ERROR) =/= 0.

-spec is_bottle(message()) -> boolean().
is_bottle(#message{flags = Flags}) -> (Flags band ?MSG_FLAG_NOT_BOTTLE) =:= 0.

%% ===================================================================
%% Constructor functions
%% ===================================================================

-spec new_message(binary(), binary(), binary()) -> message().
new_message(Recipient, Sender, Body) ->
    MsgId = uuid:get_v4_urandom(),
    #message{
        message_id = MsgId,
        flags = 0,
        recipient = Recipient,
        sender = Sender,
        body = Body
    }.

-spec new_response(message(), binary()) -> message().
new_response(#message{message_id = MsgId, sender = Sender}, Body) ->
    #message{
        message_id = MsgId,
        flags = ?MSG_FLAG_RESPONSE,
        recipient = Sender,
        sender = <<"/noreply">>,
        body = Body
    }.

-spec new_error_response(message(), binary()) -> message().
new_error_response(#message{message_id = MsgId, sender = Sender}, ErrorMsg) ->
    #message{
        message_id = MsgId,
        flags = ?MSG_FLAG_RESPONSE bor ?MSG_FLAG_ERROR,
        recipient = Sender,
        sender = <<"/noreply">>,
        body = ErrorMsg
    }.

-spec set_not_bottle(message()) -> message().
set_not_bottle(Msg = #message{flags = Flags}) ->
    Msg#message{flags = Flags bor ?MSG_FLAG_NOT_BOTTLE}.

%% ===================================================================
%% Message flag constants
%% ===================================================================

msg_flag_response() -> ?MSG_FLAG_RESPONSE.
msg_flag_error() -> ?MSG_FLAG_ERROR.
msg_flag_not_bottle() -> ?MSG_FLAG_NOT_BOTTLE.
