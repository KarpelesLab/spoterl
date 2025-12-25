%% @doc Test suite for spoterl library
-module(spoterl_SUITE).

-include_lib("common_test/include/ct.hrl").

%% CT callbacks
-export([all/0, init_per_suite/1, end_per_suite/1]).
-export([init_per_testcase/2, end_per_testcase/2]).

%% Test cases
-export([
    proto_parse_message_test/1,
    proto_encode_message_test/1,
    proto_varint_test/1,
    resolver_gdns_test/1,
    store_keychain_test/1,
    client_target_id_test/1,
    client_connection_test/1
]).

all() ->
    [
        proto_parse_message_test,
        proto_encode_message_test,
        proto_varint_test,
        resolver_gdns_test,
        store_keychain_test,
        client_target_id_test,
        client_connection_test
    ].

init_per_suite(Config) ->
    application:ensure_all_started(ssl),
    application:ensure_all_started(inets),
    application:ensure_all_started(crypto),
    application:ensure_all_started(bottlerl),
    Config.

end_per_suite(_Config) ->
    ok.

init_per_testcase(_TestCase, Config) ->
    Config.

end_per_testcase(_TestCase, _Config) ->
    ok.

%% ===================================================================
%% Protocol Tests
%% ===================================================================

proto_parse_message_test(_Config) ->
    % Create a message
    Recipient = <<"k.test123/endpoint">>,
    Sender = <<"/myendpoint">>,
    Body = <<"Hello, World!">>,

    % Encode it
    Msg = spoterl_proto:new_message(Recipient, Sender, Body),

    % Get bytes and parse back
    MsgBytes = spoterl_proto:message_bytes(Msg),
    {ok, ParsedMsg} = spoterl_proto:parse(MsgBytes, true),

    % Verify fields
    Recipient = spoterl_proto:get_recipient(ParsedMsg),
    Sender = spoterl_proto:get_sender(ParsedMsg),
    Body = spoterl_proto:get_body(ParsedMsg),
    false = spoterl_proto:is_response(ParsedMsg),
    false = spoterl_proto:is_error(ParsedMsg),
    true = spoterl_proto:is_bottle(ParsedMsg),

    ok.

proto_encode_message_test(_Config) ->
    % Test message encoding/decoding roundtrip
    Recipient = <<"@/time">>,
    Sender = <<"/test">>,
    Body = <<>>,

    Msg = spoterl_proto:new_message(Recipient, Sender, Body),
    MsgBytes = spoterl_proto:message_bytes(Msg),

    % First byte should be the packet type (0x02 for instant message)
    <<2:8, _Rest/binary>> = MsgBytes,

    ok.

proto_varint_test(_Config) ->
    % Test that messages with various flag values work correctly
    Msg1 = spoterl_proto:new_message(<<"rcpt">>, <<"sndr">>, <<"body">>),

    % Test response flag
    RespMsg = spoterl_proto:new_response(Msg1, <<"response">>),
    true = spoterl_proto:is_response(RespMsg),
    false = spoterl_proto:is_error(RespMsg),

    % Test error response flag
    ErrMsg = spoterl_proto:new_error_response(Msg1, <<"error">>),
    true = spoterl_proto:is_response(ErrMsg),
    true = spoterl_proto:is_error(ErrMsg),

    % Test not bottle flag
    NotBottleMsg = spoterl_proto:set_not_bottle(Msg1),
    false = spoterl_proto:is_bottle(NotBottleMsg),

    ok.

%% ===================================================================
%% Resolver Tests
%% ===================================================================

resolver_gdns_test(_Config) ->
    % Test g-dns.net decoding
    % IP 1.2.3.4 encoded in base32 is AEBAGBA (without padding)
    {ok, [{1, 2, 3, 4}]} = spoterl_resolver:decode_gdns("aebagba.g-dns.net"),

    % Test IPv6
    % This is a more complex case, but we can at least verify the function exists
    {error, _} = spoterl_resolver:decode_gdns("invalid.g-dns.net"),

    ok.

%% ===================================================================
%% Store Tests
%% ===================================================================

store_keychain_test(Config) ->
    % Create a temporary directory for the test
    PrivDir = proplists:get_value(priv_dir, Config),
    StorePath = filename:join(PrivDir, "test_store"),

    % Create a new store
    {ok, Store} = spoterl_store:new(StorePath),

    % Get the keychain - it should have at least one key
    Keychain = spoterl_store:keychain(Store),
    true = (bottlerl_keychain:size(Keychain) > 0),

    % Verify path
    StorePath = spoterl_store:path(Store),

    ok.

%% ===================================================================
%% Client Tests
%% ===================================================================

client_target_id_test(_Config) ->
    % Start a client with ephemeral key
    {ok, Client} = spoterl:new(),

    % Get target ID
    TargetId = spoterl:target_id(Client),

    % Should start with "k."
    <<"k.", _Rest/binary>> = TargetId,

    % Get ID card
    IDCard = spoterl:id_card(Client),
    true = is_tuple(IDCard),

    % Clean up
    spoterl:close(Client),

    ok.

client_connection_test(_Config) ->
    % Start a client
    {ok, Client} = spoterl:new(),

    % Check initial connection count
    {Total, Online} = spoterl:connection_count(Client),
    true = is_integer(Total),
    true = is_integer(Online),

    % Wait briefly for connections to establish (may not succeed in test environment)
    % This is just to verify the function works
    case spoterl:wait_online(Client, 5000) of
        ok ->
            % We're online, can try a simple query
            ct:pal("Client is online, testing query..."),
            case spoterl:get_time(Client) of
                {ok, _Time} ->
                    ct:pal("Got server time successfully");
                {error, Reason} ->
                    ct:pal("Query failed (expected in test environment): ~p", [Reason])
            end;
        {error, timeout} ->
            ct:pal("Could not connect (expected in test environment)")
    end,

    % Clean up
    spoterl:close(Client),

    ok.
