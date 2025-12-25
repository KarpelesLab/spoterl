%% @doc Spot client library for Erlang
%% This module provides the main API for the Spot secure messaging protocol.
%%
%% == Quick Start ==
%% ```
%% % Start a new client with ephemeral key
%% {ok, Client} = spoterl:new(),
%%
%% % Wait for connection
%% ok = spoterl:wait_online(Client, 30000),
%%
%% % Send a query
%% {ok, Response} = spoterl:query(Client, <<"@/time">>, <<>>),
%%
%% % Get client ID for receiving messages
%% TargetId = spoterl:target_id(Client),
%%
%% % Stop the client
%% spoterl:close(Client).
%% '''
%%
%% == Using persistent keys ==
%% ```
%% % Create a disk store for persistent keys
%% {ok, Store} = spoterl_store:new(),
%% Keychain = spoterl_store:keychain(Store),
%%
%% % Start client with persistent keychain
%% {ok, Client} = spoterl:new([{keychain, Keychain}]).
%% '''
-module(spoterl).

%% Client lifecycle
-export([new/0, new/1, close/1]).

%% Messaging
-export([query/3, query/4, send_to/3, send_to/4]).

%% Identity
-export([target_id/1, id_card/1, get_id_card/2, get_id_card_for_recipient/2]).

%% Connection
-export([wait_online/2, connection_count/1]).

%% Handlers
-export([set_handler/3]).

%% Storage
-export([store_blob/3, fetch_blob/2]).

%% Utilities
-export([get_time/1, get_group_members/2]).

%% Types
-export_type([client/0, handler/0]).

-type client() :: pid().
-type handler() :: fun((spoterl_proto:message()) -> {ok, binary()} | {error, binary()} | ok).

%% ===================================================================
%% Client lifecycle
%% ===================================================================

%% @doc Create a new Spot client with default settings.
%% Generates an ephemeral ECDSA P-256 key for identity.
-spec new() -> {ok, client()} | {error, term()}.
new() ->
    new([]).

%% @doc Create a new Spot client with options.
%%
%% Options:
%% <ul>
%%   <li>`{keychain, bottlerl:keychain()}' - Use existing keychain for keys</li>
%%   <li>`{meta, map()}' - Metadata to include in ID card</li>
%%   <li>`{handlers, #{binary() => handler()}}' - Initial message handlers</li>
%% </ul>
-spec new(list()) -> {ok, client()} | {error, term()}.
new(Opts) ->
    % Ensure required applications are started
    ensure_started(),
    spoterl_client:start_link(Opts).

%% @doc Close the client and all its connections.
-spec close(client()) -> ok.
close(Client) ->
    spoterl_client:stop(Client).

%% ===================================================================
%% Messaging
%% ===================================================================

%% @doc Send a query and wait for response with default timeout (30s).
%% If target starts with "k." the message is encrypted for that recipient.
-spec query(client(), binary(), binary()) -> {ok, binary()} | {error, term()}.
query(Client, Target, Body) ->
    spoterl_client:query(Client, Target, Body).

%% @doc Send a query and wait for response with specified timeout.
-spec query(client(), binary(), binary(), timeout()) -> {ok, binary()} | {error, term()}.
query(Client, Target, Body, Timeout) ->
    spoterl_client:query(Client, Target, Body, Timeout).

%% @doc Send an encrypted message to target (fire-and-forget).
-spec send_to(client(), binary(), binary()) -> ok | {error, term()}.
send_to(Client, Target, Payload) ->
    spoterl_client:send_to(Client, Target, Payload).

%% @doc Send an encrypted message with custom sender endpoint.
-spec send_to(client(), binary(), binary(), binary()) -> ok | {error, term()}.
send_to(Client, Target, Payload, From) ->
    spoterl_client:send_to(Client, Target, Payload, From).

%% ===================================================================
%% Identity
%% ===================================================================

%% @doc Get the client's target ID (format: "k.<base64url hash>").
%% This ID can be shared with others to receive messages.
-spec target_id(client()) -> binary().
target_id(Client) ->
    spoterl_client:target_id(Client).

%% @doc Get the client's ID card.
-spec id_card(client()) -> bottlerl:idcard().
id_card(Client) ->
    spoterl_client:id_card(Client).

%% @doc Get an ID card by its hash.
%% Also subscribes to updates for this ID card.
-spec get_id_card(client(), binary()) -> {ok, bottlerl:idcard()} | {error, term()}.
get_id_card(Client, Hash) ->
    spoterl_client:get_id_card(Client, Hash).

%% @doc Get an ID card for a recipient address.
-spec get_id_card_for_recipient(client(), binary()) -> {ok, bottlerl:idcard()} | {error, term()}.
get_id_card_for_recipient(Client, Recipient) ->
    spoterl_client:get_id_card_for_recipient(Client, Recipient).

%% ===================================================================
%% Connection
%% ===================================================================

%% @doc Wait for the client to establish at least one online connection.
-spec wait_online(client(), timeout()) -> ok | {error, timeout}.
wait_online(Client, Timeout) ->
    spoterl_client:wait_online(Client, Timeout).

%% @doc Get the current connection counts.
%% Returns {TotalConnections, OnlineConnections}.
-spec connection_count(client()) -> {non_neg_integer(), non_neg_integer()}.
connection_count(Client) ->
    spoterl_client:connection_count(Client).

%% ===================================================================
%% Handlers
%% ===================================================================

%% @doc Register a handler for an endpoint.
%% Pass `undefined' to remove the handler.
%%
%% Handler function receives a message and returns:
%% <ul>
%%   <li>`{ok, Binary}' - Send response back to sender</li>
%%   <li>`{error, Binary}' - Send error response back to sender</li>
%%   <li>`ok' - No response needed</li>
%% </ul>
-spec set_handler(client(), binary(), handler() | undefined) -> ok.
set_handler(Client, Endpoint, Handler) ->
    spoterl_client:set_handler(Client, Endpoint, Handler).

%% ===================================================================
%% Storage
%% ===================================================================

%% @doc Store an encrypted blob on the server.
%% Data is encrypted for the client's own key and can only be retrieved
%% by the same client. Maximum size is ~49KB.
%% Pass empty binary to delete.
-spec store_blob(client(), binary(), binary()) -> ok | {error, term()}.
store_blob(Client, Key, Value) ->
    spoterl_client:store_blob(Client, Key, Value).

%% @doc Fetch a previously stored blob.
-spec fetch_blob(client(), binary()) -> {ok, binary()} | {error, term()}.
fetch_blob(Client, Key) ->
    spoterl_client:fetch_blob(Client, Key).

%% ===================================================================
%% Utilities
%% ===================================================================

%% @doc Get the current server time.
-spec get_time(client()) -> {ok, erlang:timestamp()} | {error, term()}.
get_time(Client) ->
    spoterl_client:get_time(Client).

%% @doc Get members of a group.
-spec get_group_members(client(), binary()) -> {ok, [binary()]} | {error, term()}.
get_group_members(Client, GroupKey) ->
    spoterl_client:get_group_members(Client, GroupKey).

%% ===================================================================
%% Internal functions
%% ===================================================================

ensure_started() ->
    application:ensure_all_started(ssl),
    application:ensure_all_started(inets),
    application:ensure_all_started(gun),
    application:ensure_all_started(bottlerl),
    ok.
