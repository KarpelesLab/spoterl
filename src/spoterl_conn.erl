%% @doc WebSocket connection handler for Spot servers
%% This gen_server manages a single WebSocket connection to a Spot server,
%% handling handshake, message routing, and reconnection.
-module(spoterl_conn).
-behaviour(gen_server).

%% API
-export([start_link/2, send/2, stop/1]).

%% gen_server callbacks
-export([init/1, handle_call/3, handle_cast/2, handle_info/2, terminate/2]).

-include_lib("public_key/include/public_key.hrl").

-record(state, {
    host :: binary(),
    client :: pid(),
    conn_pid :: pid() | undefined,
    stream_ref :: reference() | undefined,
    online = false :: boolean(),
    fail_count = 0 :: non_neg_integer(),
    reconnect_timer :: reference() | undefined
}).

-define(MAX_FAILURES, 10).
-define(RECONNECT_DELAY, 2000).
-define(HANDSHAKE_TIMEOUT, 300000).  % 5 minutes

%% API

-spec start_link(pid(), binary()) -> {ok, pid()} | {error, term()}.
start_link(ClientPid, Host) ->
    gen_server:start_link(?MODULE, {ClientPid, Host}, []).

-spec send(pid(), binary()) -> ok.
send(Pid, Data) ->
    gen_server:cast(Pid, {send, Data}).

-spec stop(pid()) -> ok.
stop(Pid) ->
    gen_server:stop(Pid).

%% gen_server callbacks

init({ClientPid, Host}) ->
    process_flag(trap_exit, true),
    State = #state{host = Host, client = ClientPid},
    self() ! connect,
    {ok, State}.

handle_call(_Request, _From, State) ->
    {reply, {error, unknown_call}, State}.

handle_cast({send, Data}, State = #state{conn_pid = ConnPid, stream_ref = StreamRef}) when ConnPid =/= undefined ->
    gun:ws_send(ConnPid, StreamRef, {binary, Data}),
    {noreply, State};
handle_cast({send, _Data}, State) ->
    % Not connected, drop the message
    {noreply, State};
handle_cast(_Msg, State) ->
    {noreply, State}.

handle_info(connect, State) ->
    NewState = do_connect(State),
    {noreply, NewState};

handle_info({gun_up, ConnPid, http}, State = #state{conn_pid = ConnPid}) ->
    % HTTP connection established, upgrade to WebSocket
    StreamRef = gun:ws_upgrade(ConnPid, <<"/_websocket">>, []),
    {noreply, State#state{stream_ref = StreamRef}};

handle_info({gun_upgrade, ConnPid, StreamRef, [<<"websocket">>], _Headers},
            State = #state{conn_pid = ConnPid, stream_ref = StreamRef}) ->
    % WebSocket upgrade complete, wait for handshake
    {noreply, State};

handle_info({gun_ws, ConnPid, StreamRef, {binary, Data}},
            State = #state{conn_pid = ConnPid, stream_ref = StreamRef}) ->
    NewState = handle_ws_data(Data, State),
    {noreply, NewState};

handle_info({gun_ws, ConnPid, StreamRef, {close, _Code, _Reason}},
            State = #state{conn_pid = ConnPid, stream_ref = StreamRef}) ->
    handle_disconnect(State);

handle_info({gun_down, ConnPid, _, _, _}, State = #state{conn_pid = ConnPid}) ->
    handle_disconnect(State);

handle_info({gun_error, ConnPid, _, _Reason}, State = #state{conn_pid = ConnPid}) ->
    handle_disconnect(State);

handle_info({'DOWN', _, process, ConnPid, _}, State = #state{conn_pid = ConnPid}) ->
    handle_disconnect(State);

handle_info({'EXIT', ConnPid, _}, State = #state{conn_pid = ConnPid}) ->
    handle_disconnect(State);

handle_info(_Info, State) ->
    {noreply, State}.

terminate(_Reason, #state{conn_pid = ConnPid, online = Online, client = ClientPid}) ->
    case ConnPid of
        undefined -> ok;
        _ -> gun:close(ConnPid)
    end,
    case Online of
        true -> spoterl_client:conn_offline(ClientPid);
        false -> ok
    end,
    ok.

%% Internal functions

do_connect(State = #state{fail_count = FailCount}) when FailCount >= ?MAX_FAILURES ->
    % Too many failures, stop trying
    spoterl_client:conn_removed(State#state.client, self()),
    State;
do_connect(State = #state{host = Host}) ->
    % Resolve host using g-dns.net resolver
    HostStr = binary_to_list(Host),
    case spoterl_resolver:lookup_host(HostStr) of
        {ok, [IP | _]} ->
            % Connect using gun
            Opts = #{
                transport => tls,
                tls_opts => [{verify, verify_peer},
                             {cacerts, public_key:cacerts_get()},
                             {server_name_indication, HostStr}],
                protocols => [http]
            },
            Port = 443,
            case gun:open(IP, Port, Opts) of
                {ok, ConnPid} ->
                    monitor(process, ConnPid),
                    State#state{conn_pid = ConnPid, fail_count = 0};
                {error, _Reason} ->
                    schedule_reconnect(State#state{fail_count = State#state.fail_count + 1})
            end;
        {error, _Reason} ->
            schedule_reconnect(State#state{fail_count = State#state.fail_count + 1})
    end.

handle_disconnect(State = #state{online = WasOnline, client = ClientPid, conn_pid = ConnPid}) ->
    case ConnPid of
        undefined -> ok;
        _ ->
            catch gun:close(ConnPid)
    end,
    case WasOnline of
        true -> spoterl_client:conn_offline(ClientPid);
        false -> ok
    end,
    NewState = State#state{conn_pid = undefined, stream_ref = undefined, online = false},
    {noreply, schedule_reconnect(NewState)}.

schedule_reconnect(State = #state{fail_count = FailCount}) when FailCount >= ?MAX_FAILURES ->
    spoterl_client:conn_removed(State#state.client, self()),
    State;
schedule_reconnect(State) ->
    Timer = erlang:send_after(?RECONNECT_DELAY, self(), connect),
    State#state{reconnect_timer = Timer}.

handle_ws_data(Data, State) ->
    case spoterl_proto:parse(Data, true) of
        {ok, {handshake_request, Req}} ->
            error_logger:info_msg("Received handshake request, ready=~p~n", [spoterl_proto:is_ready(Req)]),
            handle_handshake(Req, State);
        {ok, Msg} when element(1, Msg) =:= message ->
            handle_message(Msg, State);
        {ok, {ping, PingData}} ->
            % Respond to ping
            send_raw(State, <<0:8, PingData/binary>>),
            State;
        {error, Reason} ->
            error_logger:warning_msg("Failed to parse ws data: ~p~n", [Reason]),
            State
    end.

handle_handshake(Req, State = #state{client = ClientPid}) ->
    case spoterl_proto:is_ready(Req) of
        true ->
            % Handshake complete, we're online
            error_logger:info_msg("Handshake complete, going online~n"),
            _ClientId = spoterl_proto:get_client_id(Req),
            spoterl_client:conn_online(ClientPid),
            State#state{online = true};
        false ->
            % Need to respond to handshake
            Groups = spoterl_proto:get_groups(Req),
            case Groups of
                [] -> ok;
                _ -> spoterl_client:update_groups(ClientPid, Groups)
            end,
            Nonce = spoterl_proto:get_nonce(Req),
            error_logger:info_msg("Requesting handshake response for nonce~n"),
            case spoterl_client:get_handshake_response(ClientPid, Nonce) of
                {ok, Response} ->
                    error_logger:info_msg("Sending handshake response (~p bytes): ~p~n", [byte_size(Response), Response]),
                    send_raw(State, Response),
                    State;
                {error, Reason} ->
                    error_logger:error_msg("Failed to get handshake response: ~p~n", [Reason]),
                    State
            end
    end.

handle_message(Msg, State = #state{client = ClientPid}) ->
    spoterl_client:handle_message(ClientPid, Msg),
    State.

send_raw(#state{conn_pid = ConnPid, stream_ref = StreamRef}, Data) ->
    gun:ws_send(ConnPid, StreamRef, {binary, Data}).
