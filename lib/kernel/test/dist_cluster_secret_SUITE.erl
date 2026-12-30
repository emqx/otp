%%
%% %CopyrightBegin%
%%
%% SPDX-License-Identifier: Apache-2.0
%%
%% Copyright (c) 2026 EMQ Technologies Co., Ltd. All Rights Reserved.
%%
%% Licensed under the Apache License, Version 2.0 (the "License");
%% you may not use this file except in compliance with the License.
%% You may obtain a copy of the License at
%%
%%     http://www.apache.org/licenses/LICENSE-2.0
%%
%% Unless required by applicable law or agreed to in writing, software
%% distributed under the License is distributed on an "AS IS" BASIS,
%% WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
%% See the License for the specific language governing permissions and
%% limitations under the License.
%%
%% %CopyrightEnd%
%%

%% Tests of the Kernel parameter dist_cluster_secret.
%%
%% The nodes of these tests are controlled over standard I/O. The test
%% node has no cluster secret, so it cannot connect to most of them.
-module(dist_cluster_secret_SUITE).

-include_lib("common_test/include/ct.hrl").

-export([all/0, suite/0, groups/0,
         init_per_suite/1, end_per_suite/1,
         init_per_group/2, end_per_group/2,
         init_per_testcase/2, end_per_testcase/2]).

-export([sha256_vectors/1, hmac_sha256_vectors/1, same_as_crypto/1,
         check_secret/1, response/1, nonce/1]).

-export([same_secret/1, different_secrets/1, different_cookies/1,
         secret_and_no_secret/1, invalid_secret/1, hidden_node/1,
         dynamic_node_name/1, change_at_runtime/1]).

-export([dial/1, dial_without_secret/1, dial_other_secret/1,
         dial_other_cookie/1, dial_response_of_acceptor/1,
         dial_response_of_other_node/1, dial_response_to_other_node/1,
         dial_short_reply/1, dial_replay/1,
         accept/1, accept_other_secret/1, accept_other_cookie/1,
         accept_reply_as_ack/1, accept_cookie_digest_as_ack/1,
         accept_without_secret/1, accept_unknown_version/1,
         accept_secret_without_secret/1, accept_other_residue/1]).

%% Called on the peer nodes
-export([collector_start/0, collector_events/0, nonces/1]).

-define(SECRET, "cluster-secret-0123456789").
-define(OTHER_SECRET, "another-secret-0123456789").

%% The setup time of the peer nodes. A refused connection must fail
%% at once, and not when this time is over.
-define(SETUP_TIME, 60).
-define(AT_ONCE, 20000).

-define(COLLECTOR, dist_cluster_secret_collector).

suite() ->
    [{ct_hooks, [ts_install_cth]},
     {timetrap, {minutes, 2}}].

all() ->
    [{group, unit}, {group, nodes}, {group, wire}].

groups() ->
    [{unit, [],
      [sha256_vectors, hmac_sha256_vectors, same_as_crypto,
       check_secret, response, nonce]},
     {nodes, [],
      [same_secret, different_secrets, different_cookies,
       secret_and_no_secret, invalid_secret, hidden_node,
       dynamic_node_name, change_at_runtime]},
     {wire, [],
      [dial, dial_without_secret, dial_other_secret, dial_other_cookie,
       dial_response_of_acceptor, dial_response_of_other_node,
       dial_response_to_other_node, dial_short_reply, dial_replay,
       accept, accept_other_secret, accept_other_cookie,
       accept_reply_as_ack, accept_cookie_digest_as_ack,
       accept_without_secret, accept_unknown_version,
       accept_secret_without_secret, accept_other_residue]}].

init_per_suite(Config) ->
    Config.

end_per_suite(_Config) ->
    ok.

init_per_group(_Group, Config) ->
    Config.

end_per_group(_Group, _Config) ->
    ok.

init_per_testcase(_Case, Config) ->
    Config.

end_per_testcase(_Case, _Config) ->
    ok.

%%%----------------------------------------------------------------------
%%% unit: dist_cluster_auth
%%%----------------------------------------------------------------------

%% FIPS 180-4 examples.
sha256_vectors(_Config) ->
    Vectors =
        [{<<>>,
          "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"},
         {<<"abc">>,
          "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"},
         {<<"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq">>,
          "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"},
         {<<"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmn"
            "hijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu">>,
          "cf5b16a778af8380036ce59e7b0492370b249b11e8f07a51afac45037afee9d1"},
         {binary:copy(<<"a">>, 1000000),
          "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"}],
    [Hex = hex(dist_cluster_auth:sha256(Data)) || {Data, Hex} <- Vectors],
    %% iodata
    "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad" =
        hex(dist_cluster_auth:sha256([$a, [<<"b">>], "c"])),
    ok.

%% RFC 4231, test cases 1, 2, 3, 4, 6 and 7.
hmac_sha256_vectors(_Config) ->
    Vectors =
        [{binary:copy(<<16#0b>>, 20), <<"Hi There">>,
          "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"},
         {<<"Jefe">>, <<"what do ya want for nothing?">>,
          "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"},
         {binary:copy(<<16#aa>>, 20), binary:copy(<<16#dd>>, 50),
          "773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe"},
         {list_to_binary(lists:seq(1, 25)), binary:copy(<<16#cd>>, 50),
          "82558a389a443c0ea4cc819899f2083a85f0faa3e578f8077a2e3ff46729665b"},
         {binary:copy(<<16#aa>>, 131),
          <<"Test Using Larger Than Block-Size Key - Hash Key First">>,
          "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"},
         {binary:copy(<<16#aa>>, 131),
          <<"This is a test using a larger than block-size key and a "
            "larger than block-size data. The key needs to be hashed "
            "before being used by the HMAC algorithm.">>,
          "9b09ffa71b942fcb27635fbcd5b0e944bfdc63644f0713938a7f51535c3a35e2"}],
    [Hex = hex(dist_cluster_auth:hmac_sha256(Key, Data))
     || {Key, Data, Hex} <- Vectors],
    ok.

%% Every size around the block size of 64 bytes, for the data and for
%% the key.
same_as_crypto(_Config) ->
    try crypto:hash(sha256, <<>>) of
        _ ->
            [begin
                 Data = rand:bytes(Size),
                 Key = rand:bytes(Size rem 200),
                 {Size, true} =
                     {Size, crypto:hash(sha256, Data) =:=
                          dist_cluster_auth:sha256(Data)},
                 {Size, true} =
                     {Size, crypto:mac(hmac, sha256, Key, Data) =:=
                          dist_cluster_auth:hmac_sha256(Key, Data)}
             end || Size <- lists:seq(0, 400)],
            ok
    catch
        error:_ ->
            {skip, "No crypto"}
    end.

check_secret(_Config) ->
    disabled = dist_cluster_auth:check_secret(undefined),
    disabled = dist_cluster_auth:check_secret(""),
    disabled = dist_cluster_auth:check_secret(<<>>),
    {ok, <<"0123456789abcdef">>} =
        dist_cluster_auth:check_secret("0123456789abcdef"),
    {ok, <<"0123456789abcdef">>} =
        dist_cluster_auth:check_secret(<<"0123456789abcdef">>),
    {ok, <<0:128, 255>>} =
        dist_cluster_auth:check_secret(binary_to_list(<<0:128, 255>>)),
    %% Too short
    {error, invalid} = dist_cluster_auth:check_secret("0123456789abcde"),
    {error, invalid} = dist_cluster_auth:check_secret(<<"0123456789abcde">>),
    {error, invalid} = dist_cluster_auth:check_secret("x"),
    %% Not bytes
    Secret = "0123456789abcdef",
    {error, invalid} = dist_cluster_auth:check_secret(Secret ++ [256]),
    {error, invalid} = dist_cluster_auth:check_secret([Secret]),
    {error, invalid} = dist_cluster_auth:check_secret(Secret ++ x),
    {error, invalid} = dist_cluster_auth:check_secret(<<0:127>>),
    {error, invalid} = dist_cluster_auth:check_secret('0123456789abcdef'),
    {error, invalid} = dist_cluster_auth:check_secret(false),
    {error, invalid} = dist_cluster_auth:check_secret(12345678901234567890),
    %% The parameter of this node
    disabled = dist_cluster_auth:secret(),
    ok.

response(_Config) ->
    Secret = <<?SECRET>>,
    AC = list_to_binary(lists:seq(0, 35)),
    DC = list_to_binary(lists:seq(36, 71)),
    Args = [Secret, dialer, a@host, b@host, cookie, AC, DC],
    %% Made with another implementation of HMAC-SHA-256. The data is the
    %% label "emqx-otp-dist-cluster-secret-v1", the role, the name of
    %% the dialer, the name of the acceptor, the cookie, the challenge
    %% of the acceptor and the challenge of the dialer, each after its
    %% size in 32 bits.
    Dialer = apply(dist_cluster_auth, response, Args),
    "66d7e6022df310106b2e2c3a92524c58caa9afcec09e2831326c716a60bf71df" =
        hex(Dialer),
    Acceptor = dist_cluster_auth:response(Secret, acceptor, a@host, b@host,
                                          cookie, AC, DC),
    "93df41aad649d069df361fb70d711d0bd8860a7ac00dff31d063023a5fac78c8" =
        hex(Acceptor),
    Dialer = dist_cluster_auth:hmac_sha256(
               Secret,
               [<<31:32, "emqx-otp-dist-cluster-secret-v1">>,
                <<6:32, "dialer">>, <<6:32, "a@host">>, <<6:32, "b@host">>,
                <<6:32, "cookie">>, <<36:32>>, AC, <<36:32>>, DC]),

    true = apply(dist_cluster_auth, is_response, Args ++ [Dialer]),
    false = apply(dist_cluster_auth, is_response, Args ++ [Acceptor]),
    false = apply(dist_cluster_auth, is_response, Args ++ [<<>>]),
    false = apply(dist_cluster_auth, is_response,
                  Args ++ [binary:part(Dialer, 0, 31)]),
    false = apply(dist_cluster_auth, is_response,
                  Args ++ [<<Dialer/binary, 0>>]),

    %% A change of any argument gives another response
    <<DC0, DCRest/binary>> = DC,
    Others =
        [[<<?OTHER_SECRET>>, dialer, a@host, b@host, cookie, AC, DC],
         [Secret, acceptor, a@host, b@host, cookie, AC, DC],
         [Secret, dialer, b@host, a@host, cookie, AC, DC],
         [Secret, dialer, c@host, b@host, cookie, AC, DC],
         [Secret, dialer, a@host, c@host, cookie, AC, DC],
         [Secret, dialer, a@host, b@host, cookie2, AC, DC],
         [Secret, dialer, a@host, b@host, '', AC, DC],
         [Secret, dialer, a@host, b@host, cookie, DC, AC],
         [Secret, dialer, a@host, b@host, cookie, AC,
          <<(DC0 bxor 1), DCRest/binary>>],
         [Secret, dialer, a@host, b@host, cookie, <<AC/binary, 0>>, DC],
         %% The same bytes in other fields
         [Secret, dialer, 'a@hostb', '@host', cookie, AC, DC],
         [Secret, dialer, a@host, 'b@hostc', ookie, AC, DC],
         [Secret, dialer, a@host, b@host, cookie, <<AC/binary, 36>>,
          binary:part(DC, 1, 35)]],
    Responses = [apply(dist_cluster_auth, response, Other) || Other <- Others],
    All = [Dialer | Responses],
    true = length(All) =:= length(lists:usort(All)),
    [false = apply(dist_cluster_auth, is_response, Other ++ [Dialer])
     || Other <- Others],
    ok.

nonce(_Config) ->
    Nonces = nonces(1000),
    [32 = byte_size(Nonce) || Nonce <- Nonces],
    1000 = length(lists:usort(Nonces)),
    %% A node that has not loaded crypto, and the node with the same
    %% name after a restart
    Name = peer:random_name(?FUNCTION_NAME),
    Twice =
        [begin
             {ok, Peer, Node} =
                 test_server:start_peer(#{name => Name,
                                          connection => standard_io,
                                          args => node_args(none)},
                                        ?MODULE, ?FUNCTION_NAME),
             try
                 %% Something in the start of the node can load Crypto
                 %% while the nonces are made, so look after it too
                 Before = peer:call(Peer, code, is_loaded, [crypto]),
                 PeerNonces = peer:call(Peer, ?MODULE, nonces, [1000]),
                 After = peer:call(Peer, code, is_loaded, [crypto]),
                 {Node, {Before, After}, PeerNonces}
             after
                 peer:stop(Peer)
             end
         end || _ <- [1, 2]],
    [{Node1, Loaded1, Nonces1}, {Node2, Loaded2, Nonces2}] = Twice,
    true = Node1 =:= Node2,
    2000 = length(lists:usort(Nonces1 ++ Nonces2)),
    case {Loaded1, Loaded2} of
        {{false, false}, {false, false}} ->
            ok;
        _ ->
            %% Nonces were made with random bytes of Crypto, so this
            %% did not test what it is for
            {skip, "Crypto is loaded on the peer node"}
    end.

nonces(N) ->
    [dist_cluster_auth:nonce() || _ <- lists:seq(1, N)].

%%%----------------------------------------------------------------------
%%% nodes
%%%----------------------------------------------------------------------

same_secret(Config) ->
    {PeerA, NodeA} = start_node(Config, ?SECRET),
    %% The same bytes as a binary
    {PeerB, NodeB} =
        start_node(Config, {term, "<<\"" ?SECRET "\">>"}),
    {ok, <<?SECRET>>} = peer:call(PeerA, dist_cluster_auth, secret, []),
    {ok, <<?SECRET>>} = peer:call(PeerB, dist_cluster_auth, secret, []),
    true = connect(PeerA, NodeB),
    NodeB = peer:call(PeerA, erpc, call, [NodeB, erlang, node, []]),
    NodeA = peer:call(PeerB, erpc, call, [NodeA, erlang, node, []]),
    wait_events(PeerA, [{nodeup, NodeB}]),
    wait_events(PeerB, [{nodeup, NodeA}]),
    %% And in the other direction
    disconnect(PeerA, PeerB, NodeA, NodeB),
    true = connect(PeerB, NodeA),
    NodeB = peer:call(PeerA, erpc, call, [NodeB, erlang, node, []]),
    stop([PeerA, PeerB]).

different_secrets(Config) ->
    {PeerA, NodeA} = start_node(Config, ?SECRET),
    {PeerB, NodeB} = start_node(Config, ?OTHER_SECRET),
    refused(PeerA, NodeB),
    refused(PeerB, NodeA),
    never_up([PeerA, PeerB]),
    stop([PeerA, PeerB]).

%% The same secret is not enough: the cookie must be the same too.
different_cookies(Config) ->
    {PeerA, NodeA} = start_node(Config, ?SECRET),
    {PeerB, NodeB} = start_node(Config, ?SECRET),
    true = peer:call(PeerA, erlang, set_cookie, [NodeB, another_cookie]),
    refused(PeerA, NodeB),
    refused(PeerB, NodeA),
    never_up([PeerA, PeerB]),
    true = peer:call(PeerA, erlang, set_cookie, [NodeB, erlang:get_cookie()]),
    true = connect(PeerA, NodeB),
    stop([PeerA, PeerB]).

secret_and_no_secret(Config) ->
    {PeerA, NodeA} = start_node(Config, ?SECRET),
    {PeerB, NodeB} = start_node(Config, none),
    disabled = peer:call(PeerB, dist_cluster_auth, secret, []),
    refused(PeerA, NodeB),
    refused(PeerB, NodeA),
    never_up([PeerA, PeerB]),
    %% The node without a secret still connects to a node like it
    {PeerC, NodeC} = start_node(Config, none),
    true = connect(PeerB, NodeC),
    refused(PeerC, NodeA),
    stop([PeerA, PeerB, PeerC]).

%% A value that cannot be used is not the same as no value: the node
%% does not connect to any node.
invalid_secret(Config) ->
    {PeerA, NodeA} = start_node(Config, "too-short"),
    {error, invalid} = peer:call(PeerA, dist_cluster_auth, secret, []),
    {PeerB, NodeB} = start_node(Config, "too-short"),
    {PeerC, NodeC} = start_node(Config, none),
    {PeerD, NodeD} = start_node(Config, ?SECRET),
    {PeerE, NodeE} = start_node(Config, {term, "{no,secret}"}),
    [refused(Peer, Node) ||
        {Peer, Node} <- [{PeerA, NodeB}, {PeerA, NodeC}, {PeerA, NodeD},
                         {PeerC, NodeA}, {PeerD, NodeA},
                         {PeerE, NodeC}, {PeerE, NodeD},
                         {PeerC, NodeE}, {PeerD, NodeE}]],
    never_up([PeerA, PeerB, PeerC, PeerD, PeerE]),
    stop([PeerA, PeerB, PeerC, PeerD, PeerE]).

hidden_node(Config) ->
    {PeerA, NodeA} = start_node(Config, ?SECRET, ["-hidden"]),
    {PeerB, NodeB} = start_node(Config, ?SECRET),
    {PeerC, NodeC} = start_node(Config, ?OTHER_SECRET),
    true = connect(PeerA, NodeB),
    [NodeB] = peer:call(PeerA, erlang, nodes, [connected]),
    [NodeA] = peer:call(PeerB, erlang, nodes, [hidden]),
    refused(PeerA, NodeC),
    refused(PeerC, NodeA),
    stop([PeerA, PeerB, PeerC]).

%% The acceptor gives the dialer its name. The responses cover that
%% name.
dynamic_node_name(Config) ->
    {PeerB, NodeB} = start_node(Config, ?SECRET),
    {PeerC, NodeC} = start_node(Config, ?OTHER_SECRET),
    {ok, PeerA, nonode@nohost} =
        peer:start_link(#{connection => standard_io,
                          args => node_args(?SECRET) ++
                              ["-sname", "undefined",
                               "-setcookie",
                               atom_to_list(erlang:get_cookie())]}),
    nonode@nohost = peer:call(PeerA, erlang, node, []),
    false = connect(PeerA, NodeC),
    nonode@nohost = peer:call(PeerA, erlang, node, []),
    true = connect(PeerA, NodeB),
    NodeA = peer:call(PeerA, erlang, node, []),
    true = NodeA =/= nonode@nohost,
    NodeB = peer:call(PeerA, erpc, call, [NodeB, erlang, node, []]),
    true = lists:member(NodeA, peer:call(PeerB, erlang, nodes, [connected])),
    [] = peer:call(PeerC, erlang, nodes, [connected]),
    stop([PeerA, PeerB, PeerC]).

%% The parameter is read at each connection setup. A connection that is
%% up stays up.
change_at_runtime(Config) ->
    {PeerA, NodeA} = start_node(Config, none),
    {PeerB, NodeB} = start_node(Config, none),
    true = connect(PeerA, NodeB),
    ok = set_secret(PeerA, ?SECRET),
    NodeB = peer:call(PeerA, erpc, call, [NodeB, erlang, node, []]),
    [NodeB] = peer:call(PeerA, erlang, nodes, [connected]),
    [{nodeup, NodeB}] = events(PeerA),

    disconnect(PeerA, PeerB, NodeA, NodeB),
    refused(PeerA, NodeB),
    refused(PeerB, NodeA),

    ok = set_secret(PeerB, <<?SECRET>>),
    true = connect(PeerB, NodeA),
    disconnect(PeerA, PeerB, NodeA, NodeB),

    ok = set_secret(PeerA, ?OTHER_SECRET),
    refused(PeerA, NodeB),
    refused(PeerB, NodeA),

    ok = set_secret(PeerA, "short"),
    refused(PeerA, NodeB),
    refused(PeerB, NodeA),

    ok = peer:call(PeerA, application, unset_env,
                   [kernel, dist_cluster_secret]),
    ok = set_secret(PeerB, ""),
    true = connect(PeerA, NodeB),
    stop([PeerA, PeerB]).

%%%----------------------------------------------------------------------
%%% wire: the test node does one side of the handshake over a socket
%%%
%%% The challenge of a node is the 32-bit challenge and the nonce of
%%% that node, 36 bytes. AC is the one of the acceptor and DC the one
%%% of the dialer.
%%%----------------------------------------------------------------------

%% dial*: the test node is the dialer.

dial(Config) ->
    {Peer, Node} = start_node(Config, ?SECRET),
    Me = fake_node(?FUNCTION_NAME),
    {Socket, AC} = dial_to_secret_challenge(Node, Me),
    DC = challenge(),
    ok = gen_tcp:send(Socket, [$r, DC, response(dialer, Me, Node, AC, DC)]),
    {ok, <<$a, Ack:32/binary>>} = recv(Socket),
    Ack = response(acceptor, Me, Node, AC, DC),
    wait_events(Peer, [{nodeup, Me}]),
    ok = gen_tcp:close(Socket),
    wait_events(Peer, [{nodeup, Me}, {nodedown, Me}]),
    stop([Peer]).

%% The challenge reply of a node without a cluster secret. The digest
%% of the cookie is right.
dial_without_secret(Config) ->
    {Peer, Node} = start_node(Config, ?SECRET),
    {Socket, Challenge, _Residue} =
        dial_to_challenge(Node, fake_node(?FUNCTION_NAME)),
    ok = gen_tcp:send(Socket, [<<$r, 16#01020304:32>>,
                               cookie_digest(Challenge)]),
    {error, closed} = recv(Socket),
    never_up([Peer]),
    stop([Peer]).

dial_other_secret(Config) ->
    dial_refused(Config, ?FUNCTION_NAME,
                 fun(Me, Node, AC, DC) ->
                         dist_cluster_auth:response(
                           <<?OTHER_SECRET>>, dialer, Me, Node,
                           erlang:get_cookie(), AC, DC)
                 end).

dial_other_cookie(Config) ->
    dial_refused(Config, ?FUNCTION_NAME,
                 fun(Me, Node, AC, DC) ->
                         dist_cluster_auth:response(
                           <<?SECRET>>, dialer, Me, Node,
                           another_cookie, AC, DC)
                 end).

%% The response that the acceptor makes itself in this handshake.
dial_response_of_acceptor(Config) ->
    dial_refused(Config, ?FUNCTION_NAME,
                 fun(Me, Node, AC, DC) ->
                         response(acceptor, Me, Node, AC, DC)
                 end).

%% A right response of another node to the acceptor.
dial_response_of_other_node(Config) ->
    dial_refused(Config, ?FUNCTION_NAME,
                 fun(_Me, Node, AC, DC) ->
                         response(dialer, fake_node(other), Node, AC, DC)
                 end).

%% A right response of this node to another acceptor.
dial_response_to_other_node(Config) ->
    dial_refused(Config, ?FUNCTION_NAME,
                 fun(Me, _Node, AC, DC) ->
                         response(dialer, Me, fake_node(other), AC, DC)
                 end).

%% A right response that is cut off.
dial_short_reply(Config) ->
    dial_refused(Config, ?FUNCTION_NAME,
                 fun(Me, Node, AC, DC) ->
                         binary:part(response(dialer, Me, Node, AC, DC),
                                     0, 31)
                 end).

dial_refused(Config, Case, ResponseFun) ->
    {Peer, Node} = start_node(Config, ?SECRET),
    Me = fake_node(Case),
    {Socket, AC} = dial_to_secret_challenge(Node, Me),
    DC = challenge(),
    ok = gen_tcp:send(Socket, [$r, DC, ResponseFun(Me, Node, AC, DC)]),
    %% No challenge ack
    {error, closed} = recv(Socket),
    never_up([Peer]),
    stop([Peer]).

%% The challenge reply of an earlier handshake between the same two
%% nodes.
dial_replay(Config) ->
    {Peer, Node} = start_node(Config, ?SECRET),
    Me = fake_node(?FUNCTION_NAME),
    {Socket1, AC1} = dial_to_secret_challenge(Node, Me),
    DC = challenge(),
    Reply = [$r, DC, response(dialer, Me, Node, AC1, DC)],
    ok = gen_tcp:send(Socket1, Reply),
    {ok, <<$a, _Ack:32/binary>>} = recv(Socket1),
    ok = gen_tcp:close(Socket1),
    Events = [{nodeup, Me}, {nodedown, Me}],
    wait_events(Peer, Events),

    {Socket2, AC2} = dial_to_secret_challenge(Node, Me),
    <<_Challenge1:32, Nonce1/binary>> = AC1,
    <<_Challenge2:32, Nonce2/binary>> = AC2,
    true = Nonce1 =/= Nonce2,
    ok = gen_tcp:send(Socket2, Reply),
    {error, closed} = recv(Socket2),
    Events = events(Peer),
    stop([Peer]).

%% accept*: the test node is the acceptor.

accept(Config) ->
    {Peer, Node} = start_node(Config, ?SECRET),
    Me = fake_node(?FUNCTION_NAME),
    AC = challenge(),
    {Socket, Epmd} = accept_to_reply(Peer, Node, Me, AC),
    {ok, <<$r, DC:36/binary, Reply:32/binary>>} = recv(Socket),
    Reply = response(dialer, Node, Me, AC, DC),
    ok = gen_tcp:send(Socket, [$a, response(acceptor, Node, Me, AC, DC)]),
    true = connect_result(),
    wait_events(Peer, [{nodeup, Me}]),
    ok = gen_tcp:close(Socket),
    ok = gen_tcp:close(Epmd),
    stop([Peer]).

accept_other_secret(Config) ->
    accept_refused(Config, ?FUNCTION_NAME,
                   fun(Node, Me, AC, DC, _Reply) ->
                           dist_cluster_auth:response(
                             <<?OTHER_SECRET>>, acceptor, Node, Me,
                             erlang:get_cookie(), AC, DC)
                   end).

accept_other_cookie(Config) ->
    accept_refused(Config, ?FUNCTION_NAME,
                   fun(Node, Me, AC, DC, _Reply) ->
                           dist_cluster_auth:response(
                             <<?SECRET>>, acceptor, Node, Me,
                             another_cookie, AC, DC)
                   end).

%% The response that the dialer made itself in this handshake.
accept_reply_as_ack(Config) ->
    accept_refused(Config, ?FUNCTION_NAME,
                   fun(_Node, _Me, _AC, _DC, Reply) ->
                           Reply
                   end).

%% The challenge ack of a node without a cluster secret. The digest of
%% the cookie is right.
accept_cookie_digest_as_ack(Config) ->
    accept_refused(Config, ?FUNCTION_NAME,
                   fun(_Node, _Me, _AC, <<Challenge:32, _/binary>>, _Reply) ->
                           cookie_digest(Challenge)
                   end).

accept_refused(Config, Case, AckFun) ->
    {Peer, Node} = start_node(Config, ?SECRET),
    Me = fake_node(Case),
    AC = challenge(),
    {Socket, Epmd} = accept_to_reply(Peer, Node, Me, AC),
    {ok, <<$r, DC:36/binary, Reply:32/binary>>} = recv(Socket),
    Reply = response(dialer, Node, Me, AC, DC),
    ok = gen_tcp:send(Socket, [$a, AckFun(Node, Me, AC, DC, Reply)]),
    {error, closed} = recv(Socket),
    false = connect_result(),
    never_up([Peer]),
    ok = gen_tcp:close(Epmd),
    stop([Peer]).

%% An acceptor without a cluster secret gets no challenge reply, so
%% nothing that is made with the secret or with the cookie.
accept_without_secret(Config) ->
    accept_cancelled(Config, ?FUNCTION_NAME, ?SECRET, <<>>).

accept_unknown_version(Config) ->
    accept_cancelled(Config, ?FUNCTION_NAME, ?SECRET,
                     <<$k, 2, (dist_cluster_auth:nonce())/binary>>).

%% A dialer without a cluster secret stops when the acceptor uses one.
accept_secret_without_secret(Config) ->
    accept_cancelled(Config, ?FUNCTION_NAME, none,
                     <<$k, 1, (dist_cluster_auth:nonce())/binary>>).

accept_cancelled(Config, Case, Secret, Residue) ->
    {Peer, Node} = start_node(Config, Secret),
    Me = fake_node(Case),
    {Socket, Epmd} = accept_to_reply(Peer, Node, Me, 16#0a0b0c0d, Residue),
    {error, closed} = recv(Socket),
    false = connect_result(),
    never_up([Peer]),
    ok = gen_tcp:close(Epmd),
    stop([Peer]).

%% A dialer without a cluster secret takes no notice of other data
%% after the name of the acceptor, as before.
accept_other_residue(Config) ->
    {Peer, Node} = start_node(Config, none),
    Me = fake_node(?FUNCTION_NAME),
    Challenge = 16#0a0b0c0d,
    [begin
         {Socket, Epmd} = accept_to_reply(Peer, Node, Me, Challenge, Residue),
         {ok, <<$r, DialerChallenge:32, Digest:16/binary>>} = recv(Socket),
         Digest = cookie_digest(Challenge),
         ok = gen_tcp:send(Socket, [$a, cookie_digest(DialerChallenge)]),
         true = connect_result(),
         wait_last_event(Peer, {nodeup, Me}),
         ok = gen_tcp:close(Socket),
         ok = gen_tcp:close(Epmd),
         wait_last_event(Peer, {nodedown, Me})
     end || Residue <- [<<"x">>,
                        <<$k, 1>>,
                        <<$k, 1, 0:(31 * 8)>>,
                        <<$k, 1, 0:(33 * 8)>>,
                        <<$K, 1, 0:(32 * 8)>>]],
    stop([Peer]).

%% Go on until the node waits for the challenge reply. Returns the
%% 32-bit challenge of the node and what comes after its name.
dial_to_challenge(Node, Me) ->
    {Name, Host} = split_node(Node),
    {port, Port, _Version} = erl_epmd:port_please(Name, Host),
    {ok, Socket} = gen_tcp:connect(Host, Port, socket_options()),
    MyName = atom_to_binary(Me),
    ok = gen_tcp:send(Socket, <<$N, (flags()):64,
                                (erts_internal:get_creation()):32,
                                (byte_size(MyName)):16, MyName/binary>>),
    {ok, <<"sok">>} = recv(Socket),
    {ok, <<$N, _Flags:64, Challenge:32, _Creation:32, Size:16,
           HisName:Size/binary, Residue/binary>>} = recv(Socket),
    Node = binary_to_atom(HisName),
    {Socket, Challenge, Residue}.

%% The same to a node that uses a cluster secret. Returns its
%% challenge.
dial_to_secret_challenge(Node, Me) ->
    {Socket, Challenge, <<$k, 1, Nonce:32/binary>>} =
        dial_to_challenge(Node, Me),
    {Socket, <<Challenge:32, Nonce/binary>>}.

%% Let the node connect to this test node, which has the name Me for it,
%% and go on until the node has the challenge of this test node.
accept_to_reply(Peer, Node, Me, <<Challenge:32, Nonce:32/binary>>) ->
    accept_to_reply(Peer, Node, Me, Challenge, <<$k, 1, Nonce/binary>>).

accept_to_reply(Peer, Node, Me, Challenge, Residue) ->
    {ok, Listen} = gen_tcp:listen(0, socket_options()),
    {ok, Port} = inet:port(Listen),
    Epmd = epmd_register(Me, Port),
    Self = self(),
    spawn_link(fun() -> Self ! {connect_result, connect(Peer, Me)} end),
    {ok, Socket} = gen_tcp:accept(Listen, 10000),
    ok = gen_tcp:close(Listen),
    {ok, <<$N, _Flags:64, _Creation:32, Size:16, HisName:Size/binary>>} =
        recv(Socket),
    Node = binary_to_atom(HisName),
    ok = gen_tcp:send(Socket, <<"sok">>),
    MyName = atom_to_binary(Me),
    ok = gen_tcp:send(Socket, [<<$N, (flags()):64, Challenge:32,
                                 (erts_internal:get_creation()):32,
                                 (byte_size(MyName)):16>>,
                               MyName, Residue]),
    {Socket, Epmd}.

connect_result() ->
    receive
        {connect_result, Result} ->
            Result
    after 10000 ->
            ct:fail(no_connect_result)
    end.

%% A 32-bit challenge and a nonce.
challenge() ->
    <<(rand:uniform(1 bsl 32) - 1):32, (dist_cluster_auth:nonce())/binary>>.

%% The response of a node with the secret and the cookie of the peer
%% nodes.
response(Role, Dialer, Acceptor, AC, DC) ->
    dist_cluster_auth:response(<<?SECRET>>, Role, Dialer, Acceptor,
                               erlang:get_cookie(), AC, DC).

socket_options() ->
    [binary, {active, false}, {packet, 2}].

recv(Socket) ->
    gen_tcp:recv(Socket, 0, 10000).

%% The flags that this release uses. Without DFLAG_PUBLISHED the
%% connection is a hidden one.
flags() ->
    element(2, erts_internal:get_dflags()).

cookie_digest(Challenge) ->
    erlang:md5([atom_to_list(erlang:get_cookie()),
                integer_to_list(Challenge)]).

fake_node(Case) ->
    {_Name, Host} = split_node(node()),
    list_to_atom(lists:concat([Case, "_", os:getpid(), "_",
                               erlang:unique_integer([positive]),
                               "@", Host])).

split_node(Node) ->
    [Name, Host] = string:split(atom_to_list(Node), "@"),
    {Name, Host}.

%% Register a node name and a port at EPMD. The name is there until
%% the socket is closed.
epmd_register(Node, Port) ->
    {Name, _Host} = split_node(Node),
    EpmdPort = case init:get_argument(epmd_port) of
                   {ok, [[PortStr | _] | _]} -> list_to_integer(PortStr);
                   error -> 4369
               end,
    {ok, Socket} = gen_tcp:connect({127,0,0,1}, EpmdPort,
                                   [binary, {active, false}, {packet, 0}]),
    NameBin = list_to_binary(Name),
    %% ALIVE2_REQ: a normal node, TCP, distribution version 6 to 5
    Request = <<120, Port:16, 77, 0, 6:16, 5:16,
                (byte_size(NameBin)):16, NameBin/binary, 0:16>>,
    ok = gen_tcp:send(Socket, [<<(byte_size(Request)):16>>, Request]),
    %% ALIVE2_RESP or ALIVE2_X_RESP, with result 0
    {ok, <<Resp, 0, _/binary>>} = gen_tcp:recv(Socket, 0, 10000),
    true = Resp =:= 121 orelse Resp =:= 118,
    Socket.

%%%----------------------------------------------------------------------
%%% Peer nodes
%%%----------------------------------------------------------------------

start_node(Config, Secret) ->
    start_node(Config, Secret, []).

start_node(_Config, Secret, Args) ->
    {ok, Peer, Node} =
        test_server:start_peer(#{connection => standard_io,
                                 args => node_args(Secret) ++ Args},
                               ?MODULE, node),
    ok = peer:call(Peer, ?MODULE, collector_start, []),
    {Peer, Node}.

node_args(Secret) ->
    ["-kernel", "net_setuptime", integer_to_list(?SETUP_TIME) |
     case Secret of
         none ->
             [];
         {term, Term} ->
             ["-kernel", "dist_cluster_secret", Term];
         _ ->
             ["-kernel", "dist_cluster_secret", "\"" ++ Secret ++ "\""]
     end].

stop(Peers) ->
    [peer:stop(Peer) || Peer <- Peers],
    ok.

set_secret(Peer, Secret) ->
    peer:call(Peer, application, set_env,
              [kernel, dist_cluster_secret, Secret]).

connect(Peer, Node) ->
    peer:call(Peer, net_kernel, connect_node, [Node], 2 * ?SETUP_TIME * 1000).

%% The connection attempt must fail before the setup time is over.
refused(Peer, Node) ->
    Start = erlang:monotonic_time(millisecond),
    false = connect(Peer, Node),
    Time = erlang:monotonic_time(millisecond) - Start,
    {Time, true} = {Time, Time < ?AT_ONCE},
    false = lists:member(Node, peer:call(Peer, erlang, nodes, [connected])),
    ok.

disconnect(PeerA, PeerB, NodeA, NodeB) ->
    true = peer:call(PeerA, erlang, disconnect_node, [NodeB]),
    wait_last_event(PeerA, {nodedown, NodeB}),
    wait_last_event(PeerB, {nodedown, NodeA}).

%% No node has seen any other node come up.
never_up(Peers) ->
    [{Peer, []} = {Peer, events(Peer)} || Peer <- Peers],
    ok.

events(Peer) ->
    peer:call(Peer, ?MODULE, collector_events, []).

wait_events(Peer, Events) ->
    wait(fun() -> events(Peer) end, fun(Got) -> Got =:= Events end).

wait_last_event(Peer, Event) ->
    wait(fun() -> events(Peer) end,
         fun(Got) -> Got =/= [] andalso lists:last(Got) =:= Event end).

wait(Get, Check) ->
    wait(Get, Check, 50).

wait(Get, Check, N) ->
    Got = Get(),
    case Check(Got) of
        true ->
            ok;
        false when N > 0 ->
            timer:sleep(100),
            wait(Get, Check, N - 1);
        false ->
            ct:fail({unexpected, Got})
    end.

%% A process on a peer node that keeps the nodeup and nodedown messages
%% of all node types.
collector_start() ->
    Parent = self(),
    Pid = spawn(fun() ->
                        register(?COLLECTOR, self()),
                        ok = net_kernel:monitor_nodes(true,
                                                      #{node_type => all}),
                        Parent ! {self(), started},
                        collector_loop([])
                end),
    receive
        {Pid, started} ->
            ok
    end.

collector_loop(Events) ->
    receive
        {From, Ref, events} ->
            From ! {Ref, lists:reverse(Events)},
            collector_loop(Events);
        {Event, Node, _Info} when Event =:= nodeup; Event =:= nodedown ->
            collector_loop([{Event, Node} | Events])
    end.

collector_events() ->
    Ref = make_ref(),
    ?COLLECTOR ! {self(), Ref, events},
    receive
        {Ref, Events} ->
            Events
    end.

hex(Bin) ->
    binary_to_list(binary:encode_hex(Bin, lowercase)).
