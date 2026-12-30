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
%%%----------------------------------------------------------------------
%%% Purpose : The cluster secret of the distribution handshake.
%%%
%%% When the Kernel parameter dist_cluster_secret is set, dist_util
%%% makes the challenge reply and the challenge ack of the handshake
%%% with this module, and not with the MD5 digest of the cookie. See
%%% the comment at dist_util:cluster_secret/1. This module holds the
%%% parts that do not use the connection: the secret, the nonces and
%%% the responses.
%%%
%%% A response is an HMAC-SHA-256. Kernel must work without the
%%% Crypto application, so SHA-256 is implemented here. It processes
%%% a few hundred bytes for each connection setup.
%%%----------------------------------------------------------------------
-module(dist_cluster_auth).
-moduledoc false.

-export([secret/0, check_secret/1,
         nonce/0, response/7, is_response/8,
         hmac_sha256/2, sha256/1]).

-export_type([role/0]).

%% The node that makes a response.
-type role() :: dialer | acceptor.

-define(MIN_SECRET_SIZE, 16).
-define(NONCE_SIZE, 32).

%% The first field of everything that is authenticated with the secret.
%% Change it when the fields or their encoding change.
-define(LABEL, <<"emqx-otp-dist-cluster-secret-v1">>).

%%%----------------------------------------------------------------------
%%% The secret
%%%----------------------------------------------------------------------

-spec secret() -> disabled | {ok, binary()} | {error, invalid}.
secret() ->
    check_secret(application:get_env(kernel, dist_cluster_secret, undefined)).

%% The secret is a binary, or a flat list of bytes, of at least
%% ?MIN_SECRET_SIZE bytes. Any other value that is set is invalid.
%% The caller must not use the cookie alone in that case: that would
%% hide the mistake.
-spec check_secret(term()) -> disabled | {ok, binary()} | {error, invalid}.
check_secret(Unset) when Unset =:= undefined; Unset =:= ""; Unset =:= <<>> ->
    disabled;
check_secret(Secret) when is_binary(Secret) ->
    check_secret_size(Secret);
check_secret(Secret) when is_list(Secret) ->
    case is_byte_list(Secret) of
        true -> check_secret_size(list_to_binary(Secret));
        false -> {error, invalid}
    end;
check_secret(_) ->
    {error, invalid}.

check_secret_size(Secret) when byte_size(Secret) >= ?MIN_SECRET_SIZE ->
    {ok, Secret};
check_secret_size(_) ->
    {error, invalid}.

is_byte_list([Byte | Rest]) when is_integer(Byte), Byte >= 0, Byte =< 255 ->
    is_byte_list(Rest);
is_byte_list(Rest) ->
    Rest =:= [].

%%%----------------------------------------------------------------------
%%% Nonce and response
%%%----------------------------------------------------------------------

%% A nonce must not repeat. That holds without a random source: the
%% unique integer and the reference do not repeat on this node, and the
%% times differ after a restart. A nonce should also be hard to tell
%% in advance. Kernel has no strong random source of its own, so
%% random bytes from Crypto are added when that module is loaded. The
%% secret is not used, so a nonce tells nothing about it.
-spec nonce() -> binary().
nonce() ->
    Unique = term_to_binary({node(), self(), make_ref(),
                             erlang:unique_integer(),
                             erlang:monotonic_time(),
                             erlang:system_time(),
                             erlang:statistics(garbage_collection),
                             erlang:statistics(context_switches),
                             erlang:statistics(io)}),
    Nonce = sha256([strong_rand_bytes(), Unique]),
    ?NONCE_SIZE = byte_size(Nonce),
    Nonce.

%% Do not load Crypto from here: when it cannot be loaded, every
%% connection setup would try again.
strong_rand_bytes() ->
    case erlang:function_exported(crypto, strong_rand_bytes, 1) of
        true ->
            try crypto:strong_rand_bytes(?NONCE_SIZE)
            catch _:_ -> <<>>
            end;
        false ->
            <<>>
    end.

%% The response that the node in the given role makes. The dialer is
%% the node that set up the connection. The response covers the role,
%% the names of both nodes, the cookie and the challenges of both
%% nodes. So a response is of no use in the other direction, between
%% two other nodes, or in another handshake. A node must know both the
%% secret and the cookie to make it.
-spec response(Secret :: binary(), role(),
               Dialer :: node(), Acceptor :: node(), Cookie :: atom(),
               AcceptorChallenge :: binary(),
               DialerChallenge :: binary()) -> binary().
response(Secret, Role, Dialer, Acceptor, Cookie,
         AcceptorChallenge, DialerChallenge)
  when Role =:= dialer; Role =:= acceptor ->
    hmac_sha256(Secret, encode([atom_to_binary(Role, utf8),
                                atom_to_binary(Dialer, utf8),
                                atom_to_binary(Acceptor, utf8),
                                atom_to_binary(Cookie, utf8),
                                AcceptorChallenge,
                                DialerChallenge])).

-spec is_response(Secret :: binary(), role(),
                  Dialer :: node(), Acceptor :: node(), Cookie :: atom(),
                  AcceptorChallenge :: binary(),
                  DialerChallenge :: binary(),
                  Response :: binary()) -> boolean().
is_response(Secret, Role, Dialer, Acceptor, Cookie,
            AcceptorChallenge, DialerChallenge, Response) ->
    equal(Response, response(Secret, Role, Dialer, Acceptor, Cookie,
                             AcceptorChallenge, DialerChallenge)).

%% Every field has its size in front of it, so two different lists of
%% fields never give the same bytes.
encode(Fields) ->
    [[<<(byte_size(Field)):32>>, Field] || Field <- [?LABEL | Fields]].

%% Compare without stopping at the first byte that differs.
equal(A, B) when byte_size(A) =:= byte_size(B) ->
    equal(A, B, 0);
equal(_, _) ->
    false.

equal(<<X, A/binary>>, <<Y, B/binary>>, Acc) ->
    equal(A, B, Acc bor (X bxor Y));
equal(<<>>, <<>>, Acc) ->
    Acc =:= 0.

%%%----------------------------------------------------------------------
%%% HMAC-SHA-256 (RFC 2104, FIPS 180-4)
%%%----------------------------------------------------------------------

-define(BLOCK_SIZE, 64).
-define(MASK32, 16#ffffffff).

-spec hmac_sha256(Key :: binary(), Data :: iodata()) -> binary().
hmac_sha256(Key0, Data) ->
    Key1 = case byte_size(Key0) > ?BLOCK_SIZE of
               true -> sha256(Key0);
               false -> Key0
           end,
    Key = <<Key1/binary, 0:((?BLOCK_SIZE - byte_size(Key1)) * 8)>>,
    IPad = << <<(Byte bxor 16#36)>> || <<Byte>> <= Key >>,
    OPad = << <<(Byte bxor 16#5c)>> || <<Byte>> <= Key >>,
    sha256([OPad, sha256([IPad, Data])]).

-spec sha256(iodata()) -> binary().
sha256(Data) ->
    Bin = iolist_to_binary(Data),
    BitSize = bit_size(Bin),
    %% A one bit, zero bits up to 64 bits before the end of a block,
    %% and the size of the data.
    ZeroBits = (512 - ((BitSize + 1 + 64) rem 512)) rem 512,
    sha256_blocks(<<Bin/binary, 1:1, 0:ZeroBits, BitSize:64>>,
                  {16#6a09e667, 16#bb67ae85, 16#3c6ef372, 16#a54ff53a,
                   16#510e527f, 16#9b05688c, 16#1f83d9ab, 16#5be0cd19}).

sha256_blocks(<<Block:?BLOCK_SIZE/binary, Rest/binary>>,
              {A0, B0, C0, D0, E0, F0, G0, H0} = Hash) ->
    Words = sha256_schedule([Word || <<Word:32>> <= Block]),
    {A, B, C, D, E, F, G, H} = sha256_rounds(Words, sha256_k(), Hash),
    sha256_blocks(Rest,
                  {(A0 + A) band ?MASK32, (B0 + B) band ?MASK32,
                   (C0 + C) band ?MASK32, (D0 + D) band ?MASK32,
                   (E0 + E) band ?MASK32, (F0 + F) band ?MASK32,
                   (G0 + G) band ?MASK32, (H0 + H) band ?MASK32});
sha256_blocks(<<>>, {A, B, C, D, E, F, G, H}) ->
    <<A:32, B:32, C:32, D:32, E:32, F:32, G:32, H:32>>.

%% Extend the 16 words of a block to the 64 words of the rounds. The
%% list has the newest word first while it grows.
sha256_schedule(Words) ->
    sha256_schedule(lists:reverse(Words), 16).

sha256_schedule([_, W2, _, _, _, _, W7,
                 _, _, _, _, _, _, _, W15, W16 | _] = Words, N) when N < 64 ->
    S0 = rotr(W15, 7) bxor rotr(W15, 18) bxor (W15 bsr 3),
    S1 = rotr(W2, 17) bxor rotr(W2, 19) bxor (W2 bsr 10),
    Word = (W16 + S0 + W7 + S1) band ?MASK32,
    sha256_schedule([Word | Words], N + 1);
sha256_schedule(Words, 64) ->
    lists:reverse(Words).

sha256_rounds([W | Words], [K | Ks], {A, B, C, D, E, F, G, H}) ->
    S1 = rotr(E, 6) bxor rotr(E, 11) bxor rotr(E, 25),
    Ch = (E band F) bxor ((bnot E) band G),
    T1 = H + S1 + Ch + K + W,
    S0 = rotr(A, 2) bxor rotr(A, 13) bxor rotr(A, 22),
    Maj = (A band B) bxor (A band C) bxor (B band C),
    T2 = S0 + Maj,
    sha256_rounds(Words, Ks,
                  {(T1 + T2) band ?MASK32, A, B, C,
                   (D + T1) band ?MASK32, E, F, G});
sha256_rounds([], [], Hash) ->
    Hash.

rotr(Word, Bits) ->
    ((Word bsr Bits) bor (Word bsl (32 - Bits))) band ?MASK32.

sha256_k() ->
    [16#428a2f98, 16#71374491, 16#b5c0fbcf, 16#e9b5dba5,
     16#3956c25b, 16#59f111f1, 16#923f82a4, 16#ab1c5ed5,
     16#d807aa98, 16#12835b01, 16#243185be, 16#550c7dc3,
     16#72be5d74, 16#80deb1fe, 16#9bdc06a7, 16#c19bf174,
     16#e49b69c1, 16#efbe4786, 16#0fc19dc6, 16#240ca1cc,
     16#2de92c6f, 16#4a7484aa, 16#5cb0a9dc, 16#76f988da,
     16#983e5152, 16#a831c66d, 16#b00327c8, 16#bf597fc7,
     16#c6e00bf3, 16#d5a79147, 16#06ca6351, 16#14292967,
     16#27b70a85, 16#2e1b2138, 16#4d2c6dfc, 16#53380d13,
     16#650a7354, 16#766a0abb, 16#81c2c92e, 16#92722c85,
     16#a2bfe8a1, 16#a81a664b, 16#c24b8b70, 16#c76c51a3,
     16#d192e819, 16#d6990624, 16#f40e3585, 16#106aa070,
     16#19a4c116, 16#1e376c08, 16#2748774c, 16#34b0bcb5,
     16#391c0cb3, 16#4ed8aa4a, 16#5b9cca4f, 16#682e6ff3,
     16#748f82ee, 16#78a5636f, 16#84c87814, 16#8cc70208,
     16#90befffa, 16#a4506ceb, 16#bef9a3f7, 16#c67178f2].
