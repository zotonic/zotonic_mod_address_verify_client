%% @author Marc Worrell <marc@worrell.nl>
%% @copyright 2026 Marc Worrell
%% @doc Exercise configuration and the HTTPS boundary without real credentials.
%% @end

%% Copyright 2026 Marc Worrell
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

-module(address_verify_client_tests).
-include_lib("eunit/include/eunit.hrl").
-include_lib("zotonic_core/include/zotonic.hrl").

client_test() ->
    Anonymous = #context{db = {test_pool, z_db_pgsql}},
    Admin = Anonymous#context{user_id = 1},
    Modules = [m_site, z_module_manager, z_url_fetch, z_acl, m_config, z_depcache],
    lists:foreach(fun(M) -> meck:new(M, [no_link]) end, Modules),
    try
        meck:expect(z_module_manager, active, fun(mod_address_verify_client, _) -> true end),
        meck:expect(z_acl, is_allowed, fun(use, mod_admin_config, C) -> C =:= Admin end),
        meck:expect(z_acl, is_read_only, fun(_) -> false end),
        meck:expect(m_site, get, fun(_, connection, _) -> undefined; (_, development_host, _) -> undefined end),
        meck:expect(z_depcache, get, fun(_, _) -> undefined end),
        meck:expect(z_depcache, flush, fun(_, _) -> ok end),
        Host = <<"address.example.org:8443">>,
        Config = #{host => Host, key => <<"secret">>, enabled => true},
        meck:expect(m_config, get_value, fun(_, connection_secret, _, _) -> z_json:encode(Config) end),
        meck:expect(m_config, set_value, fun(_, connection_secret, Json, _) ->
            ?assertMatch(#{<<"enabled">> := false, <<"key">> := <<"secret">>}, z_json:decode(Json)),
            ok
        end),
        ?assertEqual({error, eacces}, m_address_verify_client:save(Host, <<>>, true, Anonymous)),
        ?assertEqual({error, eacces}, m_address_verify_client:m_get([<<"settings">>], #{}, Anonymous)),
        {ok, {Public, []}} = m_address_verify_client:m_get([<<"settings">>], #{}, Admin),
        ?assertNot(maps:is_key(key, Public)),
        ?assertEqual(ok, m_address_verify_client:save(Host, <<>>, false, Admin)),
        ?assertEqual({error, invalid_key}, m_address_verify_client:save(<<"elsewhere.org">>, <<>>, true, Admin)),
        lists:foreach(fun(Bad) ->
            ?assertEqual({error, invalid_host}, m_address_verify_client:save(Bad, <<"key">>, true, Admin))
        end, [<<"http://example.org">>, <<"a@b">>, <<"a/path">>, <<"x:65536">>, <<"a?b">>]),
        Address = #{<<"street_1">> => <<"1 MAIN ST">>, <<"street_2">> => <<>>,
            <<"country">> => <<"us">>, <<"city">> => <<"Monroe">>,
            <<"state">> => <<"CT">>, <<"postcode">> => <<"06468">>},
        Result = #{status => suggested, suggested => Address, can_apply => true,
            provider => zip_codes_com, match_level => address_range, dataset => #{id => 1}},
        meck:expect(z_url_fetch, fetch, fun(post, Url, Payload, Options) ->
            ?assertEqual(<<"https://address.example.org:8443/api/model/addressverify/post/check">>, Url),
            ?assertEqual(Address, z_json:decode(Payload)),
            ?assertEqual(<<"Bearer secret">>, proplists:get_value(authorization, Options)),
            ?assertEqual(false, proplists:get_value(autoredirect, Options)),
            ?assertNot(proplists:get_bool(insecure, Options)),
            {ok, {Url, [], 0, z_json:encode(#{status => ok, result => Result})}}
        end),
        ?assertMatch({ok, #{suggested := Address, can_apply := true}},
            m_address_verify_client:check(Address#{<<"email">> => <<"private">>}, Anonymous)),
        meck:expect(z_url_fetch, fetch, fun(_, _, _, _) -> {ok, {[], [], 1, <<"{">>}} end),
        ?assertEqual({error, invalid_response}, m_address_verify_client:check(Address, Anonymous)),
        %% A development certificate setting must never enable local trust
        %% for a production site, even when the configured host matches.
        meck:expect(m_site, get, fun
            (_, connection, _) -> Config;
            (_, development_host, _) -> Host
        end),
        meck:expect(m_site, environment, fun(_) -> production end),
        ?assertEqual({error, unavailable}, m_address_verify_client:check(Address, Anonymous)),
        meck:expect(m_site, get, fun(_, connection, _) -> Config#{enabled => false} end),
        ?assertEqual({error, not_configured}, m_address_verify_client:check(Address, Anonymous)),
        ?assertEqual({error, eacces}, m_address_verify_client:save(Host, <<>>, true, Admin))
    after
        lists:foreach(fun meck:unload/1, Modules)
    end.
