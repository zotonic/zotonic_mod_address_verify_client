%% @author Marc Worrell <marc@worrell.nl>
%% @copyright 2026 Marc Worrell
%% @doc Configure and call a dedicated address verification website.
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

-module(m_address_verify_client).
-moduledoc(#{
    zotonic_keywords => [
        "reference", "model", "backend_developer",
        "integrator", "api_and_integration", "oauth_2_0",
        "configuration", "authorization_and_access_control"
    ]
}).
-moduledoc("
Check US addresses through the calling website’s configured `addressverify`
account. Use `check/2` from trusted Erlang code. The only template model
path is `m.address_verify_client.settings`.

## Check an address

Authorize access to the address in the calling application before invoking
`check/2`. The function uses the website’s credential and does not check the
current user’s permissions on a resource. Pass a map with binary keys.
Supply a ZIP code or both city and state. Use an empty binary for an absent
apartment or unit.

```erlang
Address = #{
    <<\"street_1\">> => <<\"31 Kettle Crek Lane\">>,
    <<\"street_2\">> => <<>>,
    <<\"city\">> => <<\"Monroe\">>,
    <<\"state\">> => <<\"CT\">>,
    <<\"postcode\">> => <<\"06468\">>,
    <<\"country\">> => <<\"us\">>
},
case m_address_verify_client:check(Address, Context) of
    {ok, #{status := matched, suggested := Checked}} ->
        {matched, Checked};
    {ok, #{status := suggested, can_apply := true, suggested := Proposal}} ->
        {review, Proposal};
    {ok, #{can_apply := false, status := Status}} ->
        {unconfirmed, Status};
    {error, Reason} ->
        {unchecked, Reason}
end.
```

Only the six fields above are sent. The client returns `{ok, Result}` with
atom keys and an atom `status`. The `suggested` address has binary keys.

- `matched` and `suggested` include `can_apply => true`, `suggested`,
  `dataset`, `provider => <<\"zip_codes_com\">>` and
  `match_level => <<\"address_range\">>`. Ask for confirmation before applying
  a correction. A range match cannot certify delivery to an individual unit.
- `ambiguous`, `not_found` and `incomplete` include `can_apply => false`
  and a `warnings` list. Keep the original address for review.
- `{error, Reason}` leaves the address unchecked. Reasons include
  `not_configured`, `unauthorized`, `timeout`, `unavailable` and
  `invalid_response`. The client does not cache addresses or check results.

## Configuration and readiness

`is_configured(Context)` checks locally that the module is active, checks
are enabled and the hostname and key pass syntax validation. It makes no
network request. Use it to decide whether to offer an address check.

The following operations require `use.mod_admin_config` on the calling
website. Unauthorized calls return `{error, eacces}`.

- `test(Context)` probes the saved connection even when checks are disabled.
  It returns `ready`, `no_dataset`, `unauthorized` or `unavailable`.
  The result is cached for five minutes for display.
- `save(Host, Key, Enabled, Context)` returns `ok` or `{error, Reason}`.
  It requires a writable context and no site configuration override.
  A blank key retains the previous key only for the same host and port.
  Validation can return `invalid_host` or `invalid_key`. Saving clears
  the cached test result.
- `m.address_verify_client.settings` exposes `host`, `enabled`, `has_key`,
  `managed` and `health`. The key itself is omitted. `managed` signals a
  site configuration override. `health` is `unknown` without a cached test.

```django
{% with m.address_verify_client.settings as s %}
    {% if s.has_key %}{{ s.host|escape }} — {{ s.health|escape }}{% endif %}
{% endwith %}
```
").

-behaviour(zotonic_model).
-export([m_get/3, check/2, is_configured/1, save/4, test/1]).

-define(MODULE_NAME, mod_address_verify_client).
-define(FIELDS, [<<"street_1">>, <<"street_2">>, <<"city">>, <<"state">>, <<"postcode">>, <<"country">>]).

m_get([<<"settings">> | Rest], _, Context) ->
    case z_acl:is_allowed(use, mod_admin_config, Context) of
        true ->
            #{host := Host, enabled := Enabled, key := Key} = config(Context),
            Health = case z_depcache:get({?MODULE, health}, Context) of
                {ok, Status} -> Status;
                undefined -> unknown
            end,
            {ok, {#{host => Host, enabled => Enabled, has_key => Key =/= <<>>,
                    managed => override(Context) =/= undefined, health => Health}, Rest}};
        false -> {error, eacces}
    end;
m_get(_, _, _) -> {error, unknown_path}.

override(Context) ->
    m_site:get(?MODULE_NAME, connection, Context).

%% Store credentials and destination together so a partial update cannot send
%% an existing key to a new host. Zotonic masks config names containing "secret".
config(Context) ->
    case override(Context) of
        undefined ->
            Json = m_config:get_value(?MODULE_NAME, connection_secret, <<"{}">>, Context),
            try z_json:decode(Json) of
                M when is_map(M) ->
                    settings(maps:get(<<"host">>, M, <<>>), maps:get(<<"key">>, M, <<>>),
                        maps:get(<<"enabled">>, M, false));
                _ -> empty()
            catch error:_ -> empty() end;
        #{host := Host, key := Key} = M ->
            settings(Host, Key, maps:get(enabled, M, true));
        _ -> empty()
    end.

empty() -> #{host => <<>>, key => <<>>, enabled => false}.

settings(Host, Key, Enabled) ->
    #{host => z_string:to_lower(text(Host)), key => text(Key), enabled => Enabled =:= true}.

text(undefined) -> <<>>;
text(Value) -> z_string:trim(z_convert:to_binary(Value)).

-spec is_configured(z:context()) -> boolean().
is_configured(Context) ->
    z_module_manager:active(?MODULE_NAME, Context) andalso ready(config(Context)).

ready(#{enabled := Enabled} = Config) ->
    Enabled andalso validate(Config) =:= ok.

validate(#{host := Host, key := Key}) ->
    case valid_host(Host) of
        false -> {error, invalid_host};
        true ->
            case re:run(Key, <<"^[!-~]{1,8192}$">>, [{capture, none}]) of
                match -> ok;
                nomatch -> {error, invalid_key}
            end
    end.

valid_host(Host) when byte_size(Host) =< 259 ->
    case binary:split(Host, <<":">>) of
        [Name] -> valid_name(Name);
        [Name, Port] ->
            case re:run(Port, <<"^[1-9][0-9]{0,4}$">>, [{capture, none}]) of
                match -> binary_to_integer(Port) =< 65535 andalso valid_name(Name);
                nomatch -> false
            end
    end;
valid_host(_) -> false.

valid_name(Name) ->
    byte_size(Name) =< 253 andalso lists:all(fun(Label) ->
        re:run(Label, <<"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$">>, [{capture, none}]) =:= match
    end, binary:split(Name, <<".">>, [global])).

%% @doc A blank key preserves the credential only for the same destination.
save(Host, Key, Enabled, Context) ->
    case z_acl:is_allowed(use, mod_admin_config, Context)
        andalso not z_acl:is_read_only(Context) andalso override(Context) =:= undefined of
        false -> {error, eacces};
        true ->
            #{host := OldHost, key := OldKey} = config(Context),
            New = case settings(Host, Key, Enabled) of
                #{key := <<>>, host := OldHost} = M -> M#{key => OldKey};
                M -> M
            end,
            case validate(New) of
                ok ->
                    Result = m_config:set_value(?MODULE_NAME, connection_secret, z_json:encode(New), Context),
                    z_depcache:flush({?MODULE, health}, Context),
                    Result;
                Error -> Error
            end
    end.

%% @doc Probe the saved credentials without sending an address.
test(Context) ->
    case z_acl:is_allowed(use, mod_admin_config, Context) of
        false -> {error, eacces};
        true ->
            Config = config(Context),
            Result = case validate(Config) of
                ok -> request(get, <<"get/available">>, <<>>, Config, Context);
                Error -> Error
            end,
            Health = case Result of
                {ok, true} -> ready;
                {ok, false} -> no_dataset;
                {error, unauthorized} -> unauthorized;
                _ -> unavailable
            end,
            z_depcache:set({?MODULE, health}, Health, 300, Context),
            Health
    end.

%% @doc Only send the six address fields. Never cache requests or results.
-spec check(map(), z:context()) -> {ok, map()} | {error, atom()}.
check(Address, Context) ->
    Config = config(Context),
    case z_module_manager:active(?MODULE_NAME, Context) andalso ready(Config) of
        false -> {error, not_configured};
        true ->
            Payload = z_json:encode(maps:with(?FIELDS, Address)),
            case request(post, <<"post/check">>, Payload, Config, Context) of
                {ok, Result} -> result(Result);
                Error -> Error
            end
    end.

request(Method, Path, Payload, #{host := Host, key := Key}, Context) ->
    Url = <<"https://", Host/binary, "/api/model/addressverify/", Path/binary>>,
    Auth = <<"Bearer ", Key/binary>>,
    try
        case m_site:get(?MODULE_NAME, development_host, Context) of
            Host when is_binary(Host) ->
                development_request(Method, Host, Url, Auth, Payload, Context);
            _ ->
                https_request(Method, Url, Auth, Payload)
        end
    catch error:_ -> {error, unavailable} end.

https_request(Method, Url, Auth, Payload) ->
    Options = [{accept, "application/json"}, {content_type, "application/json"},
        {authorization, Auth}, {timeout, 10000},
        {max_length, 65536}, {autoredirect, false}],
    case z_url_fetch:fetch(Method, Url, Payload, Options) of
        {ok, {_, _, _, Body}} -> decode(Body);
        {error, {Code, _, _, _, _}} when Code =:= 401; Code =:= 403 -> {error, unauthorized};
        {error, timeout} -> {error, timeout};
        _ -> {error, unavailable}
    end.

%% Development sites on the same Zotonic installation can explicitly opt in
%% to the local certificate. Never trust a certificate supplied by the peer.
development_request(Method, Host, Url, Auth, Payload, Context) ->
    development = m_site:environment(Context),
    [Name | _] = binary:split(Host, <<":">>),
    Files = z_ssl_certs:sni_self_signed(binary_to_list(Name)),
    {ok, Pem} = file:read_file(proplists:get_value(certfile, Files)),
    [{'Certificate', Der, _}] = public_key:pem_decode(Pem),
    Cert = public_key:pkix_decode_cert(Der, otp),
    true = public_key:pkix_verify_hostname(Cert, [{dns_id, binary_to_list(Name)}]),
    Ssl = [{verify, verify_peer}, {cacerts, [Der]}, {verify_fun, {fun verify_local/3, Cert}}],
    Headers = [{"authorization", binary_to_list(Auth)}, {"accept", "application/json"}],
    Request = case Method of
        get -> {binary_to_list(Url), Headers};
        post -> {binary_to_list(Url), Headers, "application/json", Payload}
    end,
    Options = [{ssl, Ssl}, {timeout, 10000}, {autoredirect, false}],
    case httpc:request(Method, Request, Options, [{body_format, binary}]) of
        {ok, {{_, 200, _}, _, Body}} when byte_size(Body) =< 65536 -> decode(Body);
        {ok, {{_, Code, _}, _, _}} when Code =:= 401; Code =:= 403 -> {error, unauthorized};
        {error, timeout} -> {error, timeout};
        _ -> {error, unavailable}
    end.

verify_local(Cert, {bad_cert, selfsigned_peer}, Cert) -> {valid, Cert};
verify_local(Cert, valid_peer, Cert) -> {valid, Cert};
verify_local(_, {extension, _}, Cert) -> {unknown, Cert};
verify_local(_, _, _) -> {fail, unexpected_certificate}.

decode(Body) ->
    try z_json:decode(Body) of
        #{<<"status">> := <<"ok">>, <<"result">> := Result} -> {ok, Result};
        #{<<"error">> := <<"eacces">>} -> {error, unauthorized};
        _ -> {error, unavailable}
    catch error:_ -> {error, invalid_response} end.

%% Decode a fixed vocabulary. Never turn arbitrary network data into atoms.
result(#{<<"status">> := Status, <<"can_apply">> := true,
         <<"provider">> := <<"zip_codes_com">>, <<"match_level">> := <<"address_range">>,
         <<"dataset">> := Dataset, <<"suggested">> := #{<<"country">> := <<"us">>} = Address})
        when (Status =:= <<"matched">> orelse Status =:= <<"suggested">>), is_map(Dataset) ->
    case lists:all(fun(K) ->
        V = maps:get(K, Address, undefined),
        is_binary(V) andalso (V =/= <<>> orelse K =:= <<"street_2">>)
    end, ?FIELDS) of
        true -> {ok, #{status => status(Status), can_apply => true, dataset => Dataset,
            provider => <<"zip_codes_com">>, match_level => <<"address_range">>,
            suggested => maps:with(?FIELDS, Address)}};
        false -> {error, invalid_response}
    end;
result(#{<<"status">> := Status, <<"can_apply">> := false} = M)
        when Status =:= <<"ambiguous">>; Status =:= <<"not_found">>; Status =:= <<"incomplete">> ->
    {ok, #{status => status(Status), can_apply => false, warnings => maps:get(<<"warnings">>, M, [])}};
result(_) -> {error, invalid_response}.

status(<<"matched">>) -> matched;
status(<<"suggested">>) -> suggested;
status(<<"ambiguous">>) -> ambiguous;
status(<<"not_found">>) -> not_found;
status(<<"incomplete">>) -> incomplete.
