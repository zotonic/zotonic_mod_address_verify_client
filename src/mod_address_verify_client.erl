%% @author Marc Worrell <marc@worrell.nl>
%% @copyright 2026 Marc Worrell
%% @doc Administer the connection to the address verification service.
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

-module(mod_address_verify_client).
-moduledoc(#{
    zotonic_keywords => [
        "reference", "module", "site_administrator",
        "backend_developer", "integrator", "configuration",
        "api_and_integration", "oauth_2_0", "authorization_and_access_control"
    ]
}).
-moduledoc("
Connect a Zotonic website to a private [addressverify](https://github.com/zotonic/addressverify)
service for US address checks. Several websites can share one ZIP+4 dataset
while keeping separate credentials and usage counts. The verification site
handles imports, updates and matching.

## Connect a website

1. Install `zotonic_mod_address_verify_client` under `apps_user` and enable
   `mod_address_verify_client` on the calling website.
2. On the verification site, choose **Add user and OAuth2 key**. Create a
   dedicated account for this website and copy the key shown at creation.
   The account needs `use.addressverify` on the verification site.
3. On the calling website, open **System → Address verification service**
   at `/admin/address-verification-service`. Enter the hostname, optionally
   with a port, and the key without the `Bearer` prefix. Save the settings.
4. Choose **Test saved connection**. This checks access and dataset readiness
   without sending an address. Once a dataset is available, select
   **Enable US address checks** and save again.

The screen and connection test require `use.mod_admin_config` on the calling
website. Saving also requires write access. Leave the key blank to retain it
for the same hostname and port. Enter a key when changing either one.

## Private site configuration

By default, checks are disabled. The admin screen stores the destination,
key and enabled flag together in `mod_address_verify_client.connection_secret`.
Zotonic treats this value as a secret. Protect database backups accordingly.

To manage credentials during deployment, add a `connection` map to the
private site configuration. Replace the example key with the issued token.

```erlang
{mod_address_verify_client, [
    {connection, #{
        host => <<\"addresses.example.org\">>,
        key => <<\"replace-with-dedicated-token\">>,
        enabled => true
    }}
]}
```

The map replaces the saved connection and makes the form read-only.
In this map, `enabled` defaults to `true`. Remove the override to use the
database settings again.

For development sites sharing a Zotonic installation, set `development_host`
in the same module options to the exact binary hostname and port, for example
`<<\"addresses.test:8443\">>`. The client then verifies the hostname and pins
the local Zotonic self-signed certificate. A matching override requires
the `development` environment. Omit it for normal HTTPS verification.

## Application integration

Call `m_address_verify_client:check/2` from server-side application code.
The client sends only the six address fields over HTTPS, rejects redirects
and keeps the bearer token on the server. See `m_address_verify_client`
for an example and guidance on handling corrections and service failures.
").
-mod_title("Address verification client").
-mod_depends([admin]).
-mod_provides([address_verify_client]).
-export([observe_admin_menu/3, event/2]).

-include_lib("zotonic_core/include/zotonic.hrl").
-include_lib("zotonic_mod_admin/include/admin_menu.hrl").

observe_admin_menu(#admin_menu{}, Acc, Context) ->
    [#menu_item{id = admin_address_verify_client, parent = admin_system,
        label = ?__("Address verification service", Context),
        url = {admin_address_verify_client}, visiblecheck = {acl, use, mod_admin_config}} | Acc].

event(#submit{message = save}, Context) ->
    Host = z_context:get_q(<<"host">>, Context),
    Key = z_context:get_q(<<"key">>, Context),
    Enabled = z_convert:to_bool(z_context:get_q(<<"enabled">>, Context)),
    case m_address_verify_client:save(Host, Key, Enabled, Context) of
        ok -> z_render:wire({reload, []}, Context);
        {error, invalid_host} ->
            z_render:growl_error(?__("Enter a hostname without a protocol or path.", Context), Context);
        {error, invalid_key} ->
            z_render:growl_error(?__("Enter the OAuth2 key for this hostname.", Context), Context);
        _ -> z_render:growl_error(?__("Could not save this connection.", Context), Context)
    end;
event(#postback{message = test}, Context) ->
    case m_address_verify_client:test(Context) of
        {error, _} -> Context;
        _ -> z_render:wire({reload, []}, Context)
    end.
