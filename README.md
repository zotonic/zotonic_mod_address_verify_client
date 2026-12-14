# Address verification client

Install under `apps_user` and enable `mod_address_verify_client` on each
calling website. Open **System → Address verification service** at
`/admin/address-verification-service` with `use.mod_admin_config`.

The [addressverify](https://github.com/zotonic/addressverify) site uses
[`zotonic_mod_address_verify`](https://github.com/zotonic/zotonic_mod_address_verify)
to manage the ZIP+4 dataset and check addresses.

Create a dedicated user on the verification site for each calling website.
In the client settings, save the verification site’s hostname (optionally
with port) and the user’s OAuth2 key. Test the saved connection and
enable US address checks when it reports an active dataset. Testing sends
no address. The result remains visible for five minutes. Leave the key
empty to retain it for the same host. Changing hosts requires a new key.

The database stores the settings together as a secret Zotonic config value
`mod_address_verify_client.connection_secret`. Protect database backups.
To manage settings outside the UI, use this private site configuration
with the actual credential supplied by your deployment environment.

```erlang
{mod_address_verify_client, [
    {connection, #{host => <<"addresses.example.org">>,
                   key => <<"replace-with-dedicated-token">>, enabled => true}}
]}
```

Call `m_address_verify_client:check(Address, Context)` from trusted server code.
Use binary keys for the six fields `street_1`, `street_2`, `city`, `state`,
`postcode` and `country`. A successful result has atom keys and a binary-keyed
suggested address. Handle `{error, Reason}` as unchecked. The client enforces
HTTPS, rejects redirects and never sends contact details or resource IDs.
It exposes no browser API for making arbitrary checks.

## Local development

For two development sites on the same Zotonic installation, a calling site
can pin the verification site’s Zotonic-generated self-signed certificate.
Add the following to the calling site’s private configuration and restart
the site. Use the same hostname and port in the connection screen.

```erlang
[{mod_address_verify_client, [
    {development_host, <<"addresses.test:8443">>}
]}].
```

This setting requires the development environment. The client checks the
hostname and exact certificate against the local Zotonic security directory.
It does not change the node’s trust store. Omit this setting for normal TLS.
