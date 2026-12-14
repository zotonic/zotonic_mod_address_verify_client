{% extends "admin_base.tpl" %}
{% block title %}{_ Address verification service _}{% endblock %}
{% block content %}
{% if m.acl.use.mod_admin_config %}
{% with m.address_verify_client.settings as s %}
<div class="admin-header"><h2>{_ Address verification service _}</h2></div>
<div class="row"><div class="col-md-7 col-lg-6">
    <p>{_ Create a user for this website on the address verification server. Copy its hostname and OAuth2 key here. _}</p>
    {% if s.managed %}<p class="alert alert-info">{_ Managed in the site configuration. _}</p>{% endif %}
    {% wire id="av-connection" type="submit" postback=`save` delegate=`mod_address_verify_client` %}
    <form id="av-connection" method="post" action="postback" autocomplete="off" data-1p-ignore="true">
        <fieldset {% if s.managed or m.acl.is_read_only %}disabled{% endif %}>
            <div class="checkbox"><label><input type="checkbox" name="enabled" value="1" {% if s.enabled %}checked{% endif %}> {_ Enable US address checks _}</label></div>
            <div class="form-group">
                <label for="av-host">{_ Hostname _}</label>
                <input id="av-host" class="form-control" name="host" value="{{ s.host|escape }}" placeholder="addresses.example.org" data-1p-ignore="true" required>
                <p class="help-block">{_ HTTPS only. Include a port if needed. _}</p>
            </div>
            <div class="form-group">
                <label for="av-key">{_ OAuth2 key _}</label>
                <input id="av-key" class="form-control" name="key" type="password" autocomplete="new-password" data-1p-ignore="true" {% if not s.has_key %}required{% endif %}>
                {% if s.has_key %}<p class="help-block">{_ Leave blank to keep the current key. Enter a new key if you change the hostname. _}</p>{% endif %}
            </div>
            {% if not s.managed and not m.acl.is_read_only %}<button type="submit" class="btn btn-primary">{_ Save settings _}</button>{% endif %}
        </fieldset>
    </form>
    {% if s.has_key %}
        <hr>
        <h3>{_ Saved connection _}</h3>
        {% if s.health == `ready` %}<p class="alert alert-success">{_ Connected. An active dataset is available. _}</p>
        {% elseif s.health == `no_dataset` %}<p class="alert alert-warning">{_ Connected, but no dataset is active. _}</p>
        {% elseif s.health == `unauthorized` %}<p class="alert alert-danger">{_ Access denied. Check the key and user permissions. _}</p>
        {% elseif s.health == `unavailable` %}<p class="alert alert-danger">{_ Connection failed. Check the hostname, certificate and server. _}</p>{% endif %}
        {% button class="btn btn-default" text=_"Test saved connection" postback=`test` delegate=`mod_address_verify_client` %}
    {% endif %}
</div></div>
{% endwith %}
{% endif %}
{% endblock %}
