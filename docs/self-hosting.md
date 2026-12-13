# Self-hosting OspreyProxy

This guide is for operators who run their own copy of OspreyProxy instead of using the public backend at
`https://api.osprey.ac`.

The extension sends each URL to `POST /{providerName}`, once per enabled provider. The website scanner uses
`POST /check` and `GET /result`, which allow cross-origin calls only from `osprey.check.allowed-origin` and require a
Cloudflare Turnstile token on `/check`.

## Deployment

### Put Nginx in front

The proxy listens on `127.0.0.1` and reads the client IP from the `X-Real-IP` header. Per-IP rate limits depend on
that header, so it must come from a reverse proxy you control, never from the client. Terminate TLS in Nginx and set
the header from the real connection:

```nginx
location / {
    proxy_pass http://127.0.0.1:8080;
    proxy_set_header X-Real-IP $remote_addr;
    proxy_set_header X-Forwarded-For "";
}
```

`X-Real-IP` is only trusted from the addresses in `osprey.proxy.trusted-addresses` (loopback by default). Behind a
CDN, use Nginx's `real_ip` module so `$remote_addr` is the true client.

### Secrets

Secrets are read from environment variables:

- Provider API keys, such as `ALPHAMOUNTAIN_API_KEY` (each provider class names its own).
- `TURNSTILE_SECRET` for `/check` and the contact form.
- `SMTP_PASSWORD`, `SCAN_FEED_TOKEN`, and `INDEXNOW_KEY` for features you probably won't use (see below).

### Features to turn off

These serve osprey.ac itself and aren't needed on a self-hosted proxy:

- `osprey.contact.enabled=false` turns off the website contact form.
- Leave `INDEXNOW_KEY` and `SCAN_FEED_TOKEN` unset to turn off IndexNow and the index feed.
- `osprey.reporting-test.enabled` is already `false`.

If you don't need the `/check` scanner's stored results, set `osprey.store.enabled=false`. Otherwise the store is a
single SQLite file at `osprey.store.path` (default `/var/lib/osprey/scans.db`) whose folder must be writable by the
service user. It runs in WAL mode.

### Health and metrics

`/actuator/health` and `/actuator/prometheus` are served on `127.0.0.1:9090`, a separate port that needs no tenant
key. Scrape it over your internal network and never proxy `/actuator` through Nginx.

## Tenant keys (for MSPs)

Tenant keys let one proxy serve several client organizations: each client needs its own key, gets its own rate budget,
and shows up separately in metrics. They are off by default. When on, every `POST /{providerName}` request needs a
valid key; `/check` and `/result` are unaffected.

### Turning them on

```properties
osprey.tenant.auth.enabled=true
osprey.tenant.auth.header=X-Osprey-Tenant-Key
osprey.tenant.store.path=/etc/osprey/tenants.properties
```

If the store is missing or has no keys, every extension request is rejected with `401`.

### The key store

The store is a properties file outside the repository, owned by the service user with mode `0600`. See
[`tenants.example.properties`](tenants.example.properties) for the full format.

```properties
tenant.acme.keys=<generated-key>
tenant.globex.keys=<generated-key-1>,<generated-key-2>
tenant.globex.rate.sustained-capacity=1200
```

The tenant id (`acme`, `globex`) appears in logs and metrics, so keep secrets out of it. Keys are held in memory only
as SHA-256 hashes. Generate one with:

```bash
head -c 32 /dev/urandom | base64 | tr -d '/+=' | cut -c1-40
```

Edits take effect within about a second, with no restart.

### Sending the key

Use either option per fleet:

1. **From the extension:** set the `ProxyApiKey` managed policy alongside `ProxyBaseUrl`. The extension sends the key
   only to your proxy.
2. **From your own Nginx:** if a client's devices go through an Nginx you control, add the header there and strip any
   copy sent by the client. The key then never reaches the devices.

The key identifies the tenant, not the device. The proxy answers CORS for extension origins itself
(`osprey.provider.allowed-origin-patterns`), so don't add CORS headers in Nginx.

### Rotating and revoking keys

A tenant can list several keys at once, so rotation needs no downtime:

1. Add the new key to the tenant's `keys` line, next to the old one.
2. Roll the new key out to that tenant's devices.
3. Remove the old key.

To revoke a key, remove it from the `keys` line. To remove a tenant, delete its lines. Edit the file rather than
deleting it: if the file can't be read, the proxy keeps the tenants it last loaded until it restarts.

### Rate limits

Each tenant has an overall budget across all its IPs and providers, set by `osprey.tenant.rate.*` and overridable per
tenant in the store. A tenant over budget gets `429`. The usual per-IP, per-provider limits still apply within each
tenant.

### Metrics

Two Prometheus counters carry a `tenant` label:

- `osprey_requests_total{provider,tenant}`
- `osprey_requests_blocked_total{provider,status,tenant}`

The label is the tenant id for extension traffic, `public` for `/check`, and `anonymous` when tenant keys are off. For
example, requests per tenant:

```promql
sum by (tenant) (rate(osprey_requests_total[5m]))
```

## Controlling extension updates

The built-in update server lets you choose which extension version each fleet runs. See [updates.md](updates.md).

## Checklist

- Nginx in front with TLS, `X-Real-IP` set from `$remote_addr`, and `/actuator` not proxied.
- Provider keys and `TURNSTILE_SECRET` set in the environment.
- `osprey.contact.enabled=false`.
- The store's folder writable, or `osprey.store.enabled=false`.
- Prometheus scraping `127.0.0.1:9090/actuator/prometheus` internally.
- For MSPs: tenant keys enabled, a `0600` key store, and each fleet sending its key.
