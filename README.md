# OspreyProxy

The Spring Boot backend behind [api.osprey.ac](https://api.osprey.ac), used by
[Osprey: Browser Protection](https://osprey.ac) to check URLs against its protection providers.

## What it does

- **Provider lookups** (`POST /{provider}`): forwards each URL the extension checks to one provider and returns its
  verdict, keeping provider API keys on the server. Results are cached, duplicate requests are coalesced, and failing
  providers are paused by a circuit breaker.
- **Website scanner** (`POST /check`, `GET /result`): checks a URL against every provider for the scanner on
  osprey.ac, protected by CORS and Cloudflare Turnstile.
- **Contact form** (`/contact/submit`, `/contact/verify`): receives osprey.ac contact messages and forwards
  them by email once the sender confirms their address.

## Security

- Per-IP rate limits, plus per-tenant limits when tenant keys are enabled.
- Outbound requests never reach private or reserved IP ranges, checked again after DNS resolution, and redirects are
  not followed.
- Request and upstream response sizes are capped, and responses carry strict security headers (HSTS, CSP,
  X-Frame-Options, Referrer-Policy, Permissions-Policy).
- Error responses never include stack traces or messages, and secrets are read from environment variables.

## Privacy

OspreyProxy has no user accounts, cookies, or analytics. What it does keep:

- **IP addresses** are hashed with a key that changes on every restart and held in memory only for rate limiting.
  Raw IPs are never logged. They are sent to Cloudflare only for the Turnstile check on `/check` and the contact
  form.
- **Provider lookups** are not stored. Each URL goes to the provider you chose, under that provider's privacy policy.
- **`/check` scans** are stored in a local SQLite database (URL, verdicts, and scan times). Results that are
  not phishing or malicious are deleted after 90 days. Phishing and malicious results are kept, and those for a
  whole site may be published as result pages on osprey.ac.
- **Contact form** messages are stored in the same database. Unconfirmed ones are deleted after 24 hours, and
  forwarded ones 7 days after forwarding.
- **Logs** go to the console at `WARN` level. URLs a provider flags as phishing or malicious are logged for
  false-positive monitoring, and a URL or host can also appear in a warning when a lookup or save fails. Request
  bodies and raw IPs are not logged.

The defaults are in [`application.properties`](src/main/resources/application.properties).

## Self-hosting

- [Running your own instance](docs/self-hosting.md): deployment, tenant API keys, metrics, and the scan store.
- [Controlling extension updates](docs/updates.md): a self-hosted update server for staging and pinning versions.

## Building

The build uses a Java 21 toolchain. Run `./gradlew build`; the jar is written to `build/libs/OspreyProxy.jar`.
