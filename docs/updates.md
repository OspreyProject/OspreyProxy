# Controlling extension updates

OspreyProxy has a built-in update server for Chromium browsers (Chrome, Edge, Brave, and Vivaldi). It lets you choose
which extension version each group of devices runs: hold a client on a known-good build, test a new build on a small
group first, and roll back a bad one. It builds on [self-hosting.md](self-hosting.md).

## How it works

A managed browser is force-installed with the extension id and an update URL. It periodically fetches that URL, which
returns an XML manifest naming the version on offer and where to download its CRX package. Three rules follow:

1. The version in the manifest is the version inside the CRX. The server never changes versions.
2. Browsers only move to a higher version. Offering an older one does nothing, which is why a rollback is published
   as a new version (see [Rolling back](#rolling-back)).
3. The update URL comes from the browser's force-install policy, not from the extension's own `manifest.json`.

## Setup

```properties
osprey.updates.enabled=true
osprey.updates.path=/var/lib/osprey/updates
osprey.updates.base-url=https://updates.example.com
osprey.updates.app-id=aaaabbbbccccddddeeeeffffgggghhhh
```

- `base-url` is the public origin browsers reach the server on. It is required: startup fails without it.
- `app-id` is your extension's 32-character id. It's optional but recommended; when blank, the id the browser sends
  is echoed back.

The updates folder must be readable by the service user and holds:

```
/var/lib/osprey/updates/
  releases.json      # every packaged build
  channels.json      # which version each channel offers
  osprey-2.0.6.crx   # the builds themselves
  osprey-2.0.7.crx
```

See [`updates.example.releases.json`](updates.example.releases.json) and
[`updates.example.channels.json`](updates.example.channels.json) for the formats. In short:

- A release has a `version` and a `crx` file name, plus optional `date`, `notes`, `min_browser_version`, and
  `rollback_of`. The version must be one Chrome accepts (one to four numbers from 0 to 65535, no leading zeros, not
  all zero). The file name must end in `.crx`, use only letters, digits, `.`, `_`, and `-`, and sit directly in the
  folder. Invalid entries are skipped with a warning.
- A channel maps a name to an exact version or to `latest` (the highest release).

Changes to either file take effect within about a second. If a file can't be read or parsed, the last good version
stays in use.

Keep every CRX you've published: rolling back is fastest when the previous build is still there.

## Packaging a build

Pack an unpacked build of the extension (its `src/main` folder) with a private key you keep offline:

```bash
# The first run creates the CRX and a new .pem key. Keep the key safe and reuse it.
chrome --pack-extension=/path/to/extension/src/main

# Later builds reuse the key so the extension id never changes.
chrome --pack-extension=/path/to/extension/src/main --pack-extension-key=/path/to/osprey.pem
```

The `.pem` key is your extension's identity. Losing it changes the extension id; leaking it lets someone else sign
builds as you. Read the id from `chrome://extensions` after a test install.

[`osprey-release.sh`](osprey-release.sh) copies a CRX into the updates folder as `osprey-<version>.crx` and adds it
to `releases.json`:

```bash
OSPREY_UPDATES_DIR=/var/lib/osprey/updates ./osprey-release.sh 2.0.7 ./osprey.crx "Release notes"
```

## Endpoints

All are plain `GET` requests that need no tenant key.

| Endpoint                     | Returns                                                                           |
|------------------------------|-----------------------------------------------------------------------------------|
| `/updates/{channel}.xml`     | The update manifest for a channel. Unknown channels return 404.                   |
| `/updates/download/{file}`   | A CRX. Only files listed in `releases.json` are served.                           |
| `/updates/releases.json`     | The release feed: channels, releases, and each CRX's SHA-256 and size.            |
| `/updates/releases.xml`      | The same feed as RSS.                                                             |
| `/updates/channels.json`     | Which version each channel currently offers.                                      |

If a channel's CRX is missing, its manifest offers no update, so devices keep their current version. A release whose
CRX isn't there yet shows `"available": false` in the feed.

## Pointing browsers at a channel

Set the force-install policy (`ExtensionInstallForcelist` in Group Policy or Intune) to the extension id and the
channel's manifest URL, separated by a semicolon:

```
aaaabbbbccccddddeeeeffffgggghhhh;https://updates.example.com/updates/stable.xml
```

Give a test group the beta URL (`/updates/beta.xml`) instead. Brave and Vivaldi read the same policy.

## Staging, pinning, and promoting

To test 2.0.7 on the beta group while everyone else stays on 2.0.6:

```json
{
  "channels": {
    "stable": { "version": "2.0.6" },
    "beta": { "version": "2.0.7" }
  }
}
```

When it's proven, set `stable` to `2.0.7`. A channel set to an exact version stays there until you change it, which is
how you pin a client. A channel set to `latest` always offers the newest release.

## Rolling back

Pointing a channel back at an older version only stops devices that haven't updated yet. To roll back a bad 2.0.7 to
2.0.6's code:

1. Set the channel back to `2.0.6` right away, so no more devices take 2.0.7.
2. Repack 2.0.6's code as a higher version, such as 2.0.8, with the same key.
3. Add 2.0.8 to `releases.json` with `"rollback_of": "2.0.7"` and set the channel to `2.0.8`.

Every device, including those already on 2.0.7, then updates to 2.0.8.

For a harmful build that must stop running before the rollback is ready, the browser's `ExtensionSettings` policy has
a `minimum_version_required` field. It disables older versions rather than downgrading them, so use it only as a
stop-gap.

## Metrics

Each manifest that offers a build counts toward `osprey_updates_served_total{channel,version}`. To watch a rollout:

```promql
sum by (channel, version) (rate(osprey_updates_served_total[1h]))
```

## Firefox

Firefox installs signed XPI files and uses its own update format, which this server doesn't produce. For Firefox
fleets, use Firefox's enterprise add-on policy and its `updates.json` mechanism. Add-ons must be signed by Mozilla,
even for in-house use.

## Security

- The update endpoints have no authentication, because a force-install URL can't carry a credential. Integrity comes
  from the browser checking the CRX signature against your key.
- Serve them over TLS through the same Nginx as the rest of the proxy.
- Only CRX files listed in the catalog are served, and file names that could leave the updates folder are rejected.
