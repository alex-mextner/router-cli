# Keenetic driver (`keenetic`)

Keenetic and Zyxel Keenetic routers (NDMS / KeeneticOS), through the RCI JSON API the web UI uses.
Aliases: `zyxel`, `zyxel-keenetic`, `ndms`, `netcraze` (Netcraze is the same firmware under another
brand).

> **Verified against synthetic fixtures only.** No Keenetic router was available while this driver
> was written. Request and response shapes come from the vendor's CLI reference and from public
> descriptions of the protocol; they have not been checked against a real device. Anything marked
> [INFERENCE] below is exactly that.

## Detection (no login)

`GET /auth` answers `401` on a Keenetic with the headers `X-NDM-Realm` (the model line, for example
`Keenetic Ultra`), `X-NDM-Challenge` and a `WWW-Authenticate: x-ndw2-interactive ...` scheme. No other
family sends them, so `router detect` needs one GET and no credentials. The realm is the model string
`detect` reports.

## Login

```
router login --driver keenetic --host 192.168.1.1 --user admin
```

The login is a challenge-response: the password never travels.

```
GET  /auth                                   -> 401, X-NDM-Realm, X-NDM-Challenge, session cookie
md5  = md5_hex(user ":" realm ":" password)
key  = sha256_hex(challenge + md5)
POST /auth {"login": user, "password": key}   -> 200, the cookie is now a session
```

The session cookie has a router-chosen random name, so it is carried by the transport's cookie jar.
A session lasts 300 seconds idle; the driver logs in again once when a read is refused.

- **A login is verified before it is stored.** A 200 to the login POST is not trusted: the driver then
  needs `GET /auth` to stop asking for a login and `/rci/show/version` to return the version record, otherwise `router login` stores nothing. An address
  whose `/auth` answers 200 without a challenge is refused (no password can be verified there).
- **One attempt.** The router blocks an address for a while after repeated failed logins, so a
  command sends one login request and never retries.
- **KeeneticOS 5.2+ `ndw4`.** Newer firmware adds a second scheme (SCRAM over SHA3-512 with Argon2id)
  and some builds stop accepting the `ndw2` proof. The Python standard library has no Argon2 and this
  project has no third-party runtime dependency, so only `ndw2` is spoken. A router that offers
  nothing else is refused before any password is sent (`router login` says why); a rejected password
  on a router that offers both says the scheme may be the cause. [INFERENCE] which builds are
  affected comes from a third-party report, not from a device here.
- The user needs the "Web interface" permission. Using a dedicated read-only user is fine for
  every read below; static DHCP writes need write access.
- There is no logout request: sessions are per cookie, not global, so none is left open for the LAN.

## What it reads (GET only)

| Command | RCI path | Notes |
| --- | --- | --- |
| `router status` (`--json` for radios and mesh members) | `/rci/show/version`, `/rci/show/system`, `/rci/show/interface`, `/rci/show/mws/member` | model, firmware, uptime, WAN address (the interface with `defaultgw`), LAN address (`Bridge0`), radios (channel, band), mesh members |
| `router devices` | `/rci/show/ip/hotspot`, `/rci/show/associations`, `/rci/show/interface` | every connected host (registered-but-offline hosts are left out, as the inventory stamps every polled device as seen); Wi-Fi band from the radio's channel, signal/rate/mode from the live station list |
| `router leases` | `/rci/show/ip/dhcp/bindings`, `/rci/ip/dhcp/host`, `/rci/show/ip/hotspot` | `expires: "infinity"` or a configured binding is a reservation; configured bindings never leased are listed inactive |
| `router leases --reserved` | `/rci/ip/dhcp/host` (+ names from the hotspot list) | static DHCP bindings |

Identity (`RouterInfo.macs`): every MAC the router reports in `show interface`, the LAN bridge
(`Bridge0`) first, then other bridges, then ports and the Wi-Fi radios and access-point BSSIDs
(`WifiMaster0`, `WifiMaster0/AccessPoint0`, ...). All-zero MACs are dropped.

Wi-Fi System (mesh) members are in `router status --json` (`extra.mesh_members`: MAC, IP, name, model,
firmware, mode). Clients behind a satellite appear in `devices` with the satellite-reported signal and
rate; their band is not guessed, because the access point belongs to the satellite's radios.

Not reported: serial number (read from `show version` only if the firmware includes it) and WAN DNS
servers / lease time. No `show defaults`, `running-config` or `user` path is ever read: those carry
Wi-Fi keys and password hashes.

The router often answers HTTP 200 with the failure inside the body
(`{"status":[{"status":"error",...}]}`); every read and write answer is checked for an `error` status.
Some paths a router does not have (no mesh component, an account without the permission) are skipped
instead of failing the whole command.

## What it writes

Static DHCP bindings only, as a `--dry-run`-able plan (`router reserve`, `router unreserve`):

```
POST /rci/
[
  {"known": {"host": {"mac": "<mac>", "name": "<name>"}}},          // only with --name
  {"ip": {"dhcp": {"host": {"mac": "<mac>", "ip": "<ip>"}}}},       // unreserve: "no": true
  {"system": {"configuration": {"save": {}}}}
]
```

These are the CLI commands `known host <name> <mac>`, `ip dhcp host <mac> <ip>`, `no ip dhcp host
<mac>` and `system configuration save`, written in the RCI mapping where a path through the command
tree is a nested object and `no <cmd>` is `"no": true`. The plan is marked `verified=False`: the shape
agrees across several public clients but no capture from a real router was available.

Each plan is sent as: the commands, a check of the answer, a read-back of the static bindings (and
the name), then `system configuration save` and a check that the router acknowledged it; nothing that
did not apply is saved. The command fails when a body holds an `error` status, is not JSON (a proxy
page), or the binding (and name) is not as requested afterwards, because a Keenetic can answer 200 to
a refused or ignored change. An address already reserved for another MAC is refused before anything is sent. A
reservation that already exists is sent again and saved (the settings are idempotent), so repeating
the command after a failed save ("the change is active but saving it failed") finishes the job. With
`--name` the name is read back from the router as well as the address. Unreserving keeps the device registered (`known host`).

Nothing else is written: no reboot, no port forwarding, no Wi-Fi settings, no password change.

## Sources

The vendor's CLI reference manuals (help.keenetic.com) document the commands. The login handshake
and the JSON shapes were read from public protocol write-ups and MIT-licensed clients; the code here
is a clean reimplementation, with no code taken from them:

- https://github.com/salatmaster/keenetic-mcp/blob/main/docs/rci-api.md (login, paths, error shapes)
- https://github.com/dummylabs/keenetic-cli (MIT; command index derived from the CLI manual)
- https://github.com/nghminh163/keenetic-tfe and https://github.com/st412m/keenetic-mcp (MIT; static
  DHCP binding and `known host` write shapes)
