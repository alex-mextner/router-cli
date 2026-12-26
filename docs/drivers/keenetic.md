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
`detect` reports. A `/auth` that hangs while the host's landing page (`/`) still answers means "not a Keenetic" for
that probe only: detection goes on to the later drivers (OpenWrt). A host that answers nothing at
all is unreachable (a network error), for `detect` and for a probe that runs alone.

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
- **The challenge must come from the router that was asked.** `GET /auth` is sent `same_origin_only`:
  a redirect to another origin is refused, so another host's 401 can never be answered with a real
  login. The router's own http->https redirect of that bodiless GET is followed.
- **One attempt.** The router blocks an address for a while after repeated failed logins, so a
  driver call sends one login request and never resends it automatically; `router login` asks
  again interactively after a rejection.
- **KeeneticOS 5.2+ `ndw4`.** Newer firmware adds a second scheme (SCRAM over SHA3-512 with Argon2id)
  and some builds stop accepting the `ndw2` proof. The Python standard library has no Argon2 and this
  project has no third-party runtime dependency, so only `ndw2` is spoken. A router whose
  `WWW-Authenticate` names `x-ndw4-interactive` and not `x-ndw2-interactive` is refused before any
  password is sent (`router login` says why); a missing `X-NDM-Realm` / `X-NDM-Challenge` header on
  an answer that names ndw2 is a broken answer ("sent no login challenge"), never "ndw4 only". A
  rejected password on a router that offers both says the scheme may be the cause. [INFERENCE] which
  builds are affected comes from a third-party report, not from a device here.
- The user needs the "Web interface" permission. Using a dedicated read-only user is fine for
  every read below; static DHCP writes need write access.
- There is no logout request: sessions are per cookie, not global, so none is left open for the LAN.

## What it reads (GET only)

`router leases` is a display: a router that answers 404 or `{}` for an empty static binding table is
listed with its dynamic leases. `reservations()`, `router reserve` / `unreserve` and every write's
read-back stay strict (a table that cannot be read is an error, never "no bindings"). When the
listing that follows a verified, saved reservation write fails, `router reserve` / `unreserve`
report the verified change and the failed listing separately and exit 0.

| Command | RCI path | Notes |
| --- | --- | --- |
| `router status` (`--json` for radios and mesh members) | `/rci/show/version`, `/rci/show/system`, `/rci/show/interface`, `/rci/show/mws/member` | model, firmware, uptime, WAN address (the interface with `defaultgw`), LAN address (`Bridge0`), radios (channel, band), mesh members |
| `router devices` | `/rci/show/ip/hotspot`, `/rci/show/associations`, `/rci/show/interface` | every connected host (registered-but-offline hosts are left out, as the inventory stamps every polled device as seen; a Wi-Fi station the router marks `authenticated: false` is not connected either, judged per access point; a flag that is not a clear yes/no says nothing); Wi-Fi band from the radio's channel, signal/rate/mode from the live station list |
| `router leases` | `/rci/show/ip/dhcp/bindings`, `/rci/ip/dhcp/host`, `/rci/show/ip/hotspot` | `expires: "infinity"` or a configured binding is a reservation; configured bindings never leased are listed inactive |
| `router leases --reserved` | `/rci/ip/dhcp/host` (+ names from the hotspot list) | static DHCP bindings |

Every list read is strict: only an empty list (`[]`, `{"host": []}`, `{"lease": []}`) is "none". A
blank or null answer, `{}`, a null key, an object of another shape or (for `/rci/ip/dhcp/host`) an
HTTP 404 is an error and nothing is acted on, because a poll that read "no bindings" would clear the
reservations it knows (the dynamic lease list, which is only displayed, also accepts `{}`).
Records without a `mac` (`[{}]`) and a table where no record has a readable MAC are errors too (a
single active host with an unreadable MAC is skipped); a rejected JSON table never echoes the answer, only its shape. [INFERENCE] a router
with no static bindings answers `[]` there; if one answers 404 or `{}` instead, `router leases`
fails with a message naming the path. One reader tolerates it, because being told "none" cannot harm there: the address-conflict check
of `router reserve` (so the first reservation can be made; its write is read back strictly,
including for a second owner of the address). Removing the table's ONLY binding on such a router
is applied but cannot be confirmed (an empty-looking answer is not proof the removal worked), so
nothing is saved and the message says to run `system configuration save` on the router. Client and binding
addresses must be LAN addresses: loopback,
link-local, multicast, reserved and public addresses are dropped (a device keeps its row without an
address; a lease row is skipped; a static binding that has one is an error that blocks the
reservation commands until it is fixed on the router), and `router reserve` refuses such an address
before anything is sent.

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
did not apply is saved. `--dry-run` shows the save request. A save that fails at the network level
(or is answered with an error) says the change is live but NOT saved; when the save got no usable
answer (a timeout or other network error, a 502/503/504 from something in front of the router) it
says it may or may not have been saved, and keeps a network error's exit code. `system configuration save`
writes the router's whole running configuration, not only this binding: another change made on the
router and not yet saved is saved with it (the plan says so in its notes). The command fails when a body holds an `error` status, is not JSON (a proxy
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
