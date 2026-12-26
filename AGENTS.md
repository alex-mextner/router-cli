# router-cli — agent guide

The home router from the command line: Ubee EVW32C cable gateways, OpenWrt, Xiaomi mesh nodes,
Huawei GPON ONT gateways, TP-Link, MikroTik, Keenetic, ASUS and FRITZ!Box routers. Python 3.11+,
fully typed (mypy strict), zero third-party runtime dependencies.

## Run it

```
./bin/router --help
./bin/router doctor                    # credentials, database, OUI table, router reachability
./bin/router devices --json
./bin/router reserve 02:00:00:00:00:01 192.168.0.250 --dry-run
```

## Layout

| Module | Responsibility |
| --- | --- |
| `cli.py` | dispatcher; commands self-register from `commands/`; a failed command is first offered to `_common.explain_failure`; `_GROUPS` is the `router --help` layout |
| `commands/` | one file per subcommand (`NAME`, `SUMMARY`, `run(argv) -> int`); `_`-prefixed files are helpers |
| `commands/_common.py` | shared options (`add_router_args`: `--router`/selector, `--host`, `--driver`, `--user`, `--all`), router/driver/user resolution (`resolve_target` -> `routers.Target`, resolved once per command), `for_each_router` (`--all`), output, and `run_plan` — the ONLY path a write takes; `judge_driver` (a driver named for a host — `--driver`, `ROUTER_CLI_DRIVER`, the login stored for its MAC — against the one whose GET-only probe recognises it) and `explain_failure` (a command that failed with a named driver that is not what answers ends in that verdict and its `router login` fix, not the bare HTTP 403) |
| `commands/_area.py`, `_lists.py` | the generic `show / keys / set k=v` and `show / add / rm / clear` commands |
| `device_selector.py` | device arguments: MAC (any format) / current IP / name or unique prefix, resolved in the local DB |
| `completion.py` | shell completion engine (introspects each command's argparse parser) + bash/zsh/fish scripts |
| `http.py` | `HttpRequest` (read/login/logout/write kinds, optional extra `headers`; per-request flags `replay_on_upgrade` — a POST or header-carrying request an http->https upgrade may re-send —, `same_origin_only` — refuse a redirect to another origin —, `keep_error_body` — the error answer's body on `HttpStatusError.body`), `HttpTransport` (urllib, write gate, path guard, same-host http->https upgrade (plain GETs only unless flagged), unverified TLS for LAN addresses only, opt-in session `cookies` jar bound to one origin, stateless cross-origin redirects), `redact_url` (query and session segments cut from every error text), `DryRunTransport`, request rendering + redaction |
| `htmlform.py` | browser-accurate HTML form model (successful controls), tables, embedded `var x = '{json}'` blobs |
| `drivers/base.py` | `Capability`, `BaseDriver` (unsupported defaults), `WritePlan`/`Deferred`, `execute` |
| `drivers/ubee_evw32c.py` | the Ubee driver: session handling, parsers, write plans |
| `drivers/ubee_areas.py` | the Ubee web UI as data: pages, forms, field maps, apply flags, list pages, Wi-Fi/WPS JSON |
| `drivers/openwrt.py` | OpenWrt via rpcd `/ubus` JSON-RPC (session, luci-rpc, iwinfo, uci) |
| `drivers/miwifi.py` | Xiaomi / Redmi routers and mesh nodes (LuCI JSON API over HTTPS): Wi-Fi clients, node, band, signal, traffic (root node: `xqsystem/device_list`; every node: `wifi_connect_devices`; `merge_clients`); the node's uptime (`status`, `uptime_s`: `uptime_of` on `misystem/status`, behind the admin login); public `topo_graph` (placement / backhaul); read-only. `mesh_health(...) -> MeshReport` (public `init_info` + `topo_graph`, the ARP table and the inventory: per-node model / ROM / mode / root-or-satellite / reachability and ranked findings; what `router mesh` and `router diagnose` call; this file does the I/O, the analysis is `mesh/`) |
| `drivers/huawei_hg8xxx.py` | Huawei GPON ONT gateways (HG8145X6/V5, HG8245, EG8145): login-page probe (`parse_login_page`: model, lock state, login flow), token + base64 + session-cookie login with a one-attempt guard, `new Thing("a", "b")` data-page parser, status/WAN/LAN/DHCP/Wi-Fi/optics/devices/leases; read-only; pages behind the login NOT verified on an HG8145X6 |
| `drivers/tp_link.py`, `tp_link_crypto.py`, `tp_link_legacy.py` | TP-Link web UIs: the modern encrypted-LuCI flow (RSA password handshake, AES-signed requests; stdlib-only crypto in `tp_link_crypto`) and the legacy `/userRpm` UI (Authorization cookie + path token, JavaScript-array pages in `tp_link_legacy`); status, devices, leases, static leases on the modern UI. Verified against fixtures only; `docs/drivers/tp_link.md` |
| `drivers/mikrotik.py` | MikroTik RouterOS 7 REST (`/rest`, HTTP Basic on every request): system, interfaces and MACs, ARP, DHCP leases, Wi-Fi registrations (wifi and legacy wireless), static leases. Verified against fixtures only; `docs/drivers/mikrotik.md` |
| `drivers/keenetic.py` | Keenetic / Zyxel Keenetic NDMS RCI JSON API (challenge-response login: md5 + sha256; ndw4/Argon2-only firmware refused): system, interfaces, hotspot hosts, associations, mesh members, DHCP, static bindings. Verified against fixtures only; `docs/drivers/keenetic.md` |
| `drivers/asuswrt.py`, `asuswrt_login.py`, `asuswrt_dhcp.py`, `asuswrt_values.py` | ASUSWRT / Asuswrt-Merlin: login flow (legacy `login.cgi` or nonce-based `login_v2.cgi`) read from the login page, sent once and stored with the login (a weaker flow than the stored one is refused); `appGet.cgi` hooks (nvram, uptime, client list), DHCP leases, unverified static-lease writes. `asuswrt_login` (login page and answer parsing), `asuswrt_dhcp` (the static DHCP list as data, the form fill) and `asuswrt_values` (how the firmware prints values) are pure; `asuswrt.py` does the I/O. Verified against fixtures only; `docs/drivers/asuswrt.md` |
| `drivers/fritzbox.py` | AVM FRITZ!Box over TR-064 SOAP (port 49000, content-level digest auth) and the public `/jason_boxinfo.xml` (also the probe): device info, LAN hosts, Wi-Fi; read-only. Verified against fixtures only; `docs/drivers/fritzbox.md` |
| `drivers/__init__.py` | driver registry (the order is the detection precedence: specific probes first, `openwrt` last because its probe is the loosest), aliases (unique across drivers), GET-only `detect` (probes share one GET per page). `tests/test_driver_matrix.py` feeds every family's pages to every probe |
| `models.py` | normalized dataclasses + MAC/IP helpers; `Status.uptime_s` (seconds since boot, None when the router does not say) and `format_uptime` are the same on every driver |
| `uptime.py` | pure arithmetic on a router's uptime readings: a boot time per reading, the distinct boots (`boots`), a daily pattern (`daily_time`) — no I/O |
| `durations.py` | `human_duration`: an elapsed time as `3 h 12 min` (`units=1`: `3 h`) — the one wording in every command's text; `models.format_uptime` is the Ubee's own fixed uptime text |
| `durable.py` | fsync the temp file and the directory around `os.replace` (credentials and the address cache write through it) |
| `credentials.py` | `credentials.json` version 2 (0600/0700): keyed by router MAC, no address in it (writes go through `locked()`, a flock; `no_migration()` for the timer and `doctor --no-router`); `macs` (every MAC the router reports), `default` (MAC or name), `pending` / `stale` sections for what an old file could not bind; an entry belongs to the driver it names (`entry_is_for`); optional `scheme`/`port` (the endpoint the login succeeded on), `flow` (the login flow it succeeded with; ASUS refuses a weaker one) and `access_point` (the device said it is a repeater/node: never the default router); optional OS keyrings (item key `driver:<mac>:user`) |
| `credentials_legacy.py` | the one-time version 1 (IP-keyed) -> 2 migration (`migrate`: ARP/ICMP + GET-only probes; bound / stale / pending; backup `credentials.json.v1.bak` 0600; a keyring password is copied before the entry moves) and `heal` (pending entries retried at the next use) |
| `addresses.py` | the disposable address cache (`$XDG_CACHE_HOME/router-cli/addresses.json`, `{mac: {ip, seen_at, via}}`) and `locate`: the verified resolution chain cache -> neighbour table -> inventory history -> subnet sweep -> `discover`; every candidate address must answer ARP/ICMP with one of the router's MACs |
| `routers.py` | a router = MAC identity joined with inventory/netprint (`Router`, `known_routers`); selectors (`matches`/`select`: IP, MAC, name exact/prefix/part, driver, model; ambiguity lists candidates, exit 2); `resolve`/`Target` (`--host` > selector > stored default > gateway); `entry_for_host`, `stored_hosts` (what mesh/discover/diagnose use to find a login by MAC); `candidates` (what `router login` offers: stored + netprint-classified + gateway + driver-probe matches); `learn` (what a login writes to the inventory) |
| `lan/world.py` | the one seam to the live LAN (`WORLD`: neighbour table, `mac_at` one-probe verification, subnet sweep, `discover`, HTTP transport); tests install `tests/fakelan.py` there |
| `inventory.py` | SQLite inventory: router polls and LAN sweeps merged, presence/traffic samples, history, stats, multi-MAC grouping, device identity (brand/product/model/location), expected + offline services, gateway history (`gateway_history`, `gateway_change`), routers' uptime readings (`record_uptime`, `uptime_readings`), the HA JSON contract |
| `mesh/model.py` | Xiaomi mesh health, pure: `InitInfo` / `Topology` (a node's public answers), `AdminFacts` (what a stored login adds), `derive_mode` / `derive_role` (value + CONFIRMED / INFERRED + evidence), `KnownNode`, and the report (`MeshNode`, `MeshFinding`, `MeshReport.to_dict` = the `router mesh --json` contract) |
| `mesh/admin.py` | the admin-only answers (`get_netmode`, `lan_info`, `lan_dhcp`) parsed tolerantly into `AdminFacts`: network mode, the node's own LAN address, DHCP server on/off, each with the raw key it came from |
| `mesh/known.py` | `known_mesh_nodes`: the Xiaomi nodes the inventory (read-only, never created) and the stored logins know, and what the inventory saw on Xiaomi's factory subnet |
| `mesh/rows.py` | probes + known nodes -> one row per node (a silent node is a row: identity and last sighting from the inventory, ARP evidence); which root lists which satellite |
| `mesh/findings.py` | rows -> ranked findings (`assess`): unreachable, router mode, factory subnet, two roots, orphan satellite, renamed / reset, ROM; each with evidence, confidence and next check |
| `fingerprint.py` | inventory data -> netprint `Signals` (incl. HA registry, Moonraker, mesh, SSH-banner, host/gateway facts); announced device ids; `connection` (wired/Wi-Fi, node, band, signal) |
| `_vendor/netprint/` | the device classifier (engine + JSON rules), vendored from github.com/alex-mextner/netprint by `scripts/vendor-netprint.sh` — change it upstream |
| `lan/` | LAN discovery without the router: `netinfo` (interfaces, this host's SMBIOS make/model and OS), `sweep` (ICMP + ARP table), `mdns`, `ssdp`, `netbios` |
| `ha_registry.py` | read-only Home Assistant device registry facts (by MAC, announced device id, host -- also onto a private MAC --, companion-app name; merged across registry devices; areas, firmware) |
| `commands/discover.py` | `router discover`: one sweep of the LAN into the inventory (the 5-minute timer); mesh placement (IPv6 link-local for a node on a shared address), brand-based attribution on IP conflicts, rescan of devices that came back |
| `commands/login.py` | `router login`: with no selector every router `routers.candidates` finds (concise per-router outcomes and summary; `--list` for the table), else the selected / `--host` one; per router a GET-only look first (`_choose_driver`: a driver the user named is checked against the probes, one merely stored is not trusted and the contradiction is printed; `BaseDriver.preflight` refuses a locked / nearly locked / unspeakable login before every password prompt), a router with a stored login skipped and NO login sent to it (`--check` tries it once, `--refresh` / `--password-stdin` replace it), hidden prompt or `--password-stdin` (one router; stdin never re-read), one login per password and a rejected typed password re-prompted for the same router after preflight until the cap/lockout (`MAX_PASSWORD_ATTEMPTS`), store (by MAC, with the MACs `info()` reports) only on success, stale entry at that address removed after success (never displayed), shared Xiaomi password offered, inventory taught |
| `commands/forget.py` | `router forget <router>`: removes a stored login (or a stale / pending one, by its old address); sends nothing |
| `commands/uptime.py` | `router uptime`: the router's uptime now (`BaseDriver.uptime_s`, the cheapest read), its boot time, and the boots earlier readings of that host show (`--record` keeps this one) |
| `commands/doctor.py` | `router doctor`: setup checks; the driver row is `_common.judge_driver` (a driver that is not the one that recognises the host is reported with its fix and never run) and `judge_gateway` (a swapped gateway: its MAC vs the inventory's history of gateway MACs, and the driver that recognises it vs the driver of the last router poll) |
| `commands/mesh.py` | `router mesh`: the table and findings of `drivers.miwifi.mesh_health`, `--json`; exit 0 / 7 (a node silent) / 5 (no node known) |
| `commands/diagnose.py` | `router diagnose`: one read-only, ranked report (findings with evidence, CONFIRMED/INFERRED, next check); ONE adapter to the mesh/inventory/driver modules (try-import, optional) and to stored credentials; keeps the uptimes it reads in an existing inventory (`_remember_uptimes`); docs in `docs/diagnose.md` |
| `commands/watch.py` | `router watch`: bounded foreground ICMP/DNS/carrier probe loop, JSONL log, outage summary; `--summarize PATH`; reads no device (no HTTP, no login), so it has no uptime to keep |
| `diagnostics/` | the engine behind both: `facts` (what a check may look at) + `collect` (host reads, active probes, all behind injectable `System`/`Probes`), parsers (`journal`, `hostnet`, `dhcp` DISCOVER codec + probe, `probes` ICMP/DNS), `link`/`patterns` (flap episodes, peer-vs-local, recurrence), `check_*` (one module per question), `devices`/`check_devices` (stored-credential readouts), `outages` (the watch log), `findings` (the ranked report + JSON) |
| `scan.py` | concurrent port probe (web + connect-only fingerprint ports; SSH banner read) + HTTP title/server/favicon/markers, service health |
| `icons.py` + `data/icon_rules.json` | MDI icon rule engine |
| `oui.py` + `data/oui.tsv.gz` | IEEE MA-L vendor table (shipped; `router oui update` refreshes) |
| `install.py` | agent-skill registration (`router install-skill`) |
| `config.py` | XDG paths, env overrides, default gateway |

## Invariants

- **No read ever GETs a path containing logout/reboot/reset/restore/factory/default/
  upgrade/backup.** `http.check_path` enforces it for every transport, including test fakes.
  The only exception is a `kind="logout"` request (`BaseDriver.end_session`), which may name
  `logout` and nothing else from that list.
- **Close what you open.** On the Ubee the admin session is global to the LAN (an open
  session lets anyone use the admin pages). A driver that had to log in logs out when the
  command ends: every driver goes through `_common.open_driver`/`_common.track`, and
  `cli._dispatch` calls `_common.end_sessions()` in a `finally`. A session the driver found
  already open is someone else's and is left alone. `--keep-session` /
  `ROUTER_CLI_KEEP_SESSION=1` opts out.
- **A login that can lock the device is tried once per password.** The Huawei ONT locks its web
  UI after three bad logins and a login ends the other session of that account. The driver reads
  the login page's counters first, never resends a rejected password automatically, and refuses
  to spend the last spare attempt; `router login` asks again interactively only while that
  preflight allows another attempt (`--password-stdin` makes one attempt).
  Credentials are per driver: `credentials.entry_is_for` keeps an entry saved for one driver
  from being tried on another (and an old IP-keyed entry whose address now answers as another
  vendor is `stale` and never used), and `doctor` never
  runs a configured driver against a host a different driver's probe recognised; a command
  that fails with one (`_common.explain_failure`, from the dispatcher) says the same, with
  the same fix, instead of the old device's bare HTTP 403.
- **A request that carries a credential is re-sent over an http->https upgrade only when its
  driver says so.** The transport replays a plain GET; a POST, a body or a driver header needs
  `replay_on_upgrade` (OpenWrt's `/ubus` calls, whose first request is a POST, and Xiaomi's login
  POST, which a router may redirect alone, set it); OpenWrt's `preflight` also GETs `/`, so `router login` is upgraded before any
  password is sent, and `same_origin_only` refuses a redirect to another
  origin outright (MikroTik: every request, because a foreign host's answer must not verify the
  login; Keenetic: the `/auth` challenge). Every other driver (Huawei, ASUS, TP-Link,
  FRITZ!Box, Ubee) starts with a GET on the shared transport that the detection probe or the
  login page read has already upgraded: a router that redirects only its POST is not followed,
  and the error names `--host https://<ip>`. `router login` keeps the https base detection
  ended on and stores it (scheme and port) with the login.
- **`router login` never asks for a password it will not send.** `BaseDriver.preflight` (GET
  only) runs before every prompt (including a re-prompt after a rejected password) and refuses
  what `login` would refuse; a `--driver` /
  `ROUTER_CLI_DRIVER` the host does not answer to is a usage error; the entry is written only
  after a login that worked, and the prompt is an error rather than an echo when the terminal
  cannot hide input.
- **Uptime is seconds or None, never 0.** `Status.uptime_s` and `BaseDriver.uptime_s()` are
  the same on every driver; a router that does not say has None. `inventory update` records
  the reading as a side effect, and `diagnose` the ones it read with a stored credential (into
  an inventory that exists; it never creates one); neither fails because of it. `watch` reads
  no device and records none.
- **A login belongs to a MAC, never to an address.** `credentials.json` v2 holds no IP; the
  address of a router is found again by its MAC (`addresses.locate`) and every candidate is
  verified (the MAC answering ARP/ICMP there is one of the router's) before it is used: the
  cache never overrides a mismatch, a miss lists the steps that ran. A login stored for one
  driver is not tried on another, a `stale` entry (saved for a device an address no longer
  holds) is never sent anywhere, and a `pending` one (address silent) waits. Commands find a
  login with `routers.entry_for_host` / `Target.entry`, never by address. `--host` /
  `ROUTER_CLI_HOST` stays a raw override that also teaches the cache. `RouterInfo.macs`
  (LAN/bridge MAC first) is how a driver reports the rest of its identity.
- **Nothing the inventory remembers is trusted as an identity.** `routers.candidates` asks which
  MAC answers at an inventory address before offering it; `addresses.locate` verifies every
  candidate (also a swept one; a MAC listed at several addresses is not guessed); a `stale` or
  `pending` entry is never used; a MAC a device merely reports does not take over another
  router's entry; migration marks an entry `stale` when the inventory last saw a different box
  at its address. A redirect to ANOTHER host may not name a logout/reboot/reset page.
- **A stored login pins its endpoint.** `credentials.json` records the `scheme` / `port` the
  login succeeded on (`Entry.base_for(ip)`); `routers.Target.base` and every command use it, and a
  router pinned to https that does not answer is refused (`_common._pinned_refusal`), never
  retried over http. A typed `--host http://...` / `ROUTER_CLI_HOST=http://...` does NOT beat the
  pin: handing the stored password to it is refused (`_common.guard_downgrade`) unless
  `--allow-downgrade` is given (said on stderr). `login --check` follows the same rule.
- **A stored password is sent only to a box detection names as its driver.** `_common.open_driver`
  (every command that logs in), `diagnose` and the Xiaomi mesh collection call
  `_common.require_detected` first: GET-only `drivers.detect` must name the stored driver (a
  driver's own `probe` is not enough: OpenWrt's is a loose LuCI match a same-MAC firmware swap
  still satisfies). `login --check` detects the box right before it sends (`login._require_identified`): a probe that
  timed out or named nothing sends no login. A Xiaomi node reached over its EUI-64 link-local
  address is sent a password only after it is verified (`discover._unverified_node`: the
  neighbour table's MAC and its own init_info / recorded `miwifi_info` agree with the inventory
  MAC); its own stored login is preferred, and the shared mesh password goes only to a MAC that
  a node which logged in with a login stored for it listed this run (`discover._listed_macs`: by
  MAC, never by address; the inventory alone never qualifies; an own login answered with the
  wrong-password code (`miwifi.PasswordRejected`) → the shared one once, any other refusal ends
  the node's turn). A session renewal (a second login request in one command) asks the LAN which
  MAC answers at the address again and refuses anything that is not one of the router's.
- **Router arguments are selectors.** `--router` / the positional router of `login`, `status`,
  `devices`, `uptime`, `doctor`, `forget`: IP, MAC, name, driver, model; ambiguity is an error
  that lists the candidates, `--all` runs on every stored router.
- **Device arguments are selectors.** Anything that takes a device (`reserve`, `unreserve`,
  `alias`, `scan --ip`, `oui`, MAC lists) resolves it with `device_selector` — MAC in any
  format, current IP, or a name/unique prefix — against the local DB only, and gives the
  positional `metavar="DEVICE"` so shell completion offers inventory devices.
- **Drivers never send writes.** A write method returns a `WritePlan`; only
  `commands/_common.run_plan` executes one, and only after `--dry-run` was not given and,
  for `destructive` plans, `--yes` was. `HttpTransport` refuses `kind="write"` unless
  `run_plan` opened it. Logins are `kind="login"`; OpenWrt's ubus reads are `kind="read"`.
- **Writes start from the live page.** Parse the current form, change only the requested
  fields, submit `Form.successful()` — browser semantics: disabled controls, unchecked boxes
  and unclicked buttons are not sent. Never hand-build a field list for a form page.
- **Secrets never reach output unredacted.** Password-type fields, PSKs, RADIUS secrets, WPS
  PINs and ubus session ids are masked in `render_requests`, `to_dict`, `raw get/form` and
  every `show` unless `--show-secrets`. Credentials never go through argv or env.
- **The gateway is never probed by discovery.** `router discover` sends the default gateway
  (and every interface of it, recognised by a neighbouring MAC) ARP and ICMP only — no HTTP,
  no SSDP description fetch, no mDNS/NetBIOS unicast. `Inventory.protected_ips()` lists those
  addresses; `scan --all-online` skips them and `scan --ip` refuses them without `--force`.
  Some gateways (the Ubee) hang when their web server is polled often. The rescan of devices
  that came back online and the Xiaomi topology fetch (IPv6 link-local for a node whose IPv4
  address is shared) skip protected and conflicted addresses the same way.
- **An answer from a shared address is attributed only by content.** On an IP conflict an
  mDNS/SSDP answer goes to the one sharer whose OUI brand is the brand the answer names
  (`discover.attribute`), else to nobody; ICMP/NetBIOS answers from it are never attributed.
- **Sweeps decide who is online.** Once `discover` runs, a router poll no longer changes
  anyone's `online` flag; the machine router-cli runs on is always online.
- **Mesh health logs in only with that node's own stored password.** `mesh_health` /
  `router mesh` read the public `init_info` and `topo_graph`, the ARP table and the inventory.
  By default they also open one admin session per node that has a password stored for exactly
  that node (never another node's; `--no-login` / `login=False` opens none), read, close it, and
  keep the public facts as the fallback. The admin answers other than `misystem/status`
  (`get_netmode`, `lan_info`, `lan_dhcp`) are documented, not captured: `mesh/admin.py` parses
  them tolerantly and anything concluded from them stays INFERRED. Every node is probed on a
  daemon thread under a hard budget
  (a silent node is a row, never a hang); a Xiaomi OUI alone never gets a probe; addresses
  taken from a database or another device's answer are validated before they reach a URL.
- **The inventory JSON contract is stable.** Keys of `inventory list --json` (see
  `inventory.py` docstring) are consumed by a Home Assistant dashboard. Add fields only after
  agreeing with its consumer; never rename or drop one.
- **`router.host` / `RouterInfo.host` is the bare host** (`192.168.0.1`): where the router was
  reached, not an identity (that is `RouterInfo.macs`).
- **Every failure is a `RouterCliError`** subclass with what/why/how and a stable exit code.
- **Stdlib only.** Do not add a runtime dependency.
- **`diagnose` / `watch` change nothing on the network.** `--no-active` sends nothing (no ping,
  query, DISCOVER or login); the gateway is probed by ICMP/ARP only; a DHCP probe is a DISCOVER,
  never a REQUEST; the inventory is opened `mode=ro` and never created (the one write:
  `diagnose` appends the uptimes it read to an inventory that exists, `_remember_uptimes`); a
  stored credential is used only after the driver's GET-only detection recognises the device
  (never on another box), with one login attempt per run. Every probe and OS read goes through
  `diagnostics.system.System` / `collect.Probes`, so tests use fakes (no network, no root).

## Tests run on a fake LAN

`tests/conftest.py` gives every test private config / data / cache directories (so no test can
read or write the owner's `credentials.json` or inventory) and an EMPTY `tests/fakelan.py`
`FakeLan` installed as `lan.world.WORLD`: a test adds devices (`fakelan.add(ip, mac, transport)`
with a Huawei/Xiaomi/... fake transport), moves them (`fakelan.move`: a DHCP renew), silences
them, and reads the probes the tool sent (`fakelan.calls`). Nothing sleeps or touches a socket.
Store a login with `credentials.store(<mac>, ...)`, never by address.

## Test fixtures are synthetic — keep them that way

`tests/fixtures/ubee/*.asp` were generated from a real capture by a sanitizer that is NOT in
this repo: every MAC became `02:00:00:*`, public addresses `192.0.2.0/24`/`198.51.100.0/24`,
keys/serials/names replaced. `test_fixtures_are_synthetic` fails on any other MAC or IPv4.
Never commit a raw page from a real router; if you capture a new page, sanitize it the same
way (including per-octet IP inputs, which the guard cannot see).

`tests/fixtures/huawei/login.asp` is a reduction of a real unauthenticated login page (same
variables and endpoints, synthetic build query, hand-written script). The other Huawei pages
are NOT captures: they are written from the layout third-party tooling documents for the
HG8145V5, so a test that passes on them proves the parser, not the firmware.

## Adding things

- **A command**: drop a module in `commands/` with `NAME`, `SUMMARY`, `run(argv)`. A
  settings page is usually `run = _area.make(NAME, SUMMARY, _area.fixed("<area>"))`.
- **An Ubee setting**: add an `Area` (or a field `F`) in `drivers/ubee_areas.py`. Use
  `router raw form <Page>.asp` to see the fields and the page's JavaScript for the hidden
  apply flags.
- **A router family**: subclass `BaseDriver` in `drivers/`, declare `capabilities`, implement
  a GET-only `probe`, register in `drivers/__init__.py` (before any looser probe: the order
  is the precedence), add synthetic fixtures and tests. A firmware whose session is a cookie
  sets `HttpTransport.cookies` (the Huawei driver does) instead of inventing its own client.
- **A device-classification rule** (category, confidence, model): upstream in netprint
  (`netprint/data/rules/*.json` plus a synthetic fixture), then `scripts/vendor-netprint.sh
  ../netprint` here. Never edit `router_cli/_vendor/` by hand.
- **An icon rule**: `data/icon_rules.json` (first match wins). Only a fallback now: the classifier's icon wins unless the category is unknown;
  a user `icon_rules.json` still beats the classifier.

## Checks

```
uv run --extra dev ruff check .
uv run --extra dev ruff format --check .
uv run --extra dev mypy router_cli
uv run --extra test pytest -q
```

Tests need no router and no network. Read the exit code of pytest itself, not of a pipe:
`pytest -q > /tmp/out.txt 2>&1; echo "PYTEST=$?"; tail -2 /tmp/out.txt`.

Live checks against a real router are GET-only (`status`, `devices`, `leases`, any `show`,
`inventory update`, `scan`) plus `--dry-run` for writes. Do not run a real write against
someone's router to "test" it.
