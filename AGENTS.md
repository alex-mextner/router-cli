# router-cli — agent guide

The home router from the command line: Ubee EVW32C cable gateways, OpenWrt, Xiaomi mesh nodes
and Huawei GPON ONT gateways. Python 3.11+, fully typed (mypy strict), zero third-party
runtime dependencies.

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
| `commands/_common.py` | shared options, router/driver/user resolution, output, and `run_plan` — the ONLY path a write takes; `judge_driver` (a driver named for a host — `--driver`, `ROUTER_CLI_DRIVER`, the entry saved in credentials.json — against the one whose GET-only probe recognises it) and `explain_failure` (a command that failed with a named driver that is not what answers ends in that verdict and its `router login` fix, not the bare HTTP 403) |
| `commands/_area.py`, `_lists.py` | the generic `show / keys / set k=v` and `show / add / rm / clear` commands |
| `device_selector.py` | device arguments: MAC (any format) / current IP / name or unique prefix, resolved in the local DB |
| `completion.py` | shell completion engine (introspects each command's argparse parser) + bash/zsh/fish scripts |
| `http.py` | `HttpRequest` (read/login/logout/write kinds, optional extra `headers`), `HttpTransport` (urllib, write gate, path guard, same-host http->https upgrade, unverified TLS for LAN addresses only, opt-in session `cookies` jar), `DryRunTransport`, request rendering + redaction |
| `htmlform.py` | browser-accurate HTML form model (successful controls), tables, embedded `var x = '{json}'` blobs |
| `drivers/base.py` | `Capability`, `BaseDriver` (unsupported defaults), `WritePlan`/`Deferred`, `execute` |
| `drivers/ubee_evw32c.py` | the Ubee driver: session handling, parsers, write plans |
| `drivers/ubee_areas.py` | the Ubee web UI as data: pages, forms, field maps, apply flags, list pages, Wi-Fi/WPS JSON |
| `drivers/openwrt.py` | OpenWrt via rpcd `/ubus` JSON-RPC (session, luci-rpc, iwinfo, uci) |
| `drivers/miwifi.py` | Xiaomi / Redmi routers and mesh nodes (LuCI JSON API over HTTPS): Wi-Fi clients, node, band, signal, traffic (root node: `xqsystem/device_list`; every node: `wifi_connect_devices`; `merge_clients`); the node's uptime (`status`, `uptime_s`: `uptime_of` on `misystem/status`, behind the admin login); public `topo_graph` (placement / backhaul); read-only. `mesh_health(...) -> MeshReport` (public `init_info` + `topo_graph`, the ARP table and the inventory: per-node model / ROM / mode / root-or-satellite / reachability and ranked findings; what `router mesh` and `router diagnose` call; this file does the I/O, the analysis is `mesh/`) |
| `drivers/huawei_hg8xxx.py` | Huawei GPON ONT gateways (HG8145X6/V5, HG8245, EG8145): login-page probe (`parse_login_page`: model, lock state, login flow), token + base64 + session-cookie login with a one-attempt guard, `new Thing("a", "b")` data-page parser, status/WAN/LAN/DHCP/Wi-Fi/optics/devices/leases; read-only; pages behind the login NOT verified on an HG8145X6 |
| `drivers/__init__.py` | driver registry (the order is the detection precedence), aliases, GET-only `detect` (probes share one GET per page) |
| `models.py` | normalized dataclasses + MAC/IP helpers; `Status.uptime_s` (seconds since boot, None when the router does not say) and `format_uptime` are the same on every driver |
| `uptime.py` | pure arithmetic on a router's uptime readings: a boot time per reading, the distinct boots (`boots`), a daily pattern (`daily_time`) — no I/O |
| `durations.py` | `human_duration`: an elapsed time as `3 h 12 min` (`units=1`: `3 h`) — the one wording in every command's text; `models.format_uptime` is the Ubee's own fixed uptime text |
| `credentials.py` | `credentials.json` (0600/0700, keyed by host, `default`; an entry belongs to the driver it names, `entry_is_for`), optional OS keyrings |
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
| `commands/login.py` | `router login`: GET-only look first (`_choose_driver`: a driver the user named is checked against the probes, one merely saved for the address is not trusted; `BaseDriver.preflight` refuses a locked / nearly locked / unspeakable login before the password prompt), hidden prompt or `--password-stdin`, one login, store only on success |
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
- **A login that can lock the device is tried once.** The Huawei ONT locks its web UI after
  three bad logins and a login ends the other session of that account. The driver reads the
  login page's counters first, never retries, and refuses to spend the last spare attempt.
  Credentials are per driver: `credentials.entry_is_for` keeps an entry saved for one driver
  (the Ubee that used to be at the address) from being tried on another, and `doctor` never
  runs a configured driver against a host a different driver's probe recognised; a command
  that fails with one (`_common.explain_failure`, from the dispatcher) says the same, with
  the same fix, instead of the old device's bare HTTP 403.
- **`router login` never asks for a password it will not send.** `BaseDriver.preflight` (GET
  only) runs before the prompt and refuses what `login` would refuse; a `--driver` /
  `ROUTER_CLI_DRIVER` the host does not answer to is a usage error; the entry is written only
  after a login that worked, and the prompt is an error rather than an echo when the terminal
  cannot hide input.
- **Uptime is seconds or None, never 0.** `Status.uptime_s` and `BaseDriver.uptime_s()` are
  the same on every driver; a router that does not say has None. `inventory update` records
  the reading as a side effect, and `diagnose` the ones it read with a stored credential (into
  an inventory that exists; it never creates one); neither fails because of it. `watch` reads
  no device and records none.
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
- **`router.host` / `RouterInfo.host` is the bare host** (`192.168.0.1`), the same key
  `credentials.json` uses.
- **Every failure is a `RouterCliError`** subclass with what/why/how and a stable exit code.
- **Stdlib only.** Do not add a runtime dependency.
- **`diagnose` / `watch` change nothing on the network.** `--no-active` sends nothing (no ping,
  query, DISCOVER or login); the gateway is probed by ICMP/ARP only; a DHCP probe is a DISCOVER,
  never a REQUEST; the inventory is opened `mode=ro` and never created (the one write:
  `diagnose` appends the uptimes it read to an inventory that exists, `_remember_uptimes`); a
  stored credential is used only after the driver's GET-only detection recognises the device
  (never on another box), with one login attempt per run. Every probe and OS read goes through
  `diagnostics.system.System` / `collect.Probes`, so tests use fakes (no network, no root).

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
