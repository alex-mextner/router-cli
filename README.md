# router

The home router from the command line — every page of its web UI as a command, with
`--json` for agents and Home Assistant, and `--dry-run` for every change so you see the exact
request before it is sent.

```bash
router devices                                   # who is connected right now
router leases                                    # DHCP leases + static reservations
router reserve 02:00:00:00:00:01 192.168.0.250 --name printer --dry-run
router wifi                                      # radios, SSIDs, channels (keys hidden)
router status                                    # model, firmware, uptime, WAN, DOCSIS
router inventory update && router inventory list --json --filter active
router scan --all-online                         # which devices run a web UI, and what
```

## Install

```bash
curl -fsSL https://raw.githubusercontent.com/alex-mextner/router-cli/main/install.sh | bash
router login        # finds the routers on the LAN, asks each admin password, checks it, stores it (0600)
router doctor       # what works, what does not, and how to fix it
```

Python 3.11+ and nothing else: the package has zero third-party dependencies (HTTP is
`urllib`, HTML is `html.parser`, storage is `sqlite3`). The installer also registers
`router` as an agent skill so coding agents find it on their own (`ROUTER_NO_SKILL=1` skips
that), and installs shell completion for bash (and zsh / fish when present;
`ROUTER_NO_COMPLETION=1` skips it):

```bash
router completion bash > ~/.local/share/bash-completion/completions/router
router completion zsh  > ~/.local/share/zsh/site-functions/_router   # a dir in your $fpath
router completion fish > ~/.config/fish/completions/router.fish
```

Completion covers commands, verbs, flags and their choices, and device names, MACs and IPs
from the local inventory database — pressing TAB never sends anything to the router.

## Setting up a new network: commands

In this order, when the router or the mesh behind an address is new. Nothing here writes to a
router; each password gets one login attempt and is never resent automatically.

```bash
router login --list                   # every router found: name, MAC, address, driver, login state (sends no login)
router login                          # logs into each in turn (a Xiaomi mesh: one password, offered for every node)
router login 192.168.0.1 --user root  # or one router: an IP, a MAC, a name, a driver, a model
router detect --host 192.168.0.1      # GET only: which router and driver answer (no login)
router doctor                         # every row fine? each ✗ comes with its fix
router discover                       # sweep the LAN: records the new gateway and the mesh nodes
router inventory update               # the first poll of the new router
router mesh                           # every Xiaomi node: model, ROM, mode, root/satellite, reachable
router diagnose                       # ranked findings; reads uptimes with the logins stored above
router uptime --days 3                # when the router booted; the restarts seen in 3 days
router watch --for 10m                # probe gateway, internet, DNS, link; summary of outages
```

`router login` asks for the password at a hidden prompt (`--password-stdin` takes one line of
stdin). The Huawei password is the web page's one, usually on the ONT's label. The ONT **locks
its login after 3 bad attempts**: router-cli tries each password once, asks again immediately
after a rejected typed password only while it will not spend the last spare attempt, and never
resends the rejected password automatically (`--password-stdin` makes one attempt). A successful
login removes a stale login left at that address by an earlier device. A Huawei login **ends
every other session of that account**, so a browser on its admin pages is logged out. A Xiaomi
login is stored per node (by its MAC): the root too, and `router login` offers the password you
typed for the other nodes.

Then the timers from `contrib/systemd`: the hourly poll is what records the router's uptime
for `router uptime`. The units run `~/.local/bin/router`, so deploy this build there first
(`./install.sh`):

```bash
cp contrib/systemd/router-* ~/.config/systemd/user/
systemctl --user daemon-reload
systemctl --user enable --now router-discover.timer router-inventory-update.timer router-scan.timer
```

## What it actually fixes

**The web UI is the only API.** Consumer gateways like the Ubee EVW32C have no API at all —
thirty-odd `.asp` pages, each with a form that posts to `/goform/<Page>`, validated mostly
by the page's own JavaScript. `router` reads those pages and submits those forms the way a
browser would, so "pin this IP", "open this port" or "turn off WPS" is one command instead
of five clicks through a UI from 2013.

**Writes you can review first.** Every change is computed from the page's *current* form —
never from a remembered field list — and `--dry-run` prints the exact request:

```
$ router reserve 02:00:00:00:00:01 192.168.0.250 --dry-run
DRY RUN - nothing was sent.
plan: reserve 192.168.0.250 for 02:00:00:00:00:01 in static lease slot 8
  note: the page submits all eight slots at once; untouched slots are resent as-is

POST http://192.168.0.1/goform/UbeeLanStaticLease
Content-Type: application/x-www-form-urlencoded

  MacAddStaticLease01MA0=02
  ...
  MacAddStaticLease08MA0=02
  ...
  IpAddStaticLease8IPX=192.168.0.250
  MY_POOL_START_IP=192.168.0.10
  MY_POOL_END_IP=192.168.0.254
  StaticLeaseStatusFlag=0
```

Changes that can cut you off or expose a device (Wi-Fi, LAN address, DHCP off, port
forwards, DMZ, reboot) also need `--yes`. Passwords and keys are redacted in every output unless `--show-secrets`.

**Things you must never do by accident, you cannot do at all.** No read ever touches a
path containing `logout`, `reboot`, `reset`, `restore`, `factory`, `default`, `upgrade` or
`backup` on a GET. There is no factory reset command. The one deliberate exception is the
session logout below, sent as its own request kind that may name `logout` and nothing else.

**It closes the door behind itself.** The Ubee's admin session is *global*: while anyone is
logged in, every device on the LAN can open the admin pages without a password. So when a
command had to log in, `router` logs out again when it ends (success or error). When a
session was already open — someone else is logged in — it reads through that session and
leaves it alone. `--keep-session` (or `ROUTER_CLI_KEEP_SESSION=1`) skips the logout, e.g.
for a burst of commands.

**One JSON shape for every router.** Devices, leases, status and the inventory come out the
same from an Ubee cable gateway and an OpenWrt box, so a dashboard or an agent is written
once.

## Devices, leases, reservations

```bash
router devices --json      # mac, ip, hostname, interface (wifi/lan), band, rssi, online
router leases              # kind: dynamic | reservation | static (device-side static IP)
router reserve <device> [ip] [--name N] [--dry-run]   # no ip: pin its current address
router unreserve <device> [--dry-run]
```

Wherever a command wants a device (`reserve`, `unreserve`, `alias`, `scan --ip`, `oui`,
`wifi-acl add|rm`, `filter mac add|rm`, `lists add|rm` of a MAC list) it takes any of:

- a MAC in any common spelling: `aa:bb:cc:dd:ee:ff`, `AA-BB-CC-DD-EE-FF`, `aa_bb_cc_dd_ee_ff`,
  `aabb.ccdd.eeff`, `aabbccddeeff`, any case;
- a current IP (`192.168.0.25`: the device the inventory has at that address);
- a name — the local alias, the router's host name or any name the inventory has seen —
  case-insensitive, exact match first, then a unique prefix (`router reserve print`). An
  ambiguous name is an error that lists the candidates.

Names and IPs are looked up in the local inventory (`router inventory update` fills it), never
on the router.

On the Ubee a static lease has no name field; `--name` is kept as a local alias in the
inventory instead (and shows up as the device's `hostname` there).

## Settings

Every settings page is an *area* with the same three verbs:

```bash
router dhcp                          # show
router dhcp keys                     # what can be set, with choices
router dhcp set lease_time=7200 --dry-run
router wifi set --band 5g channel=44 --dry-run
router wifi set --band 2g security=wpa-personal psk=... --dry-run --yes
```

| Command | What |
| --- | --- |
| `lan` | LAN address, DNS handed to clients, domain |
| `dhcp` | DHCP server on/off, pool, lease time |
| `wan` | WAN address, gateway, DNS (read-only) |
| `wifi` | radios, SSIDs, mode, channel, width, power, security (`--band 2g/5g`) |
| `wifi-acl` | per-band MAC access control: mode, `add/rm/clear` |
| `wps` | WPS on/off, PBC/PIN mode, press Connect |
| `port-forward` | `list`, `add <ext> <ip> [<int>]`, `rm <n>`, `clear` |
| `filter ip/port/mac` | IP-range, port and MAC filters |
| `firewall` | firewall level, fragment / port-scan / flood protection |
| `dmz` | DMZ host (`set host=192.168.0.50` / `host=off`) |
| `options` | UPnP, multicast, IPSec/PPTP passthrough, WAN ping blocking |
| `parental` | parental control; lists via `router lists` |
| `vpn` | IPSec endpoint, tunnels |
| `nas` | USB sharing: Samba, FTP, DLNA, credentials |
| `telephony`, `cm` | MTA status; DOCSIS channels, levels, provisioning |
| `password` | admin password (prompted; updates the stored one) |
| `reboot` | reboot (always `--yes`) |
| `settings` | every area by name, including raw-field pages (`parental-users`, `vpn-ipsec`, ...) |
| `lists` | every list setting by name (`mac-filter`, `keywords`, `blocked-domains`, ...) |
| `raw` | `pages`, `get <page>`, `form <page>`, `post <page> k=v`, `call <obj> <method>` |

`router raw form <page>` shows every field of a page exactly as a browser would submit it —
the fastest way to add support for a setting this tool does not name yet.

## Inventory and discovery

A router only knows who is connected *now*. router-cli keeps a local SQLite database
(`~/.local/share/router-cli/inventory.sqlite3`, or `$ROUTER_CLI_DB`) that remembers every MAC:
first and last seen, every IP and name it has had, its static lease, the manufacturer (IEEE OUI
registry, shipped, `router oui update` refreshes it), whether the MAC is randomised, the web
UIs `router scan` found on it, what it announces about itself on the LAN, how it is connected,
a presence sample every few minutes and its traffic counters.

Two things fill it:

- **`router inventory update`** polls the router (its client table and static leases) and
  remembers its uptime (`router uptime` turns those readings into restarts). Some
  gateways — the Ubee EVW32C — hang when polled often: run this hourly, not every minute.
- **`router discover`** sweeps the LAN *from this machine* and never talks to the router's web
  server: an ICMP echo sweep with reply TTLs plus the kernel ARP table (presence), mDNS/DNS-SD
  (multicast and direct unicast questions, reverse lookups), SSDP + UPnP descriptions, NetBIOS
  names, the public `init_info` and `topo_graph` of Xiaomi mesh nodes (model, firmware,
  placement), Moonraker's `/printer/info`, a health check of every known web service, a web-UI
  scan of devices that came back online since the last scan, and — with credentials — the
  Xiaomi mesh client list (node, band, signal, traffic). Home Assistant's device registry
  (`--ha-config` / `ROUTER_CLI_HA_CONFIG`, read-only) adds what you already told HA: names,
  rooms, models, firmware — matched by MAC, by a device id the device announces (Cast UUID,
  Yandex Station id, UPnP UDN), by the address in the integration's config (also onto the
  private MAC a Chromecast uses on Wi-Fi), or by the companion app's name. About 10 s; meant
  for a 5-minute timer. Once it runs, sweeps (not router polls) decide who is online, and the
  machine running it is always online.

```bash
router discover [--json] [--ha-config ~/homeassistant]    # the 5-minute sweep
router inventory update [--resolve]      # poll the router (hourly; keeps its uptime too)
router uptime [--days 7] [--record]      # since when is the router up; restarts seen
router inventory list --json [--filter recent|active|all|reserved|new] [--since 24h]
                         [--no-favicons] [--all-interfaces]
router inventory history <device> --json [--days 7] [--bucket 1h]
router inventory stats --json [--days 7]
router scan --all-online --json          # web UIs + fingerprint ports of every online device
router scan --ip 192.168.0.50            # or --ip <mac or name>
router alias 02:00:00:00:00:05 --name "3D printer" --icon mdi:printer-3d
```

The gateway (and any interface of it, recognised by its neighbouring MAC) only ever gets ARP
and ping from `discover`; `scan --all-online` skips it and `scan --ip <gateway>` needs
`--force`. An address two devices answer for (an IP conflict) is detected from the sweeps and
reported by `stats`; an mDNS/SSDP answer from it is attributed only when exactly one of the
devices sharing it has the brand the answer names (a Yandex Station and a Xiaomi node on one
address: the `_yandexio` answer is the Yandex's). A Xiaomi mesh node whose IPv4 address is
shared is asked for its public topology over IPv6 link-local instead (its EUI-64 address).

### What each device is

Every device is classified by [netprint](https://github.com/alex-mextner/netprint) (vendored in
`router_cli/_vendor/netprint`, refreshed with `scripts/vendor-netprint.sh`): ~580 data-driven
rules over the OUI vendor, randomised MACs, host names, mDNS services and TXT records (Apple
model ids, ESPHome, Cast, Yandex, Moonraker, HomeKit...), UPnP descriptions, web titles and
page markers, open ports (a connect-only probe of the ports the rules know: 62078 iOS, 6053
ESPHome, 6668 Tuya, 1961 Yandex, 7125 Moonraker, ...), SSH banners, TTL, NetBIOS, Xiaomi mesh
facts and the Home Assistant registry. Each device gets a `category`, an `icon`, a
`confidence`, the `evidence` behind it, its identity — `brand` (from what the device says,
not only the OUI: a private-MAC Chromecast is Google), `product`, `model`, `model_id`, `os`,
`firmware`, `friendly_name`, `location` (a mesh node's placement, or the Home Assistant room)
— and a `display_name` composed from them: "Google Chromecast «Living room»", "Apple MacBook
Pro 16″ «Sam's MBP»" (the friendly name is shown when it says something the model does not).
`router alias --name` sets the friendly name; `--icon` beats every icon; rules in
`~/.config/router-cli/icon_rules.json` (legacy shape) beat the classifier's icon.

One physical device with several MACs (this machine's Ethernet + Wi-Fi, a TV's two NICs, the
gateway's second interface) is listed once, with every MAC in `interfaces`.

### Wi-Fi topology and traffic (Xiaomi mesh)

A Xiaomi / Redmi mesh in access-point mode knows every Wi-Fi client — node, band, signal — and
per-client traffic counters; the gateway sees bridged Wi-Fi clients as "LAN" and has no
per-client counters. With the mesh's admin password stored, `discover` reads it every run:

```bash
router login --driver miwifi --host 192.168.31.1 --no-default   # the main mesh node
```

The admin password is shared across a Xiaomi mesh, and
`discover` also asks every other node it knows (over IPv6 link-local, so a node whose IPv4
address another device answers for is still reached). Such a node is sent a password only when
it is verified as the node with that MAC (the neighbour table's MAC and its public `init_info`
agree with the inventory) and then only (a) the login stored for that node's own MAC, or (b) the
shared password when a node that logged in with a login stored for it lists its MAC as a mesh
node (a MAC in its node list, or the node a client is associated through; never an address); the
inventory alone never qualifies. So a satellite you stored vouches only for itself: to read a
root that is only reachable over link-local, store a login for the root too (`router login`
on it). A node that fails either check is skipped and named. This does not defend against a device that
copies a real node's MAC as well — the same limit every MAC check on a LAN has. The root node has IPs, names, connected
time and traffic, each node the band and signal of the stations on its own radios. `rssi` is
an estimate (the firmware reports a signal figure, not dBm); no endpoint gives the link rate.

(An access point never becomes the default router. Xiaomi firmware redirects its web API to
HTTPS with a self-signed certificate: router-cli follows that same-host upgrade and does not
verify certificates of private addresses.) Even without a password, every node's public
`topo_graph` gives its placement ("Bedroom" — the `location` field), its backhaul and the
node names used as `connection.via_name`. Without it, `connection` is a heuristic
(`source: "heuristic"`: randomised MAC or phone/IoT category → Wi-Fi, motherboard NIC → wired,
else unknown) and `traffic` is `null`.

### Mesh health (`router mesh`)

Is every Xiaomi node there, and is each doing a mesh node's job? One read-only report:

```bash
router mesh                        # a table of nodes, then ranked findings
router mesh --json                 # the same for agents and dashboards (keys are only ever added)
router mesh --node 192.168.0.20    # also check a node the inventory has not met
router mesh --no-login             # public answers only: never open an admin session
```

One row per node: model, ROM, region, name, **mode** (router or access point), **role** (root or
satellite), whether it answers, when it was last seen. A node that does not answer is a row too,
never an error: its identity comes from the inventory (starred `*`), and the finding carries the
evidence — the failed request, the kernel's ARP state for its address, the inventory's last
sighting and how old the inventory itself is. A `?` marks a conclusion drawn from a heuristic
(`wifi_ap=0` read as router mode was never captured; a satellite whose `child_router` field
disagrees with its topology).

A node is asked for its two public answers (`init_info`, `topo_graph`), plus this machine's ARP
table and the local inventory. The nodes are the Xiaomi devices `router discover` found, the
Xiaomi logins stored by `router login`, every `--node`, and every satellite a reachable root
lists; a device that is only a Xiaomi OUI is never probed.

**With a stored admin login the node is read from inside, too.** A node that has a password
stored for exactly that node (never another node's) gets one admin session, closed again
afterwards: its **uptime** and LAN MAC (`misystem/status`), the **router / access-point
setting** (`xqnetwork/get_netmode`), the node's own **LAN address** and **DHCP server** on or
off (`xqnetwork/lan_info`, `xqnetwork/lan_dhcp`), and its **node list** where `topo_graph` is not
public. The public answers stay the fallback: a node without a stored login keeps them, and a
note in the report names the command that stores one:

```bash
router login xiaomi                                # every Xiaomi node found; the password offered for all
router login --driver miwifi --host 192.168.0.20 --no-default    # or one node by address
```

(The mesh shares one admin password, but a login is stored per node MAC and `router mesh`
only uses the one stored for that very node: run it for every node, the root too.)
`--no-login` never opens a session. `uptime`, `netmode`, `lan_ip` and `dhcp_server` of a node are `null` without
one. Only `misystem/status` (uptime, LAN MAC) was captured from real firmware; the other three
answers are the firmware family's documented shapes, parsed tolerantly (a key it cannot name is
"unknown", never a guess), every fact printed with the `key=value` it came from, and what is
concluded from them is `INFERRED` unless a public answer says the same.

A node that does not answer costs one request, and the whole check ends within
`6 × --timeout + 1` seconds (`3 × --timeout + 1` with `--no-login`).

Findings, most urgent first, each with `evidence`, `CONFIRMED` (read from an answer) or
`INFERRED` (concluded from what was read) and the cheapest `next_check`: a node that does not
answer (a dead root is `critical`), a node in **router mode** — its own NAT and DHCP server on
Xiaomi's factory subnet `192.168.31.0/24` beside the real one, so clients get a lease with no
internet —, a bridged node whose DHCP server is on (admin session), devices the inventory saw on that factory subnet, two roots, a satellite whose root
is gone or does not list it, a node renamed or reset since the inventory last saw it
(placement back to `default`), a ROM change. Exit code: `0` every known node answered, `7` a
known node did not, `5` no Xiaomi node is known.

```json
{"generated_at": "2026-12-17T20:00:00+00:00",
 "inventory": {"last_discover": "2026-10-07T19:21:13+00:00", "last_poll": null, "age_s": 6136727},
 "summary": {"nodes": 2, "reachable": 1, "unreachable": 1, "roots": 1, "children": 1,
             "router_mode": 0, "findings": {"critical": 1, "warning": 2, "info": 1}},
 "nodes": [{"ip": "192.168.0.20", "mac": "02:00:00:00:00:a1", "state": "online",
            "reachable": true, "basis": "inventory", "identity_from": "live",
            "model": "xiaomi.router.rd28", "hardware": "RD28", "rom": "1.0.180",
            "region": "EU", "country": "DE", "name": "second_0002", "placement": "default",
            "mode": "ap", "mode_confidence": "CONFIRMED",
            "role": "child", "role_confidence": "INFERRED", "topo_mode": 3,
            "uptime_s": null, "admin": "skipped", "netmode": null, "lan_ip": null,
            "dhcp_server": null, "last_seen": "...", "last_seen_source": "probe", "evidence": []}],
 "findings": [{"code": "node_unreachable", "severity": "critical|warning|info",
               "title": "...", "evidence": ["..."], "confidence": "CONFIRMED|INFERRED",
               "next_check": "...", "nodes": ["192.168.0.13"]}],
 "notes": ["no Xiaomi admin login is stored for 192.168.0.20: ... `router login --driver miwifi --host 192.168.0.20 --no-default`"]}
```

`admin` is `off` (`--no-login`), `skipped` (no stored login for the node), `failed` or `read`.
`state` is `online`, `unreachable` or `not-xiaomi` (the address answers, but not as one);
`identity_from` is `live`, `inventory` or `guess` (only a Xiaomi OUI or a name says it is a
node). The same check is `mesh_health()` in `router_cli/drivers/miwifi.py` for other commands
(the analysis is the pure package `router_cli/mesh/`).

### The JSON contract

`inventory list --json` is a stable contract (Home Assistant dashboards read it); keys are only
ever added:

```json
{
  "generated_at": "2026-01-01T12:00:00+00:00",
  "last_poll": "2026-01-01T11:00:00+00:00",
  "last_discover": "2026-01-01T11:58:00+00:00",
  "router": {"driver": "ubee_evw32c", "model": "EVW32C-0N", "host": "192.168.0.1"},
  "devices": [{
    "mac": "02:00:00:00:00:05", "ip": "192.168.0.50", "hostname": "3D printer",
    "names": ["3D printer"], "vendor": "AMPAK", "random_mac": false, "interface": "lan",
    "online": true, "first_seen": "...", "last_seen": "...", "reserved_ip": "192.168.0.50",
    "ip_history": [{"ip": "192.168.0.50", "first_seen": "...", "last_seen": "..."}],
    "icon": "mdi:printer-3d-nozzle",
    "services": [{"port": 7125, "scheme": "http", "url": "http://192.168.0.50:7125/",
                  "title": "Moonraker", "server": "TornadoServer/6.2",
                  "favicon_data_url": null, "checked_at": "...",
                  "reachable": true, "http_status": 200, "error": null}],
    "category": "3d-printer", "confidence": 0.99, "label": "Klipper printer (Moonraker)",
    "evidence": [{"source": "ports", "detail": "port 7125 (Moonraker)", "weight": 0.9}],
    "alternatives": [{"category": "raspberry-pi", "confidence": 0.2}],
    "display_name": "3D printer", "pinnable": true, "is_network_gear": false, "is_self": false,
    "connection": {"type": "wifi", "via": "02:00:00:00:00:a1", "via_name": "hall node",
                   "band": "5", "rssi": -58, "source": "miwifi"},
    "traffic": {"rx_bytes": 123456, "tx_bytes": 7890, "rx_rate": 1200, "tx_rate": 300,
                "updated_at": "...", "source": "miwifi"},
    "interfaces": [{"mac": "02:00:00:00:00:05", "ip": "192.168.0.50", "online": true,
                    "name": null, "type": "wifi"}],
    "same_device_as": null,
    "brand": "Snapmaker", "product": "Snapmaker U1", "model": "Snapmaker U1",
    "model_id": null, "friendly_name": "3D printer", "location": "Workshop",
    "os": "Klipper", "firmware": "1.4.1", "oui_vendor": "AMPAK"
  }]
}
```

- `vendor` is the `brand` when one is known (else the OUI vendor); `oui_vendor` is always the
  raw OUI vendor (`null` for a randomised MAC).
- `services[].expected: true` marks a web UI the kind of device is known to serve (a Creality
  printer's `:80`) that no scan confirmed yet; an offline device keeps its services with
  `reachable: false, error: "offline"`. `ip` falls back to the reserved address of a device
  never seen online.

- `pinnable` is false for randomised MACs (a reservation would not survive the next rotation).
- `services[].reachable/http_status/error` come from the last scan or the 5-minute health
  check: `error` is `refused`, `timeout`, `tls`, `reset`, `unreachable` or `http`; a service
  that stops answering stays listed with `reachable: false`.
- `connection.type` is `wired`, `wifi` or `unknown`; `band` is `"2.4"`, `"5"`, `"6"` or null.

`inventory history <device> --json` → `{"mac", "days", "bucket_s", "buckets": [{"t",
"online_ratio", "samples", "rx_bytes", "tx_bytes"}]}`: the share of sweeps in each bucket that
saw the device (`null` when no sweep ran) and the bytes counted in it (`null` without traffic
data).

`inventory stats --json` → `{"online_now", "online_avg", "per_hour": [{"t", "online",
"samples"}], "top_traffic": [{"mac", "display_name", "rx_bytes", "tx_bytes"}], "network_gear":
[{"mac", "ip", "display_name", "category", "role", "online"}], "unexpected_network_gear",
"ip_conflicts": [{"ip", "macs", "flips", "source"}], "sweeps", "since"}`. `role` is `gateway`,
`mesh-node` or `other`: a non-zero `unexpected_network_gear` means someone plugged in another
router or access point.

`scan` only ever sends a GET for `/` and for the favicon to each open web port (HTTPS first on
the usual TLS ports, certificates not verified — LAN devices are self-signed); fingerprint
ports are connect-only, except that the first line an SSH server sends by itself (its banner:
"SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13") is read. Favicons are stored as `data:` URLs capped
at 32 KiB.

### Timers

`contrib/systemd/` has user units: `router-discover.timer` (every 5 min),
`router-inventory-update.timer` (hourly router poll, which also records the router's uptime for
`router uptime`) and `router-scan.timer` (every 6 h):

```bash
cp contrib/systemd/router-* ~/.config/systemd/user/
systemctl --user daemon-reload
systemctl --user enable --now router-discover.timer router-inventory-update.timer router-scan.timer
```

## Diagnosing a network

```bash
router diagnose                  # ranked findings: evidence, CONFIRMED/INFERRED, next check
router diagnose --no-active      # send nothing; read the journal, the NIC and the neighbour table
router diagnose --json           # the same, machine-readable (docs/diagnose.md)
router watch --for 10m           # probe gateway / internet / DNS / carrier, then summarise
router watch --summarize ~/.local/share/router-cli/watch.jsonl
```

`diagnose` finds what the router's admin pages do not: a link that drops at the same time
every night (the other end of the cable restarts), a second DHCP server handing out leases in
a foreign subnet (a router or mesh node in router mode), a router in factory configuration
answering on the wire, a mesh node that is gone, a swapped gateway, loss and latency, DNS. With
a password stored by `router login` it also reads the gateway's and the Xiaomi nodes' own
uptime, WAN/optics state, DHCP server and Wi-Fi radios; without one it asks for nothing. The
uptimes it reads are kept in the inventory (one that exists) with the hourly poll's, so
`router uptime` finds the restarts in them.
`watch` is a bounded foreground probe log (ICMP, DNS, carrier) that shows what fails together
and whether outages recur at one time of day; it reads no device. Neither changes anything on
the network. See [docs/diagnose.md](docs/diagnose.md) for the flags, privileges, JSON schema
and the catalogue of findings.

## Credentials, routers and addresses

A router is its **MAC address**, not its IP. `router login` finds the routers on the LAN,
asks for each admin password (getpass — never argv or the environment), verifies it by
logging in once, and writes `~/.config/router-cli/credentials.json` keyed by MAC:

```json
{"version": 2,
 "routers": {"02:00:00:00:00:01": {"name": "gateway", "macs": ["02:00:00:00:00:01"],
                                   "driver": "ubee_evw32c", "username": "admin",
                                   "password": "..."}},
 "default": "02:00:00:00:00:01"}
```

`macs` lists every MAC the router reports (LAN/bridge first, then its radios); any of them
names it (a device cannot take another stored router's MAC over by reporting it). The file holds **no address**: where the router is now is found again by its MAC
(next section). The directory is 0700, the file 0600, and `router` refuses to read the file if
it ever becomes group- or world-readable. `default` (a MAC or a name; unset: the only stored
router, else the gateway's) picks the router when none is named. You may write the file by
hand. `router login --store keyring` puts the password in the OS keyring instead (Secret
Service via `secret-tool`, the macOS keychain, or Windows Credential Manager); a password in
the file always wins. `router forget <router>` forgets a stored login; it sends nothing to the
router. What a login learns (MACs, brand, model, the `--name` you gave) goes into the
inventory, so `router inventory list` shows it.

**An old IP-keyed file is migrated once.** The first read looks at each address with ARP/ICMP
and the GET-only driver probes: an entry whose driver still recognises its device is moved to
that device's MAC; an entry whose address now answers as another vendor (the Ubee that became
a Huawei ONT) is kept as `stale` with the reason, **never sent to the new box**, and is not
shown as the new router's login; it is removed after a successful login there (or sooner with
`router forget <old address>`); an address that does not answer is kept as `pending` and retried
at the next use. Nothing is deleted and no password is lost: the old file is copied to
`credentials.json.v1.bak` (0600) first.

A login needs a MAC: the one ARP shows for the router's address (Linux's neighbour table). A
router that shows none (behind another router, through a tunnel, on macOS / Windows, where
router-cli cannot read it) cannot be logged into, and `router login` says so before it asks.
The only stored router is the default unless it is an access point / mesh node.

### Which router, and where it is now

Every command that talks to a router takes one **selector**, positional (where the command has
no other positional) or `--router`: an IPv4 address, a MAC (any of the router's, any case or
separator), a name (exact, then a unique prefix or part), a driver name or alias, or a model.
More than one match is an error that lists them (name, MAC, address, driver) and exits 2; it
never guesses. Without a selector: `--host` / `ROUTER_CLI_HOST` (a raw address, which also
teaches router-cli the MAC answering there), the stored default, the gateway. `status`,
`devices`, `uptime` and `doctor` take `--all` (one section per stored router; `--json`: one
object with a result or an error per router); `mesh` always reads every node.

The address comes from a **disposable cache**, `~/.cache/router-cli/addresses.json`
(`ROUTER_CLI_CACHE_DIR`): `{mac: {ip, seen_at, via}}`. Each lookup verifies it against the LAN
and stops at the first verified hit: the cached address (one ARP/ICMP probe: the MAC answering
there must be the router's), the kernel neighbour table, the inventory's address history, a
sweep of the subnet (accepting only replies carrying a known MAC), a full `router discover`.
When the address changed it says so (`router: xiaomi-main moved 192.168.0.103 -> 192.168.0.110`);
when nothing is found it lists the steps that ran. Deleting the cache breaks nothing, and a
cached address never overrides a MAC mismatch: another device at that address is not the router.

Drivers log in by themselves when there is no session, and log out again when the command
ends (see "It closes the door behind itself" above; `--keep-session` keeps it open). On the
Ubee the admin session is global, so while anything else is logged in, reads work without
any stored credentials — and router-cli leaves that other session alone.

A stored login belongs to ONE driver family. When the driver a MAC's entry names is not the
one whose GET-only probe recognises the host (a hand edit, a firmware swap), `router` never
uses the entry's user or password with another driver, and `router doctor` says so with the
fix (`router login --driver <new driver> --host <host> --user <user>`), instead of failing with
the old driver's HTTP 403 — so does any other command that fails with it (`router status`,
`router uptime`, ...): it ends in the same diagnosis, with the same fix, and the 403 as its
cause. `router login` says where the host and the driver it uses came from, and a driver
saved for the router that the probe contradicts is reported and not used.

Routers with exotic logins (captchas, JavaScript-computed tokens) could be supported by
capturing the session with a real browser (e.g. `agent-browser` or Chrome) — that would be the
way to write such a driver. None of the supported families needs it: the Ubee is a plain form
login, OpenWrt a JSON-RPC one, Xiaomi a hashed password and a token, and the Huawei ONT a
one-time token plus a base64 password and a session cookie (firmware variants that encrypt
the login, or ask for a verification code or the device serial number, are refused with that
reason).

## Supported routers

| Router | Driver | Status |
| --- | --- | --- |
| Ubee EVW32C-0N / EVW32C-0S (cable gateway, Broadcom firmware) | `ubee_evw32c` (alias `ubee`) | every page mapped; reads verified live; writes built from live forms, verified against captures |
| OpenWrt with LuCI (rpcd `/ubus` JSON-RPC) | `openwrt` | status, devices, leases, reservations, port forwards, uci areas; verified against fixtures only |
| Xiaomi / Redmi routers and mesh systems (LuCI JSON API; access-point mode too) | `miwifi` (alias `xiaomi`) | read-only: Wi-Fi clients, mesh node, band, signal, connected time, per-client traffic, the node's uptime (`router status`, `router uptime`, behind its admin login), and `router mesh` health of every node (model, ROM, mode, root/satellite, reachability); verified on a 2-node Mesh System AX3000 NE (firmware 1.0.148 and 1.0.180) |
| Huawei GPON ONT gateways: HG8145X6, HG8145V5, HG8245, EG8145 (EchoLife) | `huawei_hg8xxx` (aliases `huawei`, `hg8145`, `echolife`) | read-only: status, uptime, WAN, LAN/DHCP, Wi-Fi radios, GPON optics, connected devices, leases. Detection verified live on an HG8145X6-6Te (GET-only: its unauthenticated login page, whose own script defines the login flow implemented here); the login itself and the pages behind it are NOT verified on that firmware: they follow the flow and layout documented for the HG8145V5 |

The five drivers below were written from the vendors' public protocol documentation and
reference material, with **no real device to test against: they are verified against synthetic
fixtures only** (the same standing as the OpenWrt driver). Each has a page with what it reads,
what it writes, how it logs in and what is not verified:

| Router | Driver | Reads / writes | Page |
| --- | --- | --- | --- |
| TP-Link Archer / TL-WR (modern encrypted web UI and the legacy `/userRpm` UI) | `tp_link` (aliases `tplink`, `tp-link`, `archer`) | status, devices, DHCP leases, static leases; static-lease writes on the modern UI only | [docs/drivers/tp_link.md](docs/drivers/tp_link.md) |
| MikroTik RouterOS 7 (REST API) | `mikrotik` (aliases `routeros`, `ros`) | system, interfaces, ARP, DHCP leases, Wi-Fi registrations; static DHCP leases | [docs/drivers/mikrotik.md](docs/drivers/mikrotik.md) |
| Keenetic / Zyxel Keenetic (NDMS RCI JSON API) | `keenetic` (aliases `zyxel`, `ndms`, `netcraze`) | system, interfaces, hosts, associations, mesh members, DHCP; static DHCP bindings | [docs/drivers/keenetic.md](docs/drivers/keenetic.md) |
| ASUS routers (ASUSWRT / Asuswrt-Merlin) | `asuswrt` (aliases `asus`, `merlin`) | nvram, uptime, client list, DHCP leases; static DHCP writes follow the web UI's form and are unverified | [docs/drivers/asuswrt.md](docs/drivers/asuswrt.md) |
| AVM FRITZ!Box (TR-064 SOAP) | `fritzbox` (aliases `fritz`, `avm`) | read-only: device info, LAN hosts, Wi-Fi; no user name default (`--user` is the box's own user) | [docs/drivers/fritzbox.md](docs/drivers/fritzbox.md) |

`router drivers` prints the full capability matrix in detection order (a family's probe runs
before OpenWrt's, which is the loosest and always last); `router detect` identifies a host
without logging in. A cross-driver test feeds every family's own pages to every probe, so no
driver claims another vendor's router.

### Huawei ONT gateways

`router detect` recognises one from its unauthenticated login page (GET only): a login form
with a `ProductName` of the HG8xxx / EG8xxx families (`HG8145X6-6Te`) or Huawei's own assets
(`/Cuscss/login.css`, `x.X_HW_Token`). `router doctor` names it, says when the driver saved
for the address is another one (typically `ubee_evw32c` after a gateway swap) and, for the
default gateway, when its MAC is not the one the inventory recorded (`router discover`) or the
driver that recognises it is not the one the last `router inventory update` polled — the
router was replaced. It never runs the stale driver against the new box.

Store its login, then look (every command after the first needs no password again):

```bash
router detect --host 192.168.0.1       # GET only: "Huawei HG8145X6-6Te -> driver huawei_hg8xxx"
router login --driver huawei_hg8xxx --host 192.168.0.1 --user root   # asks for the password
router doctor                          # every row ok; the gateway row asks for `router discover`
router discover                        # records the new gateway
router inventory update                # the first poll of the new box (the hourly timer does it too)
router doctor                          # clean: the swap is recorded and the new router polled
router status                          # model, firmware, uptime, WAN connections, GPON optics
router uptime                          # since when it is up, restarts seen in earlier readings
router devices ; router leases ; router dhcp ; router lan ; router wan ; router wifi
router settings show optical
```

`router login` looks before it asks: with GET requests only it checks which router answers
(a driver stored for the router does not outvote it; a `--driver` the host does not answer to
is refused), and, on a Huawei, what the login page says about its own state — a locked or
nearly locked login, or a login flow router-cli cannot speak, is reported **before** the
password prompt, so nobody types a password that would not be sent. The password is hidden
(or one line of stdin with `--password-stdin`, for exactly one router); a terminal that cannot
hide it is an error. It sends each password with one login, stores the entry only if that
worked (a rejected password is never resent automatically; a wrong typed password is asked for
again while the driver allows it), and logs out again.

Read-only: nothing here writes (`reserve`, `reboot`, ... answer "unsupported", exit 6). Things to
know before you run it against a box you depend on:

- **A login ends any other session of that account.** Logging in from router-cli logs a
  browser on the admin pages out. The driver closes the session it opened when the command
  ends; a timer such as `router-inventory-update.timer` therefore logs in and out each run.
- **The login locks after 3 bad attempts** (`errloginlockNum` on the login page). router-cli
  tries each password once and never resends it automatically; after a rejected typed password
  it checks the counter and asks again only while it will not spend the last spare attempt (it
  says how many bad attempts are on record). A login in a browser resets the counter. A locked
  login is not even tried.
- **User name and password** are the ones of the web UI (often `root` and a password printed
  on the device label, but ISP firmware varies: pass `--user`). They go through getpass, never
  argv.
- **Not verified on an HG8145X6**: the login itself (its flow is read from the live login
  page's own script, but no password was ever sent to that box) and every page behind it
  (device info, WAN, LAN/DHCP, WLAN, optics, LAN users). Their paths and the
  `new Thing("a", "b")` row layout follow what third-party tooling documents for the HG8145V5 /
  HG8145X7; rows are matched by class or field name, a section that differs is listed under
  `extra.unavailable` of `router status`, and a page that is not the documented one is a
  diagnosed error (exit 10), not a traceback.
- Some firmware binds the login token to one TCP connection; `router` opens one per request, so
  such a login is reported as rejected. Firmware that serves its login page only over TLS on
  another port (HG8145X7 style) is not recognised.

### Uptime and restarts

`router status` says the same thing on every driver: `uptime_s` (whole seconds since the router
booted, `null` when it does not say — never 0) and `uptime_text` in `--json`, and "since
<boot time>" in the text. A router's uptime counter remembers its restarts, so one reading is
enough to see a restart at 03:00, however late it is taken: `router uptime` prints the uptime,
when the router booted, and the boots that earlier readings show.

```bash
router uptime                       # the default router: booted 03:00:07 (5 h 12 min ago)
router uptime --days 14 --json      # 14 days of readings; {"history": {"boots": [...], "restarts": 3,
                                    #   "daily_at": "03:00"}}
router uptime --host 192.168.0.20 --driver miwifi --record    # a Xiaomi node, kept in the inventory
```

The readings are in the inventory: `router inventory update` (the hourly timer) records one per
poll for the default router, and `--record` adds one for any router, e.g. from a timer of its
own. Two readings that disagree about the boot time (reading time minus uptime, within
90 s plus 0.2% of the time between them) are a restart between them, and when the boots in the
window fall within ten minutes of each other's time of day on three or more days `router
uptime` says so ("the boots fall around 03:00 on 3 different days"): a schedule — the router's
own restart timer, a power timer, the ISP. Two restarts between two readings count as one, and
a step of this machine's clock looks like a restart of every router at once.

### Adding a router

A driver is one module in `router_cli/drivers/` that subclasses `BaseDriver`, declares its
`capabilities`, and fills in the normalized models (`Device`, `Lease`, `Reservation`,
`Status`, ...). Writes return a `WritePlan` — the exact requests — never send anything
themselves. Register it in `drivers/__init__.py` (the registry's order is the detection
precedence: put a loose probe last), add a GET-only `probe()` so `router detect` recognises it,
and add synthetic page fixtures plus tests. A firmware that keeps its session in a cookie sets
`HttpTransport.cookies` (the Huawei driver shows how). See `AGENTS.md` for the module map and
the Ubee driver as the reference implementation (its whole UI is data in
`drivers/ubee_areas.py`).

## Exit codes

`0` ok · `2` bad usage · `3` needs `--yes` · `4` unknown command/driver/key · `5` no such
lease/rule/entry · `6` this router cannot do that · `7` router unreachable · `8` not logged
in / login rejected · `9` `router diagnose --fail-on` matched a finding · `10` router answered something unusable.

## Requirements

Python 3.11+. Linux, macOS or Windows. A machine on the router's LAN.

MIT.
