# `router diagnose` and `router watch`

Two commands for the question "why does my network misbehave?" when the router's own admin
pages say nothing. Both are read-only: nothing is changed on the network or on a device.

- **`router diagnose`** looks at everything this host can see once and prints *ranked
  findings*: what is wrong, the evidence (timestamps, quoted log lines), whether the finding
  is **CONFIRMED** (observed) or **INFERRED** (concluded from what was observed), the
  cheapest next check, and whether *you* have to do something outside router-cli.
- **`router watch`** probes the gateway, the internet, DNS and the NIC's carrier for a bounded
  time, writes a timestamped log and, on exit, summarises outages, what failed *together*
  (and so what the common cause is) and outages that recur at the same time of day.

```
router diagnose                    # everything, active probes included (journal: last 7 days)
router diagnose --no-active        # send nothing at all: read what the host already has
router diagnose --since 14d --json # a longer journal window, machine-readable
router watch --for 10m             # probe every 5 s for 10 minutes, then summarise
router watch --summarize ~/.local/share/router-cli/watch.jsonl   # re-read a log
```

## `router diagnose`

| flag | meaning |
| --- | --- |
| `--since AGE` | journal window: `30m`, `24h`, `7d`, `2w` (default `7d`; a nightly pattern needs at least 3 nights; reading costs about 3 s per day of journal) |
| `--no-active` | send **nothing**: no ping, no DNS query, no DHCPDISCOVER, no login; read only local state |
| `--no-login` | keep the active probes but never log in to a device, even with a stored credential |
| `--iface IF` | diagnose this interface (default: the default route's) |
| `--target IP` | also ping this address and report it when it is down (repeatable) |
| `--fail-on warning\|critical` | exit 9 when a finding at least that severe exists (default: exit 0 whenever the diagnosis completed) |
| `--json` | the report as JSON (schema below) |

Exit codes: `0` the diagnosis completed (the findings are the output, not a failure); `9`
`--fail-on` matched; `2` a bad argument.

### What it reads and sends

| source | passive | active only |
| --- | --- | --- |
| default route, addresses, neighbour table (`ip -j`), sysfs carrier counters, `ethtool` | yes | |
| kernel + NetworkManager journal (`journalctl -k` lines and NM carrier/DHCP lines) | yes | |
| NetworkManager's DHCP lease, `/etc/resolv.conf`, `resolvectl` | yes | |
| the local inventory (opened read-only; **never created**) | yes | |
| ICMP bursts (10 echoes, 0.2 s apart) to the gateway, the DHCP server, LAN resolvers, mesh nodes, `1.1.1.1`, every `--target` | | yes |
| DNS A queries (3 names) to the local stub and every resolver | | yes |
| on-link pings (3 echoes) to factory-default router addresses `192.168.31.1`, `192.168.1.1`, `192.168.2.1`, `192.168.8.1`, `10.0.0.1`, `10.0.1.1` | | yes |
| one DHCPDISCOVER (it only asks: nothing is configured, no lease is requested) | | yes |
| the mesh and device modules, with stored credentials (below) | | yes |

The gateway is probed by ICMP and ARP only. The one HTTP request router-cli sends to it from
`diagnose` is the GET-only identity check that precedes a login with a stored credential.

**What it keeps.** An uptime a device reports (see *Stored credentials*) is appended to the
local inventory, next to the readings `router inventory update` takes every hour; `router
uptime` turns those readings into the restarts the device had, so the nightly 03:00 restart
is found even when `diagnose` runs at noon. Only an inventory that already exists is written
to (it is never created), and a failed write never fails the diagnosis. `router watch` reads
no device (no HTTP, no login), so it keeps no uptime.

**Privileges.** Nothing needs root except the DHCP probe, which must bind UDP port 68. Without
it the probe is reported as `dhcp.probe-limited` (info) with the exact fix, and the journal
analysis still finds second DHCP servers by the leases this host took. Run
`sudo -E router diagnose` once to enable it. Reading the kernel's link messages needs
membership of the `adm` or `systemd-journal` group; without it the journal check is
`degraded` and says so.

### Stored credentials add evidence, never a requirement

With a credential stored by `router login` the report also contains what the devices say about
themselves; without one nothing is asked and nothing is reported missing (the `device-login`
check shows `skipped`).

| device | what is read | becomes |
| --- | --- | --- |
| the gateway (any driver: `status()`; Huawei `huawei_hg8xxx`: also optics, WAN list, `dhcp`, `wifi-2g`, `wifi-5g` areas) | uptime, WAN connection status, GPON optical link and light level, LAN DHCP server on/off, Wi-Fi radios on/off | `device.reboot-matches-link-drop`, `device.recent-reboot`, `wan.down`, `optics.*`, `dhcp.gateway-also-serves`, `device.readout` |
| each Xiaomi node (via `mesh_health(login=True)`, a password stored for exactly that node) | mode (router / access point), uptime | `mesh.*` findings, `device.readout`, a node's reboot against the link drops |

Safeguards: one login per device (a driver whose session the router ended mid-run may send one
replacement login, ASUSWRT only after its first login verified), read-only pages, logged out again;
any read that succeeds after the login counts as a device read, whether or not it reports an uptime; the stored driver's
GET-only detection (`router detect`) must name the stored driver for the device first — a credential stored for another box is
**never tried** (the login of the router with the MAC answering at that address is the only one
looked up; an old IP-keyed entry for the Ubee the ISP swapped for a Huawei is `stale` and never
used) and is reported as a degraded
`device-login` check; a refused login is one attempt, never repeated in the same run (the
Huawei locks after 3 bad attempts). A Huawei login ends other sessions of the same account
(an open browser tab on its admin pages is logged out) — use `--no-login` to avoid that.

**To enable the authenticated checks** run `router login`: it finds every router on the LAN,
prompts for each password and stores the login under the router's MAC (`--no-default` keeps
your default router unchanged; see [routers.md](routers.md)):

```
router login                                                          # every router found
router login --driver huawei_hg8xxx --host 192.168.0.1 --user root   # or just the ONT
router login xiaomi                                                   # or every Xiaomi node
```

### The report

Findings are ordered by severity (`critical`, `warning`, `info`), then CONFIRMED before
INFERRED, then newest evidence first. `rank` 1 is what to look at first.

```
#2  CRITICAL CONFIRMED dhcp.foreign-lease
    enp4s0 took 2 lease(s) in a foreign subnet (192.168.31.0/24): a second DHCP server answered
    evidence:
      - 2026-12-16 18:25:16  NetworkManager: ... dhcp4 (enp4s0): state changed new lease, ...  [journal]
    next check: find the box serving 192.168.31.0/24: ...
    needs you: something outside router-cli has to change
```

### JSON (`--json`), schema 1

Keys are only ever added; none is renamed or dropped.

```
{
  "schema": 1,
  "generated_at": "2026-12-17T22:57:38+01:00",
  "since": "7d",                          // the --since text
  "active": true,                         // false with --no-active
  "network": {"interface": "enp4s0", "address": "192.168.0.56", "subnet": "192.168.0.0/24",
              "gateway": "192.168.0.1", "gateway_mac": "02:00:00:00:00:fe"},   // null when unknown
  "summary": {"critical": 2, "warning": 7, "info": 1},
  "checks": [{"name": "link-journal", "status": "ran", "detail": "584 relevant journal lines ..."}],
                                          // status: ran | degraded | skipped | unavailable
  "findings": [{
    "rank": 1,                            // 1 = most important
    "id": "dhcp.foreign-lease",           // stable id, see the catalogue
    "severity": "critical",               // critical | warning | info
    "title": "...",
    "confidence": "CONFIRMED",            // CONFIRMED | INFERRED
    "owner_must_act": true,               // something outside router-cli has to change
    "source": "diagnose",                 // or inventory | inventory-history | mesh-health | device-login
    "next_check": "...",
    "evidence": [{"at": "2026-12-16T18:25:16+01:00", "source": "journal", "text": "..."}]
                                          // "at" is null when the line has no moment
  }]
}
```

Checks (`name`): `link-nic`, `link-journal`, `dhcp-journal`, `dhcp-probe`, `factory-gateways`,
`subnets`, `dhcp-servers`, `reachability`, `dns`, `inventory`, `gateway-identity`, `mesh`,
`mesh-health`, `device-login`.

### Finding catalogue

`own` = `owner_must_act`. Severity in brackets varies with the evidence.

| id | severity | confidence | own | meaning |
| --- | --- | --- | --- | --- |
| `link.carrier-down` | critical | CONFIRMED | yes | no carrier on the NIC right now |
| `link.flaps` | critical (3+ in 24 h) / warning / info (one) | CONFIRMED when the journal settles who did it, else INFERRED | unless this host did it | carrier lost N times; the network manager reacting *after* the kernel with no local trigger before it means the link partner dropped it |
| `link.recurring-outage` | critical (5+ days) / warning (3-4) | CONFIRMED | yes | the same time of day on several days (±90 s), with the typical Down/Up sequence and the days it was absent |
| `link.flap-burst` | critical (5+) / warning | INFERRED | yes | several drops within 30 minutes, with leases taken in a foreign subnet nearby |
| `link.parameters-changed` | warning (speed/duplex drop) / info | INFERRED | if a drop | the link came back slower or with other flow control |
| `link.slow` | warning | INFERRED | yes | negotiated below what the NIC supports (bad cable pair) |
| `link.half-duplex` | warning | CONFIRMED | yes | half duplex with auto-negotiation on |
| `link.errors` | warning | INFERRED | yes | damaged frames in the NIC counters |
| `link.clean` | info | CONFIRMED / INFERRED | no | nothing lost in the window: the wire is ruled out |
| `dhcp.foreign-lease` | critical | CONFIRMED | yes | a lease in a subnet that is not this LAN's: a second DHCP server (a router or node in router mode) |
| `dhcp.rogue-server` | critical | CONFIRMED | yes | the live DISCOVER drew an OFFER outside this LAN |
| `dhcp.multiple-servers` | warning | CONFIRMED | yes | several servers answer, or are named by the leases |
| `dhcp.no-offer` | warning (a lease is held) / info | INFERRED | no | no server answered the DISCOVER |
| `dhcp.single-server` | warning (not the gateway) / info | CONFIRMED | no | one DHCP server is a single point of failure |
| `dhcp.probe-limited` | info | CONFIRMED | yes | the live probe could not run (privilege); how to allow it |
| `network.factory-gateway` | warning / critical | CONFIRMED | yes | a router in factory configuration answers on this wire (`192.168.31.1`, ...) |
| `network.second-subnet` | warning | INFERRED | yes | another NIC sits in a different private subnet |
| `network.foreign-neighbours` | warning | CONFIRMED | yes | devices on this wire live in another subnet |
| `net.gateway-unreachable` / `-lossy` / `-slow` | critical / warning-critical / warning | CONFIRMED | yes (not slow) | the gateway's reachability and latency |
| `net.internet-unreachable` / `-lossy` / `-slow` | critical / warning-critical / warning | CONFIRMED | yes (not slow) | beyond the gateway (suppressed when the gateway is down) |
| `net.host-unreachable` | critical (the DHCP server) / warning | CONFIRMED | yes | the DHCP server, a LAN resolver or a `--target` does not answer |
| `dns.resolvers` | critical (none answers) / warning | CONFIRMED | when none answers | resolvers that fail, flake or crawl |
| `inventory.stale` | info (over 1 day) / warning (over 7 days) | CONFIRMED | no | the inventory is old; its "online" is not news |
| `gateway.swapped` | warning (info once a sweep recorded it) | CONFIRMED | no | the gateway's address answers from another MAC: the ISP box was replaced |
| `mesh.node_unreachable` | critical | CONFIRMED (INFERRED on the inventory's word only) | yes | a known Xiaomi node does not answer (the same id with `--no-active`, from the inventory alone, and with active probes, from `mesh_health`) |
| `mesh.node_router_mode` | warning | CONFIRMED / INFERRED | yes | a node runs router mode: its own DHCP and NAT on the factory subnet |
| `mesh.<code>` | as the mesh module says | as it says | non-info | every other finding of `mesh_health`, under the `code` it has in `router mesh --json` (`node_renamed`, `child_without_root`, `rom_changed`, `two_roots`, ...) |
| `device.expected-offline` | warning (3+) / info | CONFIRMED | yes | devices seen in 90 % of a week's sweeps are offline |
| `service.down` | warning | CONFIRMED / INFERRED | yes | a web service of an online device fails its health check |
| `device.reboot-matches-link-drop` | warning | CONFIRMED | yes | a device (credential) booted inside a link drop: the drop was the device rebooting |
| `device.recent-reboot` | info | CONFIRMED | no | a device restarted in the last 24 h |
| `wan.down` | critical | CONFIRMED | yes | the gateway reports its internet connection as not up |
| `optics.link-down` / `optics.weak-signal` / `optics.overload` | critical / warning / warning | CONFIRMED | yes | GPON link status and light level (weak at or below -27 dBm, overload at or above -8 dBm) |
| `dhcp.gateway-also-serves` | warning | CONFIRMED | yes | the gateway's DHCP server is on although this host's lease comes from another |
| `device.readout` | info | CONFIRMED | no | what each device reported about itself |

### The sibling adapter

`commands/diagnose.py` has one adapter that reaches into other modules. It expects
`router_cli.drivers.miwifi.mesh_health(*, timeout, budget, login, ...)` (`report.nodes`,
`report.findings` with `code`, `severity`, `title`, `evidence`, `confidence`, `next_check`),
`router_cli.inventory.Inventory.gateway_change(mac)` and, for the gateway, any registered
driver's `probe`, `status()` and `read_area(name)`. Each part is optional; when one is absent
the report falls back to the inventory-only checks and marks those findings
`"source": "inventory"`.

## `router watch`

```
router watch [--for 10m] [--interval 5] [--log PATH | --no-log] [--target IP ...]
             [--iface IF] [--json]
router watch --summarize PATH [--json]
```

Every `--interval` seconds (at least 1, default 5), for `--for` (at most 24 h, default 10
minutes), in parallel: one ICMP echo to the gateway, `1.1.1.1`, the DHCP server, LAN
resolvers, mesh nodes and each `--target`; one DNS query to the local stub and the first
upstream resolver; and the NIC's carrier. ICMP, DNS and sysfs only: no HTTP, no login.
Transitions print to stderr as they happen (`DOWN` after two failed probes, at once for the
carrier; `UP` with the length). Ctrl-C and SIGTERM end the run with the summary and exit 0.
No daemon: run it by hand around a problem, or from a timer.

The log defaults to `<data dir>/watch.jsonl` and is appended to by every run; it grows one line
per probe (about 30 MB a month at 5 s with 5 targets): delete or rotate it.

### Log format

One JSON object per line; `rtt` is milliseconds, `err` only on failures. Unreadable lines are
skipped and counted.

```
{"ts":"2026-12-17T03:00:11.204+01:00","target":"gateway:192.168.0.1","ok":false,"rtt":null,"err":"timeout"}
```

`target` is `<kind>:<address or interface>`; kinds: `carrier`, `gateway`, `internet`,
`dhcp-server`, `resolver`, `dns`, `node`, `target`.

### The summary

An *outage* is a run of failed probes (two in a row; one for `carrier`); samples more than 120 s
apart are different runs and no outage spans them. An *incident* groups outages that overlap;
its `common` cause is the shallowest layer that failed (`carrier` → `gateway` →
`dhcp-server` → `internet` → `resolver` → `dns` → `node` → `target`), always INFERRED.
`patterns` are outages recurring at the same time of day on 3+ days of the whole log history.

`--json`, schema 1 (keys are only ever added): `schema`, `log`, `from`, `to`, `samples`,
`skipped_lines`, `targets[{target, samples, answered, loss_pct, rtt_ms{min,avg,max,p95},
outages}]`, `outages[{target, start, end, duration_s, failed_probes, recovered}]`,
`incidents[{start, end, duration_s, targets, simultaneous, common, cause, confidence}]`,
`patterns[{kind, at, spread_s, days, absent_days}]`, `history{samples, days}`, `notes`.

Exit codes: `0` (also after Ctrl-C); `2` a bad argument or an unwritable log; `5`
`--summarize` of a log that does not exist.

## Limits

- One host's view: a device that only this host cannot reach looks the same as a dead one.
  A second wired host dropping at the same second proves a shared upstream.
- Who restarted a device is only known with its credential (uptime); otherwise the report
  says the *other end* did it, never which device.
- The journal must still hold the window; a log rotated away is "unavailable", not "clean".
- A recurrence needs 3 distinct days; the report says so when the window is shorter.
- Time of day is the local clock; a DST change moves the cluster by an hour, which the
  ±90 s tolerance does not follow.
