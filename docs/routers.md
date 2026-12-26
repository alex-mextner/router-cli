# Routers, identity and addresses

router-cli identifies a router by its **MAC address**. An IP changes (a DHCP renew, a new
lease for a mesh node, a re-numbered LAN); the MAC does not. So a login is stored under the
MAC, `credentials.json` holds no address, and the address is found again by the tool itself,
from a disposable cache.

## Identity

A router is the set of MACs it has on the LAN side: its LAN/bridge MAC (what ARP shows for its
address, the stable id), then its radio BSSIDs and other interfaces (a Xiaomi node: LAN `…:ae`,
radios `…:af`, `…:b0`). A driver reports them in `RouterInfo.macs` (LAN/bridge MAC first);
`router login` also learns the MAC ARP shows and writes everything into `credentials.json`
(`macs`) and the inventory. Any of them names the router.

Its **name** is what you gave (`router login --name attic`), else the name netprint or the
inventory knows it by, else its vendor and model.

## credentials.json (version 2)

```json
{"version": 2,
 "routers": {"02:00:00:00:00:01": {"name": "gateway", "macs": ["02:00:00:00:00:01"],
                                   "driver": "huawei_hg8xxx", "username": "root",
                                   "password": "..."}},
 "default": "02:00:00:00:00:01",
 "pending": {"192.168.0.30": {"driver": "miwifi", "username": "admin", "password": "...",
                              "reason": "192.168.0.30 did not answer", "was_default": false}},
 "stale": {"192.168.0.1": {"driver": "ubee_evw32c", "username": "admin", "password": "...",
                           "reason": "192.168.0.1 answers as a Huawei HG8145X6-6Te (driver huawei_hg8xxx), not ubee_evw32c",
                           "found_mac": "02:00:00:00:00:01", "reported": true}}}
```

Each entry also records `scheme` (and `port`, when not the default) of the endpoint its login
succeeded on, e.g. `"scheme": "https", "port": 8443`: the address moves, the endpoint does not.
Every later command (and `diagnose`) uses it. **A stored https router is never asked over plain
http**: if it does not answer, the command refuses and says so (a Basic / base64 password would
travel in the clear). A typed `--host http://...` / `ROUTER_CLI_HOST=http://...` does not beat the
pin: it is refused unless `--allow-downgrade` is given (said on stderr). `router login --refresh` /
`--password-stdin` with a typed `http://` host is the one way to REPLACE the pin: the new login is
stored with http, and stderr names the old and the new endpoint before the password is sent.

Two more optional fields are written by `router login`, and ignored when absent, unknown or
malformed: `flow` (the login flow the family offered when the password was accepted; only ASUSWRT
has more than one, `legacy` or `v2`) and `access_point` (`true` when the device itself said it is
a repeater, access point or mesh node: a FRITZ!Repeater runs the FRITZ!Box driver). A stored
password is never sent through a login flow weaker than the stored `flow`, by any command or by
`router login --check`; `router login --refresh` is the explicit way to accept a changed router.

0600 in a 0700 directory; the keyring option (`--store keyring`) keeps only the password out
of the file (its item is `<driver>:<mac>:<user>`). `default` is a MAC or a name; unset, it is
the only stored router, else the gateway's.

### Migrating an IP-keyed file

The first read of a version-1 file (keyed by address) looks at each entry once, with ARP/ICMP
and the GET-only driver probes — nothing that logs in:

| the address | the entry becomes |
| --- | --- |
| answers, and the driver saved for it recognises it | a router keyed by its MAC |
| answers, and **another** vendor's probe recognises it (a Ubee entry, a Huawei now) | `stale`: kept, **never used**, not shown as the new router's login, removed after a successful login there (or with `router forget <old address>`) |
| does not answer, or answers ARP but not HTTP | `pending` under the old address, retried at the next use, never silently deleted |

The old file is first copied to `credentials.json.v1.bak` (0600); a password in an OS keyring
is copied to its MAC-keyed item before the entry moves (if that fails the entry stays
`pending`). No password is lost and none is printed.

## Where is it now

`addresses.locate` (the cache is `$XDG_CACHE_HOME/router-cli/addresses.json`, override
`ROUTER_CLI_CACHE_DIR`, entries `{mac: {ip, seen_at, via}}`) stops at the first VERIFIED hit; a
candidate address is verified by asking the LAN which MAC answers there (one ICMP/ARP probe),
and it must be one of the router's MACs:

1. the cached address
2. the kernel neighbour table (an entry whose MAC is the router's)
3. the inventory's address history for its MACs
4. a sweep of the local subnet (ICMP + ARP, only replies carrying a known MAC count)
5. a full `router discover` (mDNS, SSDP)

The common case is step 1 or 2 (milliseconds). The cache is only ever a hint: another device
at the cached address is not the router, deleting the cache breaks nothing. When the address
changed, stderr says `router: <name> moved <old> -> <new>`; when nothing is found, the error
lists the steps that ran. Background callers (`discover`, `mesh`) use steps 1-3 only.

`--host <ip|url>` (and `ROUTER_CLI_HOST`) stays a raw override: no lookup, but the MAC
answering there is learned, so the stored login of that router is used and the cache refreshed.

## Selecting a router

`router <command> [ROUTER]` / `--router ROUTER` (`-r`): the first kind that matches decides.

| selector | matches |
| --- | --- |
| an IPv4 address | the router answering there now (a raw address) |
| a MAC, any case or separator | any MAC of a stored or inventoried router |
| a name | exact (case-insensitive), then a unique prefix, then a unique part |
| a driver name or alias (`miwifi`, `xiaomi`, `huawei`) | the routers of that family |
| a model | a router whose model contains it |

More than one match is an error (exit 2) listing name, MAC, address and driver; it never
guesses. `status`, `devices`, `uptime` and `doctor` take `--all`:

```
== ont-flat (192.168.0.51, huawei_hg8xxx) ==
...
$ router status --all --json
{"routers": [{"name": "ont-flat", "mac": "...", "ip": "192.168.0.51", "driver": "huawei_hg8xxx",
              "exit_code": 0, "result": {...}},
             {"name": "...", "exit_code": 7, "error": {"what": "...", "why": "...", "how": "..."}}]}
```

A router that fails does not stop the others; the exit code is the first failure's. `mesh`
always reads every known node (`--all` is accepted for symmetry).

## `router login`

```
router login --list [--json]       the routers found: name, MAC, address, driver/model, login
router login --list --check        ... and try each stored login once (ok / stored-but-failing)
router login                       log into each in turn
router login <selector>            only these (an IP, a MAC, a name, a driver, a model)
router login --check               try each stored login once; keep a working one, ask again for a rejected one
router login --refresh             ask for a new password where one is stored (the old one is not tried first)
router login <one> --password-stdin   one line of stdin; exactly one router
```

Candidates are the union of: stored routers; inventory devices netprint classifies as router /
access point / network gear; the default gateway; and web hosts whose GET-only driver probe
matches. An address the inventory remembers is only a hint: the LAN is asked which MAC answers
there, and a box that is not the one the inventory described is not offered. Login state:
`none`, `stored` (a login is stored; not tried), `stale`, `stored, not on the LAN`; with
`--check` the stored login is tried once and the state is `ok` or `stored-but-failing`. A stale entry for an earlier device at that address is not shown as the router's login and is removed after a successful login. A login
that cannot be sent at all (a FRITZ!Box entry with no user name) is `incomplete`, never
`stored-but-failing`; `router login --user <name>` completes it. `--list`
alone sends no login (a Huawei login ends the browser's admin session, and a wrong password
spends one of its three attempts). A router netprint recognises but no driver speaks is listed
as `no driver (netprint says: …)` and skipped (an issue link is printed).

For each router it says where the host and driver came from, refuses a locked login before the
prompt, skips a router that has a login stored (no login is sent to it; `--check` tries the stored login, `--refresh` / `--password-stdin` replace it), sends each password with one login (a rejected typed password is asked again after preflight while the driver allows another attempt; stdin is never re-read), stores only on success (the
MACs the router reports included), removes a stale entry at that address, makes the gateway the default, and writes brand, model and
name to the inventory. A Xiaomi mesh shares one admin password: after the first node it asks,
naming each node, whether to try the same password there; each is verified before it is saved.
A stored driver that the probe contradicts is reported and not used; `--check` sends the stored
login only to a box the GET-only probe names again right then (a timeout or an unknown answer sends
nothing). A login stored over https is never sent over a typed `http://` address (`--host`,
`ROUTER_CLI_HOST`) unless `--allow-downgrade` says so. `--name` and
`--password-stdin` are for exactly one router. A stored router that is not on the LAN is
skipped, not an error.

**The MAC must be learnable.** The identity is the MAC ARP shows for the address (router-cli
reads Linux's neighbour table). A router behind another router, reached through a tunnel, or
on an OS router-cli cannot read the table of, shows none: `router login` then says so before it
asks for anything, and no login is stored. A MAC a device merely reports about itself never
takes over another stored router's entry.

The default router is never chosen because it is the only one stored if it is an access point
or mesh node (the family says so, or the device did at login: a FRITZ!Repeater, which logs in
with the FRITZ!Box driver, never replaces the gateway as the default); it is the one `--no-default` / the gateway rules say, else the gateway's MAC
decides.

`router forget <selector>` removes a stored (or stale / pending) login; it sends nothing.
