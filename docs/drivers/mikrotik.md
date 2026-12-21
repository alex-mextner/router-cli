# MikroTik RouterOS 7 (`mikrotik`)

Driver for MikroTik routers and switches running **RouterOS 7** (hAP, RB, CCR, CRS, CHR), through
the REST API MikroTik documents at
<https://manual.mikrotik.com/docs/developer-guides/rest-api.md>.

> **Verified against fixtures only.** No RouterOS device was available while this driver was
> written. The fixtures follow the field names of MikroTik's CLI reference; a test that passes on
> them proves the parser, not your firmware. If a field differs on your router, open an issue
> with `router raw get <menu>` output (sanitised).

## Set up the router

REST needs a running web service, and a user whose group has the `rest-api` **and** `api`
policies (plus `read`; add `write` only if you want `router reserve`). Give router-cli its own
user instead of `admin`:

```
/user/group/add name=router-cli policy=read,write,api,rest-api
/user/add name=router-cli group=router-cli password="a-long-random-password"
```

Read-only use: `policy=read,api,rest-api`.

REST is served by the `www` service over HTTP and by `www-ssl` over HTTPS. HTTP Basic credentials
travel on every request, so on a LAN you do not fully trust prefer HTTPS
(`--host https://192.168.88.1`). **router-cli does not verify the TLS certificate of a LAN
address** (private, link-local, loopback, `.local`/`.lan`: RouterOS certificates are self-signed),
for every driver, so HTTPS stops passive sniffing but not an active man-in-the-middle; that is
decided in the shared transport, not per stored endpoint, and is not changed by this driver. If
the router answers `403` to `/rest`, REST is switched off on that protocol
(`/ip/service/webserver set rest-plain=yes`, or use HTTPS).

```
router login --driver mikrotik --host https://192.168.88.1 --user router-cli
router status --host https://192.168.88.1
router devices --host https://192.168.88.1
```

The user defaults to `admin`. Credentials are stored like every other driver's and are sent only
to a host this driver recognised or was named for.

**HTTPS-only routers:** `router login --host https://...` records the scheme and port the login
succeeded on, under the router's MAC: later commands (bare `router status`, `diagnose`, after an
address change too) use that endpoint and refuse to fall back to plain HTTP. Every request is
`same_origin_only`: a redirect to another origin is a network error ("redirected to <host>"),
never followed. A request carries the `Authorization` header, so an http->https redirect of the
router itself is not replayed either: for a router that redirects HTTP to HTTPS use
`--host https://<ip>` (the detection probe sends no credentials and does follow the upgrade, so
`router login` with a raw address stores the https endpoint). `router login` also checks that
the identity answer came from the host it asked: it repeats the request **without** credentials
and accepts the login only if that is refused with `401`, so a host that answers regardless of
the header is refused.
A login that is already stored over plain HTTP is not re-recorded by a plain `router login`: switch
it to HTTPS with `router login --refresh --host https://...`. `router diagnose` identifies the box
by its WebFig landing page, so it needs `index-secure=yes` (the default) to be reachable.

## Detection

`router detect` and `router login` find a RouterOS box with **one GET of `/`**: the WebFig
landing page whose `<title>` names RouterOS ("RouterOS router configuration page") and that is not a LuCI page. Nothing is
logged into and nothing but that page is requested. `/rest` itself is not a signature (it answers
a bare `401` any web server could send). A router that serves REST only over HTTPS with
`index-secure=no` answers `/` with `403`: name it with `--driver mikrotik`.

## What it reads

| Command | REST menus |
| --- | --- |
| `router status` | `system/resource` (version, board, uptime, CPU, memory), `system/identity`, `ip/address` (LAN address), `ip/dhcp-client` (WAN: address, mask, gateway, DNS; else the active default route in `ip/route` and the address on its interface that can reach the route's gateway, which also covers static and PPPoE uplinks: an uplink port that also carries a management address for a modem reports no WAN address rather than that one when none reaches the gateway), `ip/neighbor` |
| identity (`RouterInfo`, shown by `status`) | `system/routerboard` (model, serial; absent on a CHR, then the board name is the model), `interface` |
| `router devices` | `ip/arp` (the router's own MACs and the uplink's gateway are left out), `ip/dhcp-server/lease` (bound leases: host name, expiry; a bound lease's address wins over a stale ARP entry), the Wi-Fi registration table |
| `router leases` | `ip/dhcp-server/lease` (`dynamic` or `reservation`; `active` = bound) |
| `router raw get <menu>` | any read-only REST path, JSON; keys that look secret (password, key, psk, token, ...) and code fields (`source`, `script`, `*-script`, `on-event`, `on-up`, `on-down`) are always replaced, whatever the menu is called, `--show-secrets` does not reveal them. A record that looks like an SNMP community or a container variable is replaced too. The path must be plain (`ip/dhcp-client`, with or without `/rest`): dot segments, empty segments and percent escapes are refused |

Wi-Fi clients come from `interface/wifi/registration-table` (the `wifi` / `wifi-qcom` packages),
`interface/wifiwave2/registration-table` (the same package before 7.13) and
`interface/wireless/registration-table` (the legacy `wireless` package; the band comes from
`interface/wireless`). Whichever menu the router does not have is skipped.

`Device.lease_expires` / `Lease.expires` are local timestamps (`2026-12-20T17:59:31`), computed
from RouterOS's *time left* (`9m46s`) when the answer was read, like the other drivers'.

### Router MACs (identity)

`RouterInfo.macs` lists every interface MAC the router reports, **the LAN one first**: the
interface of the first static private address in `ip/address` (the `bridge` in MikroTik's default
configuration, which is the MAC other hosts see in ARP), then the other bridges, then the rest
(Ethernet ports, one BSSID per Wi-Fi interface). Duplicates (VLANs copy their parent's MAC) and
the loopback's all-zero MAC are dropped.

## What it writes

Static DHCP leases only, as a plan (`--dry-run` prints it, nothing is sent without
a confirmed run). Every plan says that its request shape follows the documentation, not a capture
(`verified: false`).

| Command | Requests |
| --- | --- |
| `router reserve <mac> <ip> [--name N]` | the client holds a lease now: `POST /rest/ip/dhcp-server/lease/make-static` `{"numbers": "<id>"}` turns it static **in place** (nothing is deleted), then `PATCH .../lease/<id>` for a different address or a name. No lease for the MAC: `PUT /rest/ip/dhcp-server/lease` `{"address","mac-address","comment"}`. A static lease already exists: `PATCH` with only what changes (address, comment, re-enable); with one static lease per DHCP server the one that has the requested address is meant, and if none has it the command refuses and asks you to `unreserve` first. The same MAC at the same address on two servers (two live leases, or two static leases that both need a change) is ambiguous and refused. Already as asked: no request |
| `router unreserve <mac>` | `DELETE .../lease/<id>` for each static lease of the MAC. **Destructive** (needs `--yes`) |

`server` is left unset, which is RouterOS's `all` (valid on every DHCP server). The name goes in
the lease's `comment`. Reserving an address that another static lease holds is refused; an
address another client holds *dynamically* right now is allowed with a note. A client keeps its
address until it renews or reconnects. The `make-static` body uses `numbers`, RouterOS's name
for the console's unnamed item argument; that request, like the rest, is not captured from a
device.

**Checked again before it writes.** Each lease write is preceded by a read of that record: its
id, MAC, address, server and static/dynamic state (and, for an edit, its comment and enabled
state) must still be what the plan was made from, and a new lease is added only if the MAC still
has the leases it had and nobody else holds the address. Otherwise the command stops with
"changed since this plan was made", having sent nothing (`unreserve` of several leases checks each
before its own `DELETE`). RouterOS reuses record ids, so a stale plan could otherwise rewrite or
delete another client's lease. A small window remains between that read and the write itself.

Record ids come from the router's own answer and are used in a request path only when they have
RouterOS's `*1A` shape.

Not supported (and refused as such): port forwards, firewall, Wi-Fi settings, passwords, reboot,
settings areas. RouterOS exposes all of them over REST; they are not implemented because the
write shapes were not verifiable without a device.

## Known limits

- The transport keeps an HTTP error's status code but not its body. RouterOS answers `400` for
  "this menu does not exist" (no Wi-Fi package, no routerboard), the same code as for a refused
  parameter, so optional reads treat `400` and `404` as "not there" and any other refusal (`403`, a proxy's
  `429`/`503`) as an error.
- Requests of one user run one at a time on the router, and a REST login lasts ten minutes
  (`/user/active` shows `via rest-api`). The driver is stateless: there is no session to close.
- Plain-HTTP Basic credentials can be read on the LAN (see above).
- The API protocol (port 8728/8729) and RouterOS 6 (no REST) are not supported.
