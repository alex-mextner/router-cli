# AVM FRITZ!Box (`fritzbox`)

Read-only driver for FRITZ!Box routers and other FRITZ!OS devices, over TR-064, the SOAP
management interface FRITZ! publishes (`TR-064_First_Steps.pdf` and the per-service documents
on fritz.support).

**Verified against fixtures only.** No FRITZ!Box was available while this was written. The
requests and answers follow FRITZ!'s documents, and the authentication arithmetic reproduces
the worked example in the First Steps document, but a passing test proves the parser, not
your firmware. Report a box that behaves differently at the issue tracker.

## Set the box up

1. Switch TR-064 on: in the box's home-network settings turn on "Allow access for
   applications". It is off by default and nothing on port 49000 answers until then.
2. Use a box user that has the "FRITZ!Box settings" right. The user name is the box's own
   (a name you created, or the one FRITZ!OS shows for a password-only box), not `admin`:

```
router login --driver fritzbox --host 192.168.178.1 --user <box user>
```

`router login` first reads the public device description on port 49000 (GET only) and says
how to switch TR-064 on if the port is closed, before it asks for the password.

## What it reads

| Command | Source |
| --- | --- |
| detection (`router detect`, GET only) | `GET /jason_boxinfo.xml` on the web port; no login |
| `router status` | `DeviceInfo:GetInfo` (uptime), `WANIPConnection` or `WANPPPConnection:GetInfo` (external address, DNS), `LANHostConfigManagement:GetInfo` (box address) |
| `router devices` | `Hosts:GetGenericHostEntry` for every host (address, name, active, Ethernet / 802.11, DHCP or static source), plus `WLANConfiguration:N` associations for the band and link speed |
| `router leases` | the same host list: DHCP hosts are `dynamic` leases with their remaining time, other sources are `static` |
| `router settings show dhcp` / `lan` | `LANHostConfigManagement:GetInfo`: pool, DNS, domain, router address, netmask, reserved addresses |
| `router settings show wifi-2g` / `wifi-5g` / `wifi-6g` | `WLANConfiguration:N:GetInfo` per radio: on/off, SSID, channel (0 = automatic), standard, every network of the band with the guest network marked |

`router status` and `router diagnose` read the same `wan_connections`, `dhcp` and `wifi-*`
shapes as the other gateway drivers.

Wi-Fi passwords (`GetSecurityKeys`) are never requested.

## Identity (MACs)

`info().macs` lists the box's LAN MAC first, then every radio BSSID (guest network included).
The LAN MAC comes from `/jason_boxinfo.xml`, whose `<j:Serial>` field is the box's MAC address
and not a serial number: it is reported as a MAC, and `serial` stays empty. When a login is
stored the BSSIDs of all `WLANConfiguration` services are added; a login that is refused, or a
user without the Wi-Fi right, leaves the public LAN MAC alone. Without `/jason_boxinfo.xml`
(a host given with its TR-064 port) the root device's `serialNumber` in `tr64desc.xml`, which
FRITZ! documents as the device MAC, is used.

## How the requests work

* TR-064 is on port 49000 (HTTP) or 49443 (TLS), not the web port. The driver prefixes the
  path with `:49000` (`:49443` over TLS); a `--host` that already carries a port is used
  as given.
* `tr64desc.xml` supplies each service's control URL. It is accepted only if it is a TR-064
  device description (a `<root>` whose first `deviceType` starts with `urn:dslforum-org:device:`):
  any other well-formed XML a web server returns there ("TR-064 answers" for a UPnP-only router,
  an XHTML page) is refused before `router login` asks for a password. A box that lists its
  services is trusted about them (a service it does not list is never requested);
  FRITZ!'s documented default URLs are the fallback only for a description that lists none. A
  description that lists services but not `DeviceInfo` (every login starts with it) is refused
  by `preflight` too; a control URL given as an absolute URL contributes its path.
* Authentication is the documented **content level authentication**: an `InitChallenge` in the
  SOAP header, then a `ClientAuth` with `md5(md5(user:realm:password):nonce)`, then each
  answer's `NextChallenge` nonce for the next request. It needs only a request body, which is
  why it is used instead of HTTP digest.
* One failed login is one rejected `ClientAuth`: FRITZ!OS rate-limits failures, so the driver
  never retries a rejected fresh nonce, and the instance sends nothing more after it. A nonce
  that was merely stale is retried once.
* There is no server session, so there is nothing to log out of.

## What it does not do

* **No writes.** The authentication nonce changes with every answer, so a request cannot be
  shown by `--dry-run` before it is sent, and FRITZ! publishes no action that ties a MAC to
  an address: `LANHostConfigManagement` documents the DHCP pool, the router address and an
  IP-only `ReservedAddresses` list. Static leases (`router reserve`) are therefore
  unsupported, and `Capability.RESERVE` is not declared.
* **No mesh topology.** `X_AVM-DE_GetMeshListPath` points at a separate mesh-topology
  document; it is not read.
* **Signal strength is not shown as dBm.** TR-064 reports a 0..100 value.
* **A SOAP fault that arrives with HTTP 500** is read: every TR-064 request sets
  `keep_error_body`, and a 500 whose body is a SOAP fault or login challenge is parsed like a
  200's (a fault is a `Tr064Fault` with its `errorCode`, the "Unauthenticated" challenge is
  answered). A 500 with any other body (an HTML error page, even well-formed XML), and 401/503,
  surface as "<service>:<action> failed". [INFERENCE: which status a real box uses for the
  challenge is not seen here.]
* FRITZ!Repeater / Powerline units answer `/jason_boxinfo.xml` too and are detected as
  `fritzbox`, under their own model name (`FRITZ!Repeater 6000`). A model naming a repeater or
  Powerline unit is not treated as a router, whatever services it lists: `router status` has no
  WAN and no LAN router address (`extra.device_kind` says which), the `lan` and `dhcp` areas and
  `router leases` are unsupported, `router devices` and the Wi-Fi areas still read. The role is
  judged from the TR-064 description's model (no extra request); the model `info()` reports is
  boxinfo's, with the description's as the fallback when the web port is silent. What a real
  repeater answers over TR-064 is not verified; the fixture is hand-written.

## Sources

* FRITZ! TR-064 First Steps (authentication, SOAP examples, user rights):
  https://fritz.support/resources/TR-064_First_Steps.pdf
* TR-064 Support: Hosts, DeviceInfo, WLANConfiguration, LANHostConfigManagement,
  WANIPConnection: `https://fritz.support/resources/TR-064_<Service>.pdf`
* The device description (`serialNumber` = device MAC) is chapter 5.1 of First Steps.
