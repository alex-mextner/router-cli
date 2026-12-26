# ASUS routers (`asuswrt`)

ASUS routers on stock ASUSWRT or Asuswrt-Merlin (RT-, GT-, TUF-, ZenWiFi and AiMesh nodes
that serve the standard web UI). **Verified against fixtures only**: no ASUS router was
available, so every request shape comes from the vendor's own web UI and from what other
open-source clients publish, not from a captured session. Expect to adjust it on the first
real device and report what differs (`router detect --json`).

```
router login --driver asuswrt --host 192.168.50.1 --user admin
router status          # model, firmware, uptime, WAN (`--json` adds Wi-Fi radios and every interface MAC)
router devices         # clients connected now
router leases          # static entries + online DHCP clients
router leases --reserved   # the static DHCP list
router reserve 02:00:00:00:02:09 192.168.50.60 --name camera --dry-run
```

## Detection

GET-only, no login: `GET /Main_Login.asp` must contain the login form's own field names
(`login_authorization`, `login_passwd`) and one of the two login endpoints. The model is the
page's model block (or the `productid` the page prints). The driver is registered before
OpenWrt; no other vendor's page carries these names. The `Server: httpd` header and the AiCloud
banner are not used: `Transport` returns bodies only.

## Login

The flow is the one the login page's form posts to (not any mention of an endpoint in a
script) and is never guessed. A page whose `login_error_info()` lock state cannot be read is not
logged in to:

| login page names | flow |
| --- | --- |
| `login_v2.cgi` (current firmware) | `POST /get_Nonce.cgi` `{"id": ...}` -> nonce; `POST /login_v2.cgi` with `login_authorization = sha256("user:nonce:password:cnonce")` |
| `login.cgi` (older firmware) | `POST /login.cgi` with `login_authorization = base64("user:password")` |

The legacy flow sends the password base64-encoded (reversible); over plain HTTP anyone on the
LAN path can read it. The v2 flow sends a salted hash. Prefer `--host https://<ip>` where the
router serves it.

The answer carries `asus_token`, a JSON field and a cookie; the cookie is the session. The
driver sends the ASUS app's `asusrouter-` User-Agent (the firmware then answers in JSON) and a
`Referer` (a POST without one is refused with `error_status` 4, 5 or 6).

**Lockout.** The firmware counts bad logins: from the second one it asks for a CAPTCHA, the
5th locks the login for a while (`error_status` 7), the 10th until a factory reset (11). A
legacy login sent to a router that wants the v2 flow is counted as a bad one, which is why
the flow comes from the login page. router-cli therefore:

* sends each password with one login and never resends it automatically (`router login` asks
  again interactively only while the preflight allows another attempt);
* refuses, before any password is sent (and before `router login` prompts for one), a login
  page that reports a lock (7, 11), a CAPTCHA (10), another signed-in admin (9), two or more bad
  attempts on record (the CAPTCHA threshold) or the "one more failure locks it" warning, in any
  spelling (`1`, `true`; a value that is not a flag, an explicit `null` included, is an unreadable state,
  also refused; an absent field means no warning). Log in
  once in a browser to reset the counter;
* reads the flow from the page on every login and stores the flow a login succeeded with
  (`flow` in the credentials entry, like the scheme and port). It refuses the legacy base64 flow
  when the nonce-based one was seen by this driver instance or is the stored flow: a later command,
  a fresh driver and `router login --check` all refuse it. The refusal is a `LoginRefusedError`
  (exit 8): `--check` raises it instead of opening a fresh driver and asking for another password,
  and `router login --list --check` shows `refused (...)`, not `stored-but-failing`. A login
  stored before the field existed has no flow, so its first contact with a legacy page is
  trusted; `router login --refresh` accepts a router whose firmware really changed;
* does not send a password the router rejected a second time in the same run (a later read
  fails with "not logging in again");
* replaces a session the router ended with ONE new login per run, not one per read (also when
  the loss is the first real read after a login): a second lost session is reported;
* signs out a session whose verification read failed (it never counts as logged in);
* signs out a session a failed login may have opened: the one its cookie names, or the whole
  `asus_token` an answer carried when it was cut short (a token cut inside is unusable and the
  router times that session out itself);
* proves a new session with one harmless read (`uptime()`) before `router login` stores it, so a
  token the client cannot send back is not saved as a working login;
* signs out of the session it opened (`GET /Logout.asp`) and leaves another client's alone.
  The firmware allows one admin session, so a signed-in browser can block the login (9).

## Reads

All reads are `POST /appGet.cgi` with `hook=<call>;<call>...` (kind `read`):

| `router` output | hook |
| --- | --- |
| model, firmware, serial, MACs | `nvram_get(productid)`, `odmpid`, `firmver`, `buildno`, `extendno`, `serial_no`, `lan_hwaddr`, `label_mac`, `wan0_hwaddr` |
| Wi-Fi radios (band, channel, SSID, on/off, MAC) | `nvram_get(wl0_hwaddr)` ... `wl3_*` (`hwaddr`, `ssid`, `channel`, `nband`, `radio`) |
| WAN | `nvram_get(wan0_ipaddr / netmask / gateway / dns / lease / proto / state_t)` |
| uptime | `uptime()` (`... (N secs since boot)`) |
| devices | `get_clientlist()` (`isWL` 0 wired, 1 2.4 GHz, 2 5 GHz, 3 second 5 GHz, 4 6 GHz; `isOnline`; `rssi`; `ipMethod`); clients the router only remembers (`isOnline` 0) are skipped |
| static DHCP | `nvram_get(dhcp_staticlist)`, `dhcp_static_x`, `dhcp_hostnames` |

`info().macs` lists the LAN/bridge MAC first, then the label and WAN MACs and each radio's
BSSID, for the identity layer. The firmware prints special bytes in nvram strings as `&#<byte>`
with no semicolon (`<` is `&#60`, `'` is `&#39`, UTF-8 bytes one escape each), and a digit may
follow; the driver decodes them byte by byte (two digits for 32-99, three for 100-255).

Reservations are listed as inactive while manual assignment is off (`dhcp_static_x` is 0). A
value that is neither 0 nor 1 is unknown, not "off": `router leases` then fails saying so (a
lease cannot be called active or inactive; `reservations()`, which `inventory update` and the
read-back of `reserve` use, still reads the list). The leases list has no expiry:
no public client documents a hook for the dnsmasq lease file, so dynamic entries are the online
clients whose `ipMethod` is `DHCP`.

## Writes: static DHCP only

`router reserve` / `router unreserve` start from the live Advanced > LAN > DHCP Server page: they
fetch it, take its apply form (`POST /start_apply.htm`) exactly as rendered (every setting the
command does not touch travels as the page shows it, disabled controls are not sent), and set what
the page's own script sets: `dhcp_staticlist`, the `dhcp_static_x` radio, `action_script=
restart_dnsmasq`. A page without that form means no write.

* The list is rebuilt from the live value. Each untouched row keeps the layout it was read in
  (`<MAC>IP`, `<MAC>IP>DNS` or `<MAC>IP>DNS>HOSTNAME`); a new row uses the name-column layout
  only when other rows or the page's own row-reading script show one, else the short layout,
  which every firmware reads.
* A write is refused unless the live list was returned whole and lossless: every row parsed,
  none with more than four columns, `dhcp_static_x` 0 or 1. A partial answer must never turn
  into "replace all reservations with this one".
* The address must be a host address of the router's LAN, not the router's own, and not reserved
  for another MAC; the MAC is not all zeros.
* `unreserve` leaves "manual assignment" as it was; `reserve` switches it on.
* An apply form that carries `dhcp_hostnames` (older Merlin, names kept apart) is not rewritten.
* The filled form must carry `dhcp_staticlist`, `dhcp_static_x`, `action_script` and `action_wait`
  exactly once with the planned value; a page that renders one of them disabled is not rewritten.
* Just before the apply the list, the form and the router's LAN address and mask are read again;
  the refilled form must submit exactly the fields the plan submits, in order. If anything
  changed since the plan (another admin, SSH, a new subnet, a control now rendered disabled) the
  command stops instead of overwriting it. After the apply the answer is checked (a login page or an error status raises)
  and the list (MAC, IP, DNS; and the name, except that the name of the row the command changed
  is not promised on older firmware, which keeps names apart in `dhcp_hostnames`) and the enable
  flag are read back and compared; a read-back
  with a row that does not parse is not an applied change. Password controls of the live form
  are masked in `--dry-run` output.
* `reserve --name` is also kept as an inventory alias.
* dnsmasq restarts, so DHCP/DNS pause for a few seconds. The plan is marked **unverified**.

Nothing else is written: no Wi-Fi, firewall, port-forward, password or reboot support.

## Not covered

* The CAPTCHA, two-factor and cloud (ASUS account) logins.
* AiMesh topology; mesh nodes show up as ordinary clients.
* Dual WAN: only `wan0` is read.
* Two writers at the very same moment: the unchanged-list check and the apply are two requests,
  so a change made between them is still overwritten. (The form page is fetched before the list,
  so a row added while the page loads is part of the plan.)
* HTTPS on port 8443 or a custom port: use `--host https://<ip>:8443`.

## Sources

Public descriptions only: the login page and DHCP page of the Asuswrt-Merlin web UI (GPL; read
for field names and flow, nothing copied), and the `asuswrt-api` and `asusrouter` clients for
the `appGet.cgi` hooks. The code is a clean reimplementation under this repo's licence.
