# TP-Link driver (`tp_link`)

Home routers of TP-Link (and, with the same firmware, Mercusys) that you reach through the web
UI: Archer, TL-WR, TL-WA/TD-W. Driver name `tp_link`, aliases `tplink`, `tp-link`, `archer`.

**Status: verified against synthetic fixtures only.** No TP-Link device was available while the
driver was written. The protocol is implemented from TP-Link's own public web UI JavaScript
(served by the vendor's public emulator pages) and from public third-party descriptions of the
same flows; the parsers are tested against hand-written fixtures in that shape. Treat the first
run on a real router as a test and report what differs (`router detect --json`, the model and
the firmware build).

## Which firmware it covers

| Generation | What it looks like | Login | Covered |
| --- | --- | --- | --- |
| **Encrypted LuCI** (`luci-aes`) | single-page UI, `js/libs/tpEncrypt.js`, URLs `/cgi-bin/luci/;stok=…/admin/…?form=…`; Archer C6 / C80 / A7 and AX-class (2018 on) | RSA-encrypted password, AES-128-CBC bodies, RSA-signed requests with a counter (`seq`) | reads; reservations as a plan |
| **RSA-only LuCI** (`luci-rsa`) | same URLs; `login?form=auth` does not exist | RSA-encrypted password, plain JSON requests | reads; reservations as a plan |
| **Legacy `userRpm`** | frames, `/userRpm/*.htm`, `/dynaform/…`; TL-WR7xx/8xx/9xx, Archer C5/C7 v1–v2 (before 2017) | cookie `Authorization=Basic base64(user:md5(password))`, path token from `LoginRpm.htm` | reads only |

Not covered: Deco and Omada (other APIs), 4G `MR` models, the 2023+ firmware that signs with
SHA-256 / AES-GCM (e.g. some `BE` models), legacy firmware that wants the *plain* password in the
cookie (before about 2012). `router detect` names a router of those families as TP-Link when its
login page is recognised; the login then fails with a diagnosed error instead of guessing.
The model lists above are [INFERENCE] from the firmware generations; the protocol, not the model
name, decides.

## What it reads

`info` (model, firmware, hardware version and the router's MACs: LAN first, then the radios,
then WAN — listed in `RouterInfo.macs`; `router login` stores them with the router's login so a
later address change still finds it), `status` (WAN address / gateway / DNS,
LAN address; **no uptime**: the modern status page only has the WAN connection's uptime, kept in
`extra.wan_uptime_s`, and the legacy page's uptime field is undocumented), `devices` (wired and
Wi-Fi clients, guest network included, band, hostname, lease expiry), `leases`, `reservations`.

| Generation | Pages used |
| --- | --- |
| modern | `admin/status?form=all`, `admin/firmware?form=upgrade`, `admin/network?form=status_ipv4`, `admin/wireless?form=wireless_2g` / `wireless_5g` (radio MAC only if the form carries one), `admin/wireless?form=statistics`, `admin/dhcps?form=client`, `admin/dhcps?form=reservation` |
| legacy | `StatusRpm.htm`, `WlanStationRpm.htm` and `FixMapCfgRpm.htm` (paged), `AssignedIpAddrListRpm.htm` (read once: the page layout on file has no paging [INFERENCE]) |

Reads are strict where a short answer would be taken for a fact. The modern status page must be
an object that carries a LAN/WAN MAC or the LAN address and (for `devices`) at least one client
list (an empty list or `{}` is an empty network): `data: null`, some other object or a page
without client lists is an error, never "no clients", so an inventory poll does not mark everyone
offline. The legacy DHCP table must contain every row its page announces and have rows of the
four documented values (a cut-off page or another width is refused; a page that lists more rows
than it announces is read whole). The legacy status page's MACs are read from their documented array positions only
(LAN `lanPara[0]`, radio `wlanPara[4]`, WAN `wanPara[1]`): the SSID and every other text of
those arrays belong to the router's owner, and a MAC-shaped one would otherwise be stored as an
identity of the router. A reservation shows as a `reservation` lease only at the address its rule
names (a rule moved to a new address lists the new address as an inactive reservation and the
old one as the ordinary lease it still is). Optional pages (firmware, radios, Wi-Fi statistics)
that fail or time out never fail `info` / `devices` (a timeout on the statistics page leaves out the
clients only that page lists: `devices` does not say so, and an inventory poll that relies on this
driver alone would then see them as offline). Text a router (or a DHCP client naming
itself) supplies — host names, model, firmware — has control characters written out as `\x1b`
before it leaves the driver.

Radio MACs: the legacy status page lists the radio's MAC; the modern firmware's wireless forms
are only asked for a `macaddr` / `bssid` / `mac` key and report one if present [INFERENCE: no
capture shows it]. The LAN MAC always comes from the status page.

## Writes

Only on the modern UI: `router reserve` / `router unreserve` as a plan (`--dry-run` shows it).
The request body is AES-encrypted and signed under the session of the moment it is sent, so the
plan shows two "then" steps instead of a request: the plaintext body (`operation=insert|update|
remove`, `new`/`old` as JSON rows, `key`, `index`), and a check. Nothing in a plan carries the
session token. After the write the driver checks the router's `success`, reads the reservation
table back and fails if the change is not in it (some firmware answers success to an insert into
a full table and stores nothing), so `reserve` never reports a write the router dropped. The
shape comes from third-party descriptions, not from a capture: every plan is `verified=False`.
A write that the router **definitely did not do** (an answer with `success: false`, an expiry error
code, HTTP 401/403) raises at once and does **not** read the table back: the read-back could renew
the session with a second login and sign out a browser admin. Only a `remove` whose outcome is
unknown (empty or unreadable answer, a network failure, HTTP 5xx) is read back.
The table is read again just before the write is built (a `remove` names the row's index *now*),
and a `remove` is refused if the row at that MAC is no longer at the address the plan showed.
**The firmware gives no atomicity:** the remove is addressed by row position and has no "only if
this is still that row", so another admin's edit landing between that read and the router
handling the request can still delete a different row. The driver closes what it can (re-read
immediately before, MAC + address checked) and then detects the rest: after a remove (also when the
router's answer is empty, unreadable or lost with the connection: the write is never sent twice)
it reads the table back and fails, naming the rows, if a
reservation other than the requested MAC's has gone. It cannot undo that, and it cannot make the
window zero. The read-back also checks MAC,
address, enabled state and the requested name. The driver never
sends a write itself. [INFERENCE] The RSA-only flavour is read as JSON bodies and its login as
a form, as third-party notes describe; a firmware that wants one format throughout would fail
at the first read, with a diagnosed error. Legacy firmware: no writes.

## Detection (`router detect`, GET-only)

The probe wants positive evidence and sends nothing but GETs:

- the web UI's own script names (`tpEncrypt.js`, `js/su/char.js`, …) on `/`, or on
  `/webpages/login.html` when `/` is a redirect to `/webpages/`;
- or `/userRpm/` / `/dynaform/` paths on `/` (legacy);
- or, when `/` answers HTTP 401, a 401 on `/userRpm/Index.htm` *and* a 404 on a page that does
  not exist (a router that answers 401 to everything says nothing).

Pages of OpenWrt/LuCI (`luci-static`), Xiaomi, Huawei and the Ubee match none of these, and the
registry puts this driver before OpenWrt's loose LuCI probe. The model is read from the page when
it names one (`Archer AX50`, `TL-WR841N`), else `TP-Link router`.

## Login, sessions and lockout

- Modern: `POST /cgi-bin/luci/;stok=/login?form=keys` (the RSA key for the password), `form=auth`
  (a second key and the counter `seq`; if it is absent the router is the RSA-only flavour), then
  `form=login` with `operation=login&password=<RSA hex>&confirm=true`, AES-encrypted and signed
  (`k=<key>&i=<iv>&h=md5(user+password)&s=seq+len(body)`, RSA-encrypted in 53-character
  pieces). The answer carries `stok`; `sysauth` travels as a cookie (`HttpTransport.cookies`).
  **A login counts only when the session works:** the `sysauth` cookie must have arrived and the
  status page must read (and be a status page); otherwise the session is closed again and the
  login fails (exit 10, nothing stored; a router that stops answering during the check is
  exit 7), so `router login` and `router login --check` never
  report or store a password for a session that cannot read. The status page that proved it is
  the one the command goes on to use.
  The AES key and IV are 16 fresh digits per login. Pure-Python AES and RSA live in
  `tp_link_crypto.py` (stdlib only; AES is checked against the NIST SP 800-38A vector).
- Legacy: one `GET /userRpm/LoginRpm.htm?Save=Save` with the cookie (a timeout of the status check that follows is exit 7, not a rejected password); the answer names the
  `/<16 letters>/userRpm/Index.htm` page, whose letters prefix every later path.
- **One attempt per password.** A login is sent once and never resent automatically; `router login`
  asks again interactively after a rejection. The router locks its login after
  repeated bad passwords, and the answer's `failureCount` / `attemptsAllowed` / `remainTime` are
  shown in the error. If the router drops a session that had already answered (HTTP 401/403 or
  an expiry error code) **and the status page the login read is refused as well** (a page
  refused next to a working one is a page this account may not read), the command logs in once
  more with the stored password (**once per command**, so another admin taking over cannot make
  one command evict them repeatedly); a refusal of a session that never worked, or a second
  refusal, is "this page is not available",
  and an optional page (firmware, radios, statistics) never triggers a login at all.
- **Before a renewal the address is looked at again** (the same GET-only identification as
  `router detect`, sent without any cookie, after the refused session has been forgotten locally
  so that not even the end-of-command logout carries it): if what answers is no longer the web UI
  that was logged in to, no new login is sent, and the legacy session cookie is not sent again
  after the page that was refused and the status page probed just before (exit 8; a web server answering HTTP 5xx is
  "restarting", not "replaced"). On the legacy UI the request that was refused had
  already carried the session cookie (a hash of the admin password); the error says so. A
  different TP-Link of the same model taking over the address cannot be told apart here (the web
  UI shows no MAC before login); the stored login is bound to the router's MAC by `router-cli`
  itself, which is what finds the address again.
- **Three kinds of failed login.** A rejected password (exit 8, with what the router counted), a
  locked login (exit 8, for how many seconds when the router says so; recognised by its
  countdown or by an error code that names a lock; nothing is retried, and
  `router login` / `--check` do not ask for another password after it, because a second attempt
  only extends the lock), and an answer that is not
  understood — HTTP 5xx, not JSON, undecryptable, a firmware generation not covered (exit 10,
  "the password may be right: do not retry; report the model"). Error text never carries the
  session token (`;stok=…`, the legacy path token); it is cut out of the URL first.
- **Which dialect is used is decided by the router.** `form=auth` answered `404`, with
  `success: false` and the error code `no such form` / `form not found` / `not found`, or with
  no key means "RSA-only" [INFERENCE: the codes are not from a capture]; a 5xx, a non-JSON
  answer, a lock, any other refusal (`busy`, ...), a half or non-object answer (an empty list is LuCI's empty table and means "no key") or a key that is no usable RSA
  key (under 64 bytes or over 4096 bits, even modulus, exponent under 3 or over 32 bits) stops the login before any
  password-bearing request is sent.
- **The web UI admits one admin.** `confirm=true` is what the browser sends to take over an open
  session, so a login from router-cli may sign out a browser tab of the admin. `router login`
  says so before it asks for the password.
- The session is closed when the command ends (`end_session`: `admin/system?form=logout`, or
  `LogoutRpm.htm`), unless `--keep-session`.
- The password is RSA-encrypted before it leaves the process; the user name is only used for the
  signature's MD5 (the web UI has no user name; `admin`).
- Legacy: the login answer must be the script that sends the browser to `…/userRpm/Index.htm`,
  and the session must then read `StatusRpm.htm` (its `lanPara` array) before the login counts: a
  denial page that links back, or a commented-out script, is a rejected login, so a wrong
  password is never saved as a working one. Every legacy page is accepted only if it defines
  its anchor array (`lanPara`, `wlanHostPara`, `DHCPDynPara`, `DHCPStaticPara`); a 200 answer
  without it (a login page for a dead session) is a refused page, never an empty table that
  `inventory update` would record. The `Authorization` cookie lives in the transport's cookie
  jar, scoped to the router's host, `Secure` under https and bound to the port it was issued for
  (a default port is bound as "port 80", which is how the standard-library jar reads a URL
  without a port, so only port-less URLs match), so a redirect from https to http or to another
  port does not carry it. A redirect to a child host name of the router's name would still match
  that jar's domain rule: stopping a cross-origin redirect is the transport's job. The login's own session is closed
  again when the first page read fails. The legacy requests' `Referer` names
  `/userRpm/Index.htm`, never the path token [INFERENCE: the firmware only compares the host];
  the token itself must be in the URL, so a redirect that carries the URL elsewhere is the
  transport's to stop.
- **Limits of the handshake.** The RSA key the password is encrypted with is fetched from the
  same unauthenticated endpoint and (on HTTPS) the certificate of a LAN address is not checked,
  as everywhere in router-cli. A host that impersonates the router at its address could be
  handed a password-bearing login; the web UI itself has the same property.

## Sources and licence

Protocol facts (URLs, key names, the signature construction, page layouts) come from TP-Link's
public emulator pages and web UI scripts and from third-party write-ups, including the
GPL-licensed `tplinkrouterc6u` client, which was read for facts only. Nothing was copied: the
crypto, the parsers and the session code are written independently for this MIT repository.

## Tests

`tests/test_tp_link.py` runs the driver against `tests/tp_link_fakes.py`, fakes that play the
router's side (they decrypt and verify the signature, the counter, the MD5, the AES body and the
RSA-encrypted password, with throwaway keys generated from a fixed seed) and against the
fixtures in `tests/fixtures/tp_link/` (synthetic MACs `02:00:00:…`, documentation addresses).
