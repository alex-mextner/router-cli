"""check_dhcp — who hands out addresses here, and is anything else pretending to be a router?

Evidence comes from four places, strongest first: the OFFERs a DHCPDISCOVER draws (active), the
leases this host took according to the journal, the kernel's neighbour table (what answered
ARP on this wire, however foreign its address), and the host's own addresses and routes.

- ``dhcp.foreign-lease``       a lease in a subnet that is not this LAN's: a second DHCP server
- ``dhcp.rogue-server``        an OFFER in a foreign subnet, seen live
- ``dhcp.multiple-servers``    several servers answer (live) or are named in the leases
- ``dhcp.no-offer``            nobody answered a DISCOVER although this host runs on a lease
- ``dhcp.single-server``       one server, and what happens when it is down
- ``dhcp.probe-limited``       (info) the live probe could not run, and how to let it
- ``network.factory-gateway``  a router in its factory configuration answers on this wire
- ``network.second-subnet``    another NIC or route sits in a different private subnet
- ``network.foreign-neighbours`` devices on this wire that live in another subnet
"""

from __future__ import annotations

import ipaddress

from ..durations import human_duration
from . import dhcp
from .facts import FACTORY_GATEWAYS, Facts, day_clock, vendor_text
from .findings import CheckStatus, Evidence, Finding, capped, evidence_at, iso
from .hostnet import IfaceAddress, Neighbour
from .journal import JournalFacts, LeaseEvent

NOTHING_CONFIGURED = "nothing was configured: a DISCOVER only asks"
MAX_QUOTED_LEASES = 4


def check_dhcp(facts: Facts) -> tuple[list[CheckStatus], list[Finding]]:
    statuses: list[CheckStatus] = []
    findings: list[Finding] = []
    for step in (_leases, _probe, _factory, _subnets, _servers):
        got_statuses, got_findings = step(facts)
        statuses += got_statuses
        findings += got_findings
    return statuses, findings


def factory_hint(network: ipaddress.IPv4Network) -> str | None:
    """Which kind of router uses ``network`` out of the box, if it is one of the well known."""
    for address, label in FACTORY_GATEWAYS.items():
        if ipaddress.IPv4Address(address) in network:
            return (
                f"{network} contains {address}, the factory-default address of {label}: "
                "a router in router mode or not yet configured"
            )
    return None


# ── what the journal says ────────────────────────────────────────────────────
def _leases(facts: Facts) -> tuple[list[CheckStatus], list[Finding]]:
    journal = facts.journal
    if journal is None or journal.error:
        reason = journal.error if journal else "the journal was not read"
        return [CheckStatus("dhcp-journal", "unavailable", str(reason))], []
    analysis = dhcp.analyse_leases(journal.leases, facts.network)
    findings = [
        _foreign_finding(facts, analysis, network, runs)
        for network, runs in _by_network(analysis).items()
    ]
    findings += _servers_in_leases(journal, analysis)
    return [_lease_status(journal, analysis)], findings


def _lease_status(journal: JournalFacts, analysis: dhcp.LeaseAnalysis) -> CheckStatus:
    detail = f"{analysis.total} lease(s) in the journal"
    if analysis.ambiguous:
        detail += "; no network had a clear majority, so none is called foreign"
    return CheckStatus("dhcp-journal", "degraded" if journal.caveat else "ran", detail)


def _by_network(
    analysis: dhcp.LeaseAnalysis,
) -> dict[ipaddress.IPv4Network, list[dhcp.ForeignRun]]:
    grouped: dict[ipaddress.IPv4Network, list[dhcp.ForeignRun]] = {}
    for run in analysis.foreign:
        grouped.setdefault(run.network, []).append(run)
    return grouped


def _foreign_evidence(
    facts: Facts,
    analysis: dhcp.LeaseAnalysis,
    network: ipaddress.IPv4Network,
    leases: list[LeaseEvent],
) -> list[Evidence]:
    addresses = ", ".join(sorted({lease.address for lease in leases}))
    usual = analysis.total - sum(len(run.leases) for run in analysis.foreign)
    lines = [
        Evidence(
            f"{len(leases)} lease(s) in {network} ({addresses}) between "
            f"{day_clock(leases[0].at)} and {day_clock(leases[-1].at)}, against {usual} in "
            f"the usual {analysis.reference}",
            source="journal",
        )
    ]
    picked = leases if len(leases) <= MAX_QUOTED_LEASES else [*leases[:2], *leases[-2:]]
    lines += [evidence_at(lease.at, lease.line.quote(), "journal") for lease in picked]
    named = sorted({lease.server for lease in leases if lease.server})
    if named:
        lines.append(Evidence(f"handed out by {', '.join(named)}", source="journal"))
    hint = factory_hint(network)
    if hint:
        lines.append(Evidence(hint, source="factory-defaults"))
    if facts.network == network:
        lines.append(Evidence(f"this host is in {network} right now", source="ip addr"))
    return lines


def _foreign_finding(
    facts: Facts,
    analysis: dhcp.LeaseAnalysis,
    network: ipaddress.IPv4Network,
    runs: list[dhcp.ForeignRun],
) -> Finding:
    leases = sorted((lease for run in runs for lease in run.leases), key=lambda x: x.at)
    return Finding(
        id="dhcp.foreign-lease",
        severity="critical",
        title=(
            f"{facts.iface} took {len(leases)} lease(s) in a foreign subnet ({network}): "
            "a second DHCP server answered on this LAN"
        ),
        evidence=capped(_foreign_evidence(facts, analysis, network, leases), "lines"),
        confidence="CONFIRMED",
        next_check=(
            f"find the box serving {network}: a router or mesh node in router mode (switch it "
            "to access-point/bridge mode) — `router diagnose` with the live DHCP probe (as "
            "root) names its address, and the real DHCP server's log shows whether it saw "
            "those requests"
        ),
        owner_must_act=True,
    )


def _servers_in_leases(journal: JournalFacts, analysis: dhcp.LeaseAnalysis) -> list[Finding]:
    if len(analysis.servers) < 2:
        return []
    lines = []
    for server, count in sorted(analysis.servers.items(), key=lambda item: -item[1]):
        last = [lease for lease in journal.leases if lease.server == server][-1]
        text = f"{server}: {count} lease(s); latest {last.line.quote()}"
        lines.append(evidence_at(last.at, text, "journal"))
    return [
        Finding(
            id="dhcp.multiple-servers",
            severity="warning",
            title=f"{len(analysis.servers)} different DHCP servers handed this host leases",
            evidence=tuple(lines),
            confidence="CONFIRMED",
            next_check="two DHCP servers on one LAN hand out conflicting pools, gateways and "
            "DNS: disable DHCP on all but one",
            owner_must_act=True,
        )
    ]


# ── the live probe ───────────────────────────────────────────────────────────
def _offer_text(offer: dhcp.DhcpOffer) -> str:
    offered = f"offered {offer.offered_ip}"
    if offer.network:
        offered += f"/{offer.network.prefixlen}"
    bits = [offered]
    if offer.routers:
        bits.append(f"gateway {', '.join(offer.routers)}")
    if offer.dns:
        bits.append(f"DNS {', '.join(offer.dns)}")
    if offer.lease_s is not None:
        bits.append(f"lease {human_duration(offer.lease_s)}")
    return f"DHCPOFFER from {offer.who}: " + ", ".join(bits)


def _foreign(offer: dhcp.DhcpOffer, facts: Facts) -> bool:
    """An offer outside this LAN: its address, or the gateway it names, is not in our subnet."""
    network = facts.network
    if network is None:
        return False
    try:
        if ipaddress.IPv4Address(offer.offered_ip) not in network:
            return True
    except ValueError:
        return False
    named = [r for r in offer.routers if r != "0.0.0.0"]
    return bool(named) and all(ipaddress.IPv4Address(r) not in network for r in named)


def _probe(facts: Facts) -> tuple[list[CheckStatus], list[Finding]]:
    if not facts.active:
        return [CheckStatus("dhcp-probe", "skipped", "--no-active: no DISCOVER was sent")], []
    result = facts.dhcp
    if result is None:
        return [CheckStatus("dhcp-probe", "unavailable", "no interface or MAC to probe on")], []
    if result.status == "unavailable":
        return [CheckStatus("dhcp-probe", "degraded", result.reason)], [_probe_limited(result)]
    detail = f"{result.sent} DISCOVER(s) sent, {len(result.offers)} server(s) answered; "
    status = CheckStatus("dhcp-probe", "ran", detail + NOTHING_CONFIGURED)
    return [status], _offer_findings(facts, result)


def _probe_limited(result: dhcp.ProbeResult) -> Finding:
    return Finding(
        id="dhcp.probe-limited",
        severity="info",
        title="The live DHCP probe could not run: rogue servers show up in the journal only",
        evidence=(Evidence(result.reason, source="dhcp-probe"),),
        confidence="CONFIRMED",
        next_check=result.hint or "re-run with the needed privilege",
        owner_must_act=True,
    )


def _offer_findings(facts: Facts, result: dhcp.ProbeResult) -> list[Finding]:
    offers = result.offers
    if not offers:
        return [_no_offer(facts, result)]
    stamp = iso(facts.now)
    lines = [Evidence(_offer_text(o), at=stamp, source="dhcp-probe") for o in offers]
    foreign = [o for o in offers if _foreign(o, facts)]
    if foreign:
        return [_rogue(offers, foreign, lines)]
    if len(offers) >= 2:
        return [_multiple_offers(offers, lines)]
    return []


def _rogue(
    offers: tuple[dhcp.DhcpOffer, ...], foreign: list[dhcp.DhcpOffer], lines: list[Evidence]
) -> Finding:
    networks = ", ".join(sorted({str(o.network or o.offered_ip) for o in foreign}))
    hints = [h for o in foreign if o.network and (h := factory_hint(o.network))]
    lines = [*lines, *(Evidence(h, source="factory-defaults") for h in hints)]
    return Finding(
        id="dhcp.rogue-server",
        severity="critical",
        title=(
            f"{', '.join(o.who for o in foreign)} answers DHCP with an address outside this LAN "
            f"({networks}): a second DHCP server is on the wire"
        ),
        evidence=capped(lines, "lines"),
        confidence="CONFIRMED",
        next_check=(
            "switch the box at that address to access-point/bridge mode or unplug it; "
            "`ip neigh show` right after shows its MAC"
        ),
        owner_must_act=True,
    )


def _multiple_offers(offers: tuple[dhcp.DhcpOffer, ...], lines: list[Evidence]) -> Finding:
    return Finding(
        id="dhcp.multiple-servers",
        severity="warning",
        title=f"{len(offers)} DHCP servers answer on this LAN ({', '.join(o.who for o in offers)})",
        evidence=tuple(lines),
        confidence="CONFIRMED",
        next_check="two servers hand out conflicting pools, gateways and DNS: disable DHCP on "
        "all but one",
        owner_must_act=True,
    )


def _no_offer(facts: Facts, result: dhcp.ProbeResult) -> Finding:
    lease = facts.lease
    holds = f"; yet NetworkManager holds a lease from {lease.server_id}" if lease else ""
    return Finding(
        id="dhcp.no-offer",
        severity="warning" if lease is not None else "info",
        title=f"No DHCP server answered a DISCOVER within {dhcp.PROBE_WINDOW_S:g} s",
        evidence=(
            Evidence(
                f"{result.sent} DISCOVER(s) on {facts.iface}, no OFFER back{holds}",
                at=iso(facts.now),
                source="dhcp-probe",
            ),
        ),
        confidence="INFERRED",
        next_check="the server may ignore fresh DISCOVERs from a known client or rate-limit "
        "them; check its log for the DISCOVER from this host's MAC",
    )


# ── a router in factory mode on this wire ────────────────────────────────────
def _answer(facts: Facts, ip: str) -> str | None:
    """How ``ip`` answered (ARP and/or ICMP), or None when nothing did."""
    bits: list[str] = []
    entry = facts.neighbour(ip)
    if entry is not None and entry.resolved:
        age = ""
        if entry.confirmed_s is not None:
            age = f", confirmed {human_duration(entry.confirmed_s)} ago"
        bits.append(f"ARP {vendor_text(facts, entry.mac)} {entry.state}{age}")
    ping = facts.factory_pings.get(ip)
    if ping is not None and ping.alive:
        bits.append(f"ICMP {ping.received}/{ping.sent}, avg {ping.avg_ms or 0:.1f} ms")
    return "; ".join(bits) or None


def _factory(facts: Facts) -> tuple[list[CheckStatus], list[Finding]]:
    candidates = [ip for ip in FACTORY_GATEWAYS if ip not in (facts.gateway, facts.local_ip)]
    how = "kernel ARP table + on-link ICMP" if facts.active else "kernel ARP table"
    status = CheckStatus("factory-gateways", "ran", f"{len(candidates)} addresses, {how}")
    answered = [(ip, text) for ip in candidates if (text := _answer(facts, ip))]
    return [status], [_factory_finding(facts, answered)] if answered else []


def _factory_finding(facts: Facts, answered: list[tuple[str, str]]) -> Finding:
    stamp = iso(facts.now)
    ips = ", ".join(ip for ip, _ in answered)
    network = facts.network
    inside = [network is not None and ipaddress.IPv4Address(ip) in network for ip, _ in answered]
    return Finding(
        id="network.factory-gateway",
        severity="warning" if all(inside) and len(answered) == 1 else "critical",
        title=(
            f"A router in its factory configuration answers on this wire ({ips}), although "
            f"this LAN's gateway is {facts.gateway}"
        ),
        evidence=tuple(
            Evidence(f"{ip} answers ({FACTORY_GATEWAYS[ip]}): {text}", at=stamp, source="arp/icmp")
            for ip, text in answered
        ),
        confidence="CONFIRMED",
        next_check=(
            f"open http://{answered[0][0]}/ from a device on that network: a login page of a "
            "router/node means it runs as a second router — switch it to access-point (bridge) "
            "mode or unplug it"
        ),
        owner_must_act=True,
    )


# ── addresses and neighbours in other subnets ────────────────────────────────
def _subnets(facts: Facts) -> tuple[list[CheckStatus], list[Finding]]:
    if facts.network is None:
        detail = "no address on the default-route interface"
        return [CheckStatus("subnets", "unavailable", detail)], []
    own = {a.network for a in facts.addresses if a.iface == facts.iface} | {facts.network}
    findings = [_second_subnet(facts, a) for a in _elsewhere(facts, own)]
    foreign = _foreign_neighbours(facts, own)
    if foreign:
        findings.append(_neighbours_finding(facts, foreign))
    detail = f"{len(facts.addresses)} address(es), {len(facts.neighbours)} neighbour(s)"
    return [CheckStatus("subnets", "ran", detail)], findings


def _elsewhere(facts: Facts, own: set[ipaddress.IPv4Network]) -> list[IfaceAddress]:
    """Addresses on physical NICs in a private subnet this host's LAN does not include."""
    return [
        a
        for a in facts.addresses
        if a.physical and a.network not in own and ipaddress.IPv4Address(a.address).is_private
    ]


def _second_subnet(facts: Facts, address: IfaceAddress) -> Finding:
    routes = [r for r in facts.routes if r.dst == str(address.network)]
    lines = [
        Evidence(f"ip addr: {address.iface} {address.address}/{address.prefix}", source="ip addr")
    ]
    lines += [
        Evidence(f"ip route: {r.dst} dev {r.iface} ({r.protocol})", source="ip route")
        for r in routes
    ]
    return Finding(
        id="network.second-subnet",
        severity="warning",
        title=(
            f"{address.iface} sits in {address.network} while the default route is on "
            f"{facts.network}: this host is on two LANs"
        ),
        evidence=tuple(lines),
        confidence="INFERRED",
        next_check="intended (a second NIC on another network)? If not, that interface got its "
        "address from a DHCP server that is not the one you expect",
        owner_must_act=True,
    )


def _foreign_neighbours(facts: Facts, own: set[ipaddress.IPv4Network]) -> list[Neighbour]:
    found: list[Neighbour] = []
    for n in facts.neighbours:
        if n.iface != facts.iface or not n.resolved or n.ip in FACTORY_GATEWAYS:
            continue
        ip = ipaddress.IPv4Address(n.ip)
        if ip.is_private and not ip.is_link_local and not any(ip in net for net in own):
            found.append(n)
    return found


def _neighbours_finding(facts: Facts, foreign: list[Neighbour]) -> Finding:
    stamp = iso(facts.now)
    nets = ", ".join(
        sorted({str(ipaddress.IPv4Network(f"{n.ip}/24", strict=False)) for n in foreign})
    )
    lines = []
    for n in foreign:
        age = (
            f", confirmed {human_duration(n.confirmed_s)} ago" if n.confirmed_s is not None else ""
        )
        text = f"{n.ip} at {vendor_text(facts, n.mac)}: {n.state}{age}"
        lines.append(Evidence(text, at=stamp, source="ip neigh"))
    return Finding(
        id="network.foreign-neighbours",
        severity="warning",
        title=f"{len(foreign)} device(s) on {facts.iface} live in another subnet ({nets})",
        evidence=capped(lines, "neighbours"),
        confidence="CONFIRMED",
        next_check="a second router or DHCP server is on this wire: `ip neigh` shows its MAC; "
        "match it with the devices you own",
        owner_must_act=True,
    )


# ── one DHCP server is one point of failure ──────────────────────────────────
def _known_servers(facts: Facts) -> set[str]:
    known: set[str] = set()
    if facts.lease and facts.lease.server_id:
        known.add(facts.lease.server_id)
    if facts.journal is not None:
        known |= {lease.server for lease in facts.journal.leases if lease.server}
    if facts.dhcp is not None and facts.dhcp.status == "ok":
        known |= {o.who for o in facts.dhcp.offers}
    return known


def _servers(facts: Facts) -> tuple[list[CheckStatus], list[Finding]]:
    known = _known_servers(facts)
    if len(known) != 1:
        detail = "no server is named by the current lease" if not known else f"{len(known)} servers"
        return [CheckStatus("dhcp-servers", "ran", detail)], []
    (server,) = known
    return [CheckStatus("dhcp-servers", "ran", f"one server: {server}")], [
        _single_server(facts, server)
    ]


def _server_evidence(facts: Facts, server: str) -> list[Evidence]:
    lease = facts.lease
    lines = [
        Evidence(f"DHCP server identifier {server}; the gateway is {facts.gateway}", source="nmcli")
    ]
    if lease and lease.lease_s is not None:
        half = human_duration(lease.lease_s / 2)
        lines.append(
            Evidence(
                f"lease time {human_duration(lease.lease_s)}, renewed from it every ~{half}",
                source="nmcli",
            )
        )
    if lease and lease.dns:
        lines.append(Evidence(f"it advertises DNS {', '.join(lease.dns)}", source="nmcli"))
    entry = facts.neighbour(server)
    if entry is not None:
        text = f"ip neigh: {server} {entry.state} ({vendor_text(facts, entry.mac)})"
        lines.append(Evidence(text, source="ip neigh"))
    return lines


def _single_server(facts: Facts, server: str) -> Finding:
    separate = server != facts.gateway
    if separate:
        title = (
            f"{server} is the only DHCP server and is not the gateway: when it is down "
            "nothing renews"
        )
        advice = (
            f"`router watch --for 1h --target {server}` shows how stable it is; a second DHCP "
            "pool (disjoint range) on the gateway would cover it"
        )
    else:
        title = f"The gateway {server} is the only DHCP server"
        advice = "nothing to do unless it also is a single point for DNS"
    return Finding(
        id="dhcp.single-server",
        severity="warning" if separate else "info",
        title=title,
        evidence=tuple(_server_evidence(facts, server)),
        confidence="CONFIRMED",
        next_check=advice,
    )
