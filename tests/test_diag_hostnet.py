"""This host's own view of its network: parsers over the output of ip, ethtool, nmcli, ..."""

from __future__ import annotations

import ipaddress
import json

from diag_helpers import DHCP_SERVER, GATEWAY, GATEWAY_MAC, IFACE, LOCAL_IP, FakeSystem

from router_cli.diagnostics import hostnet

ADDR = json.dumps(
    [
        {
            "ifname": "lo",
            "addr_info": [
                {"family": "inet", "local": "127.0.0.1", "prefixlen": 8, "scope": "host"}
            ],
        },
        {
            "ifname": IFACE,
            "addr_info": [
                {
                    "family": "inet",
                    "local": LOCAL_IP,
                    "prefixlen": 24,
                    "scope": "global",
                    "dynamic": True,
                },
                {"family": "inet", "local": "169.254.3.4", "prefixlen": 16, "scope": "link"},
            ],
        },
        {
            "ifname": "docker0",
            "addr_info": [
                {"family": "inet", "local": "172.17.0.1", "prefixlen": 16, "scope": "global"}
            ],
        },
    ]
)
ROUTES = json.dumps(
    [
        {
            "dst": "default",
            "gateway": GATEWAY,
            "dev": IFACE,
            "protocol": "dhcp",
            "prefsrc": LOCAL_IP,
            "metric": 100,
        },
        {
            "dst": "default",
            "gateway": "192.0.2.2",
            "dev": "wlan0",
            "protocol": "dhcp",
            "metric": 600,
        },
        {
            "dst": "192.0.2.0/24",
            "dev": IFACE,
            "protocol": "kernel",
            "scope": "link",
            "prefsrc": LOCAL_IP,
        },
        {"dst": "198.51.100.0/24", "dev": "br0", "protocol": "kernel", "scope": "link"},
    ]
)


def test_addresses_keep_global_scope_and_mark_physical_nics() -> None:
    system = FakeSystem()
    system.on("ip", "-j", "-4", "addr", out=ADDR)
    system.files[f"/sys/class/net/{IFACE}/device/vendor"] = "0x10ec"
    found = hostnet.addresses(system)
    assert [(a.iface, a.address, a.prefix, a.dynamic, a.physical) for a in found] == [
        (IFACE, LOCAL_IP, 24, True, True),
        ("docker0", "172.17.0.1", 16, False, False),
    ]
    assert found[0].network == ipaddress.ip_network("192.0.2.0/24")


def test_garbage_from_ip_is_an_empty_answer() -> None:
    assert hostnet.parse_addresses("not json") == []
    assert hostnet.parse_addresses('{"a": 1}') == []
    assert hostnet.parse_routes("") == []
    assert hostnet.parse_neighbours("[1, 2]") == []


def test_the_default_route_with_the_lowest_metric_wins() -> None:
    table = hostnet.parse_routes(ROUTES)
    assert len(table) == 4
    best = hostnet.default_route(table)
    assert best is not None and (best.gateway, best.iface, best.metric) == (GATEWAY, IFACE, 100)
    assert best.prefsrc == LOCAL_IP and best.protocol == "dhcp"
    assert hostnet.default_route([r for r in table if r.dst != "default"]) is None


NEIGH = json.dumps(
    [
        {
            "dst": "192.0.2.13",
            "dev": IFACE,
            "used": 240,
            "confirmed": 11535,
            "updated": 239,
            "probes": 6,
            "state": ["FAILED"],
        },
        {
            "dst": "192.0.2.20",
            "dev": IFACE,
            "lladdr": "02:00:00:00:00:20",
            "used": 182,
            "confirmed": 169,
            "updated": 127,
            "probes": 1,
            "state": ["STALE"],
        },
        {"dst": GATEWAY, "dev": IFACE, "lladdr": GATEWAY_MAC.upper(), "state": ["REACHABLE"]},
    ]
)


def test_neighbours_carry_the_ages_the_kernel_keeps() -> None:
    system = FakeSystem()
    system.on("ip", "-j", "-s", "-4", "neigh", "show", "dev", IFACE, out=NEIGH)
    dead, stale, gateway = hostnet.neighbours(system, IFACE)
    assert (dead.state, dead.mac, dead.probes, dead.confirmed_s, dead.used_s) == (
        "FAILED",
        None,
        6,
        11535,
        240,
    )
    assert not dead.resolved
    assert stale.resolved and stale.mac == "02:00:00:00:00:20" and stale.confirmed_s == 169
    assert gateway.mac == GATEWAY_MAC and gateway.confirmed_s is None


def test_an_unresolved_or_unknown_state_is_not_resolved() -> None:
    (entry,) = hostnet.parse_neighbours(
        json.dumps(
            [
                {
                    "dst": "192.0.2.9",
                    "dev": "e",
                    "lladdr": "02:00:00:00:00:09",
                    "state": ["INCOMPLETE"],
                }
            ]
        )
    )
    assert not entry.resolved
    (entry,) = hostnet.parse_neighbours(json.dumps([{"dst": "192.0.2.9", "dev": "e"}]))
    assert entry.state == "UNKNOWN" and not entry.resolved


def test_link_state_reads_the_carrier_counters() -> None:
    system = FakeSystem()
    base = f"/sys/class/net/{IFACE}"
    system.files |= {
        f"{base}/carrier": "1\n",
        f"{base}/operstate": "up\n",
        f"{base}/speed": "1000\n",
        f"{base}/duplex": "full\n",
        f"{base}/carrier_changes": "27\n",
        f"{base}/carrier_up_count": "14\n",
        f"{base}/carrier_down_count": "13\n",
    }
    state = hostnet.link_state(system, IFACE)
    assert state == hostnet.LinkState(IFACE, True, "up", 1000, "full", 27, 14, 13)


def test_link_state_of_a_down_interface_says_unknown_not_zero() -> None:
    system = FakeSystem()
    system.files[f"/sys/class/net/{IFACE}/operstate"] = "down\n"
    system.files[f"/sys/class/net/{IFACE}/speed"] = "-1\n"
    state = hostnet.link_state(system, IFACE)
    assert state.carrier is None and state.speed_mbps is None and state.operstate == "down"
    system.files[f"/sys/class/net/{IFACE}/carrier"] = "0\n"
    assert hostnet.link_state(system, IFACE).carrier is False


ETHTOOL = """\
Settings for eth0:
\tSupported ports: [ TP\t MII ]
\tSupported link modes:   10baseT/Half 10baseT/Full
\t                        100baseT/Half 100baseT/Full
\t                        1000baseT/Full
\tSupported pause frame use: Symmetric Receive-only
\tSupports auto-negotiation: Yes
\tAdvertised link modes:  10baseT/Half 10baseT/Full
\t                        100baseT/Half 100baseT/Full
\t                        1000baseT/Full
\tSpeed: 100Mb/s
\tDuplex: Full
\tAuto-negotiation: on
\tLink detected: yes
"""
ETHTOOL_STATS = """\
NIC statistics:
     tx_packets: 89031288
     rx_packets: 92289431
     tx_errors: 0
     rx_errors: 3
     rx_crc_errors: 12
     rx_missed: 11
"""


def test_ethtool_parses_the_negotiated_and_the_possible_speed_and_the_counters() -> None:
    info = hostnet.parse_ethtool(ETHTOOL, ETHTOOL_STATS)
    assert (info.speed_mbps, info.duplex, info.autoneg, info.link_detected) == (
        100,
        "full",
        True,
        True,
    )
    assert info.max_speed_mbps == 1000
    assert info.counters["rx_crc_errors"] == 12 and info.counters["rx_packets"] == 92289431
    assert "rx_missed" in info.counters and "rx_missed" not in hostnet.ERROR_COUNTERS


def test_ethtool_unknown_speed_and_missing_program() -> None:
    info = hostnet.parse_ethtool(
        "Settings for eth0:\n\tSpeed: Unknown!\n\tDuplex: Unknown! (255)\n\tLink detected: no\n", ""
    )
    assert (info.speed_mbps, info.duplex, info.link_detected) == (None, None, False)
    assert info.max_speed_mbps is None and info.counters == {}
    assert hostnet.ethtool(FakeSystem(), IFACE) is None
    system = FakeSystem()
    system.on("ethtool", "-S", out="", rc=1)
    system.on("ethtool", out=ETHTOOL)
    got = hostnet.ethtool(system, IFACE)
    assert got is not None and got.counters == {} and got.speed_mbps == 100


NMCLI = f"""\
DHCP4.OPTION[1]:broadcast_address = 192.0.2.255
DHCP4.OPTION[2]:dhcp_lease_time = 3600
DHCP4.OPTION[3]:dhcp_server_identifier = {DHCP_SERVER}
DHCP4.OPTION[4]:domain_name_servers = {GATEWAY} 1.1.1.1
DHCP4.OPTION[5]:expiry = 1797544086
DHCP4.OPTION[6]:ip_address = {LOCAL_IP}
DHCP4.OPTION[7]:routers = {GATEWAY}
DHCP4.OPTION[8]:subnet_mask = 255.255.255.0
"""


def test_the_lease_networkmanager_holds() -> None:
    system = FakeSystem()
    system.on("nmcli", "-t", "-f", "DHCP4", "device", "show", IFACE, out=NMCLI)
    lease = hostnet.current_lease(system, IFACE)
    assert lease == hostnet.CurrentLease(
        LOCAL_IP, "255.255.255.0", DHCP_SERVER, 3600, (GATEWAY,), (GATEWAY, "1.1.1.1"), 1797544086
    )
    assert hostnet.current_lease(FakeSystem(), IFACE) is None
    assert hostnet.parse_nmcli_dhcp("") is None


def test_resolvers_straight_from_resolv_conf() -> None:
    system = FakeSystem()
    system.files["/etc/resolv.conf"] = (
        f"# comment\nnameserver {GATEWAY}\nnameserver 2001:db8::1\nnameserver 1.1.1.1\nsearch lan\n"
    )
    found = hostnet.resolvers(system, IFACE)
    assert (found.upstream, found.stub, found.source) == (
        (GATEWAY, "1.1.1.1"),
        None,
        "/etc/resolv.conf",
    )


def test_a_local_stub_is_asked_what_it_forwards_to() -> None:
    system = FakeSystem()
    system.files["/etc/resolv.conf"] = "nameserver 127.0.0.53\noptions edns0\n"
    system.on(
        "resolvectl",
        "dns",
        out=(
            f"Global: 9.9.9.9\nLink 2 ({IFACE}): {GATEWAY} 1.1.1.1\n"
            "Link 3 (tailscale0): 100.100.100.100 fd7a::53\n"
        ),
    )
    found = hostnet.resolvers(system, IFACE)
    assert found.stub == "127.0.0.53" and found.source == "resolvectl"
    assert found.upstream == ("9.9.9.9", GATEWAY, "1.1.1.1")  # not another link's resolver


def test_a_stub_without_resolvectl_falls_back_to_what_resolved_writes() -> None:
    system = FakeSystem()
    system.files["/etc/resolv.conf"] = "nameserver 127.0.0.53\n"
    system.files["/run/systemd/resolve/resolv.conf"] = f"nameserver {GATEWAY}\nnameserver 1.1.1.1\n"
    found = hostnet.resolvers(system, IFACE)
    assert found.upstream == (GATEWAY, "1.1.1.1") and found.source == "systemd-resolved"
    bare = FakeSystem()
    bare.files["/etc/resolv.conf"] = "nameserver 127.0.0.53\n"
    found = hostnet.resolvers(bare, IFACE)
    assert found.upstream == () and found.stub == "127.0.0.53" and found.source == "none"
    assert hostnet.resolvers(FakeSystem(), IFACE).upstream == ()
