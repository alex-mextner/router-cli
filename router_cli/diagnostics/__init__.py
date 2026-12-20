"""diagnostics — the machinery behind ``router diagnose`` and ``router watch``.

Everything here is read-only towards the network's devices: it reads this host's own state
(journal, /sys, ``ip``, ``ethtool``, ``nmcli``), the local inventory and, unless told not to,
sends a few harmless packets (ICMP echo, DNS queries, one DHCPDISCOVER). It never logs in to a
router and never configures an interface.

- :mod:`.findings`   a finding (severity, evidence, confidence, next check) and the ranked report
- :mod:`.patterns`   time-of-day recurrence and bursts in a list of timestamps
- :mod:`.journal`    ``journalctl`` reader and parsers: link events, DHCP leases, reactions
- :mod:`.link`       carrier-loss episodes, local-vs-peer cause, the link findings
- :mod:`.dhcp`       DHCPDISCOVER probe (encode, send, parse OFFERs) and lease-history analysis
- :mod:`.system`     the host as the diagnostics see it: commands, files, clock (fakeable)
- :mod:`.hostnet`    this host's own network state: addresses, routes, neighbours, link, resolvers
- :mod:`.probes`     what is sent: ICMP echo bursts and DNS queries
- :mod:`.inventory_facts` what the local inventory knows, read-only
- :mod:`.checks`     facts -> findings, one function per question (pure, no I/O)
- :mod:`.collect`    gathers the facts and runs the checks
- :mod:`.outages`    ``router watch`` probe-log model and outage / pattern analysis
"""

from __future__ import annotations
