"""mesh — is every Xiaomi mesh node there, and is each doing a mesh node's job?

The analysis behind ``router mesh`` and ``router diagnose``. The entry point is
:func:`router_cli.drivers.miwifi.mesh_health`, which asks each node for its two public answers
and hands what came back to this package; nothing here talks to a node.

- :mod:`.model`     the nodes' answers, the decisions made from them (mode, role) and the report
- :mod:`.known`     what the inventory and the stored logins know before anything is asked
- :mod:`.rows`      probes + what was known -> one row per node (a silent node is a row too)
- :mod:`.findings`  rows -> ranked findings, each with evidence, CONFIRMED / INFERRED, next check
"""
