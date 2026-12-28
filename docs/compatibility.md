# Compatibility for v0.2.3

| Item | Tested combination |
| --- | --- |
| Device | LN6001 Community RC2 |
| OpenWrt base | `dad8b7a1014e362f79dc80c8f76438d6b224a28b` with Community changes |
| Target | `qualcommbe/ipq95xx` |
| Package architecture | `aarch64_cortex-a53` |
| Firewall | firewall4, nftables and NFQUEUE |
| Packages | [Version table](../CHANGELOG.md) |

Use matching kernel modules, libraries, LuCI and apk-tools v3.
An architecture match alone is insufficient. Other targets, stock
firmware and arbitrary snapshots have not been qualified.

The four APKs were checked against the full RC2 package manifest and
installed in an isolated test root using the other 398 package records.
That check omitted service startup and device scripts. The firmware
build was verified offline. Live update availability and sustained
WAN throughput are outside those checks.
