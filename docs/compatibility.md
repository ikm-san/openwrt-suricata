# Compatibility for v0.2.4

| Item | Combination |
| --- | --- |
| Device | LN6001 OpenWrt Community Firmware 270101 |
| Base | OpenWrt SNAPSHOT `396cb9911d3bb5602696c0963861c1ebc3672c72` with Community changes |
| Target | `qualcommbe/ipq95xx` |
| Architecture | `aarch64_cortex-a53` |
| Firewall | firewall4, nftables and NFQUEUE |
| Packages | [Version table](../CHANGELOG.md) |

The Community profile includes the four packages. Other systems need matching
kernel modules, libraries, LuCI and apk-tools v3. The architecture alone does
not establish compatibility. Test on your target before enabling inspection.
