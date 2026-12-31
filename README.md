# Suricata IPS for OpenWrt

This source feed adds Suricata 8.0.8, a service for selected ET Open rules and a LuCI dashboard. The LN6001 OpenWrt Community Firmware 270102 full profile includes all four packages.

**Inspection is off on fresh installations.** Open **Services → Suricata IPS** to check interfaces, rule status and available memory before enabling it.

## Start here

- [Install the APKs](docs/installation.md) on a compatible system.
- [Check the supported build](docs/compatibility.md) before installing.
- [Configure inspection](docs/configuration.md) and [troubleshoot coverage](docs/troubleshooting.md).
- [Release history](CHANGELOG.md) lists the versions included together.

## Packages

| Package | Purpose |
| --- | --- |
| `suricata` | Suricata engine with optional NFQUEUE support |
| `suricata-ips` | Rule selection, service supervision, updates and recovery |
| `luci-app-suricata` | Status, recent events, updates and settings in LuCI |
| `luci-i18n-suricata-ja` | Japanese translation for the dashboard |

## Use a local checkout

Start with an OpenWrt checkout configured for your device. Keep the packages and LuCI feeds enabled. Set `SURICATA_FEED` to the absolute path of this checkout. Register it once from the root of the OpenWrt tree.

```sh
test -f feeds.conf || cp feeds.conf.default feeds.conf
printf 'src-link suricatafeed %s\n' "$SURICATA_FEED" >> feeds.conf
./scripts/feeds update -a
./scripts/feeds install -a -p suricatafeed
make menuconfig
```

Select `suricata`, `suricata-ips` and `luci-app-suricata`. Enable `SURICATA_NFQUEUE` for inline inspection. Select Japanese under LuCI languages to include the translation. Run `make defconfig`, check that the selections remain enabled, then run `make`. This procedure builds the packages from source. The Community APK profile installs the four signed packages directly.

Use the standard [OpenWrt build guide](https://openwrt.org/docs/guide-developer/toolchain/use-buildsystem) for the host prerequisites. Run `python3 -B tests/check-feed.py` in the feed checkout for the local policy and packaging checks.

## Rule profiles

[Profile settings](profiles/README.md) describe both selections. The default is **IoT and Router**. The extended profile uses more memory and needs separate qualification on the destination device. The selection files contain IDs and policy metadata. The updater obtains rule text from ET Open.

## First use and verification

1. Check the router clock and confirm internet access. Keep wired management available during the trial.
2. Choose the LAN zones to inspect. Zone selection includes active tunnels that join the `wan` firewall zone at runtime. If you use individual interfaces instead, include the logical tunnel in your uplink list.
3. Update the rules. Check the update result, rule count and available memory.
4. Enable inspection only after verifying the interface scope. Check the reported inspection state and confirm that traffic still passes.
5. If coverage is degraded or traffic fails, turn off inspection and review the status and recent events.

LuCI reports inspection and blocking separately. The enabled setting alone does not prove coverage. Memory pressure, interface changes and engine failure can interrupt inspection. An empty recent-event list cannot establish that every flow was inspected. Recent events can contain network addresses. Logs use bounded RAM storage and clear on reboot. Rule generations and update status persist.

## Redistribution

The integration is licensed under [GPL-2.0-only](COPYING). Upstream components retain their own terms. Keep the [ET Open notices](suricata-ips/licenses/et-open/) with the selected policy. Release maintainers should record the exact feed revision, OpenWrt revision and configuration and provide matching source and notices with each distribution.
