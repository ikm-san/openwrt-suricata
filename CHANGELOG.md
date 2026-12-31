# Release history

## v0.2.4

Choose firewall zones for inspection in LuCI. A router can now inspect IoT
traffic while leaving the main LAN outside inspection. Existing interface
selections remain supported.

| Package | Version |
| --- | --- |
| suricata | 8.0.8-r1 |
| suricata-ips | 0.2.4-r1 |
| luci-app-suricata | 0.2.4-r1 |
| luci-i18n-suricata-ja | 0.2.4-r1 |

## v0.2.3

The release tag follows the IPS service version. The four packages have independent versions.

| Package | Version |
| --- | --- |
| suricata | 8.0.8-r1 |
| suricata-ips | 0.2.3-r1 |
| luci-app-suricata | 0.2.2-r1 |
| luci-i18n-suricata-ja | 0.2.2-r1 |

The default IoT and Router profile selects 2,970 signatures, including
796 blocking entries. Counts describe the tested snapshot. Rule updates
can change them. The service starts disabled on a fresh installation.
