# Rule profiles

| Profile | Selected | Eligible to block | Alert only |
| --- | ---: | ---: | ---: |
| IoT and Router | 2,970 | 796 | 2,174 |
| Extended | 9,798 | 987 | 8,811 |

These counts describe the selections reviewed with the December 23, 2026 ET Open snapshot. Live counts depend on a successful update, the selected profile and the active service policy.

IoT and Router is the default. Enable `CONFIG_SURICATA_IPS_EXTENDED=y` in the OpenWrt configuration to select Extended. Leave it unset for the default. Both profiles start with inspection disabled. Each profile uses its own selection and category tables. Extended also requests its larger memory profile.

The service checks the selected rule IDs and verifies the approved content of blocking rules. If the upstream rules change, review the affected entries before restoring any blocking action. Keep new or changed decisions in alert-only mode until reviewed.

LuCI manages the installed policy. Existing installations may retain local settings and policy files on upgrade. Check them before relying on a change of profile. For comparisons use a fresh test installation and the same rule snapshot.
