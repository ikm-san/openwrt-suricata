# Troubleshooting

| Symptom | What to check |
| --- | --- |
| Signature or dependency error | Stop. Recheck the key, file hashes, build and package versions. Avoid forcing installation. |
| LuCI menu is missing | Confirm all four packages are installed and start a new LuCI session. |
| Rule update fails | Check clock, DNS, HTTPS connectivity, available storage and the last successful update. |
| Inspection is enabled but no traffic appears | Check the actual LAN and logical uplink interfaces, engine status and traffic counters. |
| Queue drops increase | Compare current traffic, memory and queue counters. Queue drops and signature blocks are separate events. |
| Connectivity degrades | Disable inspection over wired LuCI. Confirm connectivity before investigating events and rule selection. |
