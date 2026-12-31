# Setting up inspection

Open **Services → Suricata IPS** over a wired connection. Leave
inspection disabled while you check the router clock, DNS, available
memory and internet connectivity.

1. Choose LAN zones or individual interfaces and select the uplink networks.
   With LAN zones selected, the service includes active tunnels in the
   WAN firewall zone. If you use individual interfaces, select the logical
   tunnel in the uplink list. Verify the active devices after a reconnect.
2. Start with [IoT and Router](../profiles/README.md). Update the rules
   and confirm the update succeeded and rules are loaded.
3. Enable inspection and generate normal traffic from a LAN client.
   Check that the service reports inspection on the intended networks
   and the client still has connectivity.

Blocking applies to selected rules. Engine restarts can temporarily
allow uninspected traffic. Queue congestion can cause packet loss.
See [troubleshooting](troubleshooting.md) if coverage changes.

## Inspecting only IoT traffic

Create the IoT network first. In LuCI, clear individual LAN interfaces and select
only the IoT firewall zone under LAN zones. On LN6001 Community this is
`IoT (ln_iot)`. Apply and check the active interfaces. Confirm the main LAN
is absent. Check again after changes to the uplink or firewall.

The dashboard shows packet and byte totals for each selected zone in
both directions since the queue rules were installed. These counters
include packets sent to the queue that may have been dropped there.
Check queue drops separately. The totals cannot tell you how many
threats were detected.

IDS reports matches. IPS also blocks selected signatures. A zone selection
controls the traffic inspected, including optional DNS inspection. Firewall
policy still controls access between networks.
