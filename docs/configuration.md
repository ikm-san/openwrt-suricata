# Setting up inspection

Open **Services → Suricata IPS** over a wired connection. Leave
inspection disabled while you check the router clock, DNS, available
memory and internet connectivity.

1. Select the LAN and uplink networks that carry the traffic you intend to inspect.
   Include the logical uplink if your connection uses a tunnel.
2. Start with [IoT and Router](../profiles/README.md). Update the rules
   and confirm the update succeeded and rules are loaded.
3. Enable inspection and generate normal traffic from a LAN client.
   Check that the service reports inspection on the intended networks
   and the client still has connectivity.

Blocking applies to selected rules. Engine restarts can temporarily
allow uninspected traffic. Queue congestion can cause packet loss.
See [troubleshooting](troubleshooting.md) if coverage changes.
