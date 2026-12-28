# Suricata IPS in LuCI

The [service page](luci-app-suricata/htdocs/luci-static/resources/view/suricata/overview.js)
uses LuCI's native form controls, theme styles, focus behavior and pending changes.
Keep [additional styling](luci-app-suricata/htdocs/luci-static/resources/suricata/ips.css)
scoped to this page. Check narrow phones and both sides of the 979 px event table
breakpoint in English and Japanese. Preserve column order and labels on phones.

Put observed protection status and recovery guidance first. A saved setting
alone cannot confirm inspection. The queue counters describe the current
listener. Compare consecutive valid samples from the same listener and skip
decreases. A queue drop may indicate congestion or a failed queue insertion.
Only signature events have security actions. Keep event filters local to the
current snapshot and render network values as text.

Run `node tests/check-luci.js` with OpenWrt host ucode available on PATH or
via `UCODE`. Check keyboard navigation, read-only access, status failures,
long signatures and IPv6 addresses in the rendered view.

Use aligned rows for measurements and a plain text status with a clear
heading. Avoid colored side stripes and decorative metric tiles.
