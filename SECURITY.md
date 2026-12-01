# Security

This file describes what LanRing sends on the network, what it trusts,
and how to report a problem. The README's "What LanRing sends" section is
a shorter version of the first part. The design rules behind it are in
SPEC.md §3.

## What LanRing sends

Nothing leaves the PC until you press **Scan** (or turn on "Scan on
start"). The first start does not scan on its own, so you can fill in the
exclude list first. A scan of the local network sends the following, and
nothing else (`lanring-cli` runs the same scan, with `--exclude` for the
exclude list):

| step | to | what |
|---|---|---|
| discovery | every address of the range except this PC, excluded hosts, and the network and broadcast address of the adapter's prefix | ICMP echo with the 32-byte payload `ping.exe` uses, at most twice (the second only to addresses that did not answer within 1.2 s). Windows sends the ARP requests that go with it. The neighbor (ARP) table is only read. |
| discovery, local link only | the multicast groups `239.255.255.250:1900` and `224.0.0.251:5353` | One SSDP `M-SEARCH` (`ST: ssdp:all`, TTL 2) and one mDNS query for `_services._dns-sd._udp.local` (TTL 255), each twice, 0.5 s apart. |
| names | each host that was found | NBSTAT (UDP 137). On the local link, also an mDNS reverse lookup (UDP 5353) and a unicast SSDP `M-SEARCH` (UDP 1900). |
| names | the adapter's own DNS servers, private addresses only | One DNS PTR query per host found. A public DNS server gets nothing unless the setting allows it. |
| ports | each host that was found | A TCP connect to each port of the list (default: 20 common ports), closed again with a reset. No data is sent on the connection. "Probe ports automatically" turns this off. |
| titles, local link only | a host with port 80, 8080 or 5000 (HTTP), or 443 or 8443 (HTTPS) open | One `GET /` with `User-Agent: LanRing/<version>` and `Accept: text/html`. No cookies, no credentials, no redirects followed, no proxy. HTTPS accepts self-signed certificates: the request carries nothing private, and only the page title is read from the answer. |
| titles, local link only | a host whose SSDP reply named a description URL | One `GET` of that URL, only if it is `http://`, points at the IP address that replied, is private and on the local link, and has no user name or password in it. |

A routed range (not on the local link) gets ICMP, NBSTAT, DNS PTR and the
TCP ports only: no multicast, mDNS, SSDP or HTTP.

What you start yourself from a host's menu runs only when you click it:
open the web page, Remote Desktop, SSH, ping, the host's shares, and
Wake-on-LAN (three magic packets to the subnet's broadcast address).

**Excluded hosts** (Settings → Exclude: addresses, ranges, MAC
addresses) get no packet addressed to them at all: no scan traffic, no
"Probe again", no Wake-on-LAN, no launcher. They can still appear in the
map passively, from the neighbor table or a multicast reply, marked "not
probed". A host excluded by MAC is known only once its MAC is, so an
address entry is the only way to make sure not even the first echo goes
out. If the list does not parse, nothing is sent to any host until it is
fixed. A device marked "Don't probe" gets the discovery echo only.

## What LanRing never sends

* Nothing to the internet. There is no update check, no telemetry, no
  crash upload and no online lookup: the MAC vendor table is built into
  the program. The only internet addresses in the program are the two
  Support links, opened in your browser when you click them.
* No listening socket. LanRing never calls `listen()` and never binds a
  fixed port, so Windows Firewall has no reason to ask about it. Replies
  come back to the ephemeral port of the request.
* No Windows credentials. WinHTTP runs with autologon off and
  authentication disabled; the plain HTTP request is a fixed HTTP/1.0
  `GET`.

## Trust model

* **The network is untrusted.** Every reply is parsed by pure, bounded
  code: length, count and pointer limits, 64 KiB bodies, no indexing or
  `unwrap` on received bytes. Every parser is fuzzed in CI
  (`crates/core/tests/robustness.rs`). The release build aborts on a
  panic rather than continue in an unknown state.
* **Names are shown as plain text.** Every string from the network
  (NetBIOS, mDNS, DNS, SSDP and UPnP names, page titles, `Server`
  headers) is cleaned before it is stored: control characters,
  bidirectional overrides and invisible characters are removed, and the
  length is capped, so a name cannot pose as an IP address or another
  device. Tooltips say where each name came from.
* **Launchers use the address only.** Command lines are built from the
  host's IPv4 address, a port number or a MAC address, never from a name
  or other received text, and run the system's own `mstsc.exe`,
  `ssh.exe` and `PING.EXE` by their full path under `System32`.
* **Exports are safe to open in a spreadsheet.** A CSV cell that could
  start a formula gets a leading `'`, at the start of the cell and after
  every `;` (Excel splits there in locales such as Ukrainian).
* **Local data stays local.** Remembered devices live in
  `%APPDATA%\LanRing\data\known.json`, written atomically (a temporary
  file renamed over the old one) under a lock file, so the GUI and
  `lanring-cli --remember` cannot corrupt each other's writes. A file
  that does not parse is renamed aside and kept, never overwritten. The
  local user and the PC are trusted: LanRing needs no administrator
  rights and asks for none.

## Reporting a vulnerability

Please use GitHub's private vulnerability reporting on the repository
(Security → Report a vulnerability) rather than a public issue.
