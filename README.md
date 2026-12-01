# LanRing

[![CI](https://github.com/dimanester/lanring/actions/workflows/ci.yml/badge.svg)](https://github.com/dimanester/lanring/actions/workflows/ci.yml)
[![Latest release](https://img.shields.io/github/v/release/dimanester/lanring)](https://github.com/dimanester/lanring/releases/latest)
[![Downloads](https://img.shields.io/github/downloads/dimanester/lanring/total)](https://github.com/dimanester/lanring/releases)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

LanRing is a free, open-source LAN scanner for Windows that draws your
network as a ring. Every address of the subnet is one segment around a
circle, lit when a device answers, with a table of the devices next to
it. On a home network it lists the devices in about 2 seconds, then fills
in their names, MAC addresses and vendors, latency, open services and
web page titles. From a device's menu you can open its web interface,
Remote Desktop, SSH or its shared folders, or wake it up with
Wake-on-LAN. LanRing needs no administrator rights, no installer and no
Java: it is a single native `.exe` with no ads and no account. Its
interface is in English and Ukrainian.

LanRing is an alternative to tools like Advanced IP Scanner and Angry IP
Scanner for people who want to see the whole subnet at a glance. It is a
sibling of [RingScan](https://github.com/dimanester/ringscan), the disk
usage sunburst.

![LanRing after a scan of a /24 network: the ring of addresses with device names around it, the network card and legend on the left, the device table on the right](docs/screenshots/main-light.png)

*The screenshots show LanRing's built-in demo network, not a real one.*

## Download

Get **`LanRing.exe`** from the
[latest release](https://github.com/dimanester/lanring/releases/latest).
It runs on Windows 10 and 11 (x64). There is nothing to install: put the
exe anywhere and start it. Settings and remembered devices are kept in
`%APPDATA%\LanRing`.

The exe is not code-signed, so the first time you start it Windows
SmartScreen may say **"Windows protected your PC"**. Click **More info**,
then **Run anyway**.

Some antivirus products flag every network scanner as a "potentially
unwanted program" or "hacktool", whatever it does. LanRing sends only the
packets listed in [What LanRing sends](#what-lanring-sends), and its
source and build are public. Microsoft Defender found nothing in a
local release build; other antivirus engines were not checked.

To check that your copy is the one GitHub Actions built from this
repository:

* compare its SHA-256 with the `LanRing.exe.sha256` file next to it in the
  release (PowerShell: `Get-FileHash .\LanRing.exe`), or
* verify its build provenance attestation with the
  [GitHub CLI](https://cli.github.com/):

  ```text
  gh attestation verify LanRing.exe -R dimanester/lanring
  ```

## Features

* **The subnet as a ring**, clockwise from 12 o'clock, with bands for
  latency (green to red) and four service groups (web, remote access,
  files, other) and the device names around it. By default the devices
  get the room and empty stretches shrink; Settings › Ring layout gives
  every address an equal slot instead.
* **Fast.** A /24 is swept in about 2 seconds; names, ports and page
  titles fill in over the next few seconds while the ring grows live.
* **What each device is**: names from NetBIOS, mDNS, DNS and UPnP, the
  MAC address and its vendor (the IEEE table is built in), latency and
  TTL, open TCP ports from a short list (20 common ports by default,
  editable), web page titles and UPnP model names. Devices are sorted
  into kinds (computers, phones, printers, TV and media, cameras,
  storage, smart devices and others) by these clues, and colored by kind
  or by state.
* **A table next to the ring**: sortable, searchable (IP, name, MAC,
  vendor, service, page title), columns to show or hide. Hover a segment
  for the details; a click selects the device in both views.
* **Quick actions** from one menu on the ring or the table: open in the
  browser (one entry per web port), Remote Desktop, SSH, open shares,
  ping in a console, Wake-on-LAN, rename, copy IP / MAC / name / row,
  probe again.
* **Remembers your devices**: custom names, first and last seen, offline
  known devices outlined on the ring, and new devices marked until you
  mark them as known. Kept per network on your PC only.
* **Bigger ranges**: type a CIDR, a range or one address. Ranges larger
  than a /24 (up to 4096 addresses, more after a confirmation) show an
  overview of /24 blocks; click a block to zoom in.
* **Polite by design**: an exclude list for hosts that must get nothing
  (IPs, ranges, MACs), "Don't probe" per device, a gentle mode, ports
  off with one switch. A range that is not private is scanned only after
  a confirmation.
* **Export** the table as CSV or JSON. The CSV is safe to open in Excel.
* **Notes** when something limits a scan, such as Wi-Fi client
  isolation (only this PC and the router can be seen).
* **Windows 11 look**: light and dark themes follow Windows, per-monitor
  DPI.
* **Command line** for scripts: `LanRing.exe --cli [TARGET] [--json|--csv]`.

![LanRing in the dark theme with the tooltip of a NAS: name, MAC and vendor, latency, services and page titles](docs/screenshots/host-tooltip-dark.png)

![The host menu with "Open in browser" expanded to one entry per web port](docs/screenshots/host-menu-light.png)

![The overview of a /22 in the dark theme: four /24 blocks shaded by how many devices are online, host slivers around them](docs/screenshots/wide-overview-dark.png)

## What LanRing sends

Nothing leaves the PC until you press **Scan** (or turn on "Scan on
start"). The first start never scans on its own, so you can fill in the
exclude list first. A scan of the local network sends the following, and
nothing else:

| Step | To | What |
|---|---|---|
| discovery | every address of the range except this PC, excluded hosts, and the network and broadcast addresses | An ICMP echo (ping) with the same 32-byte payload as `ping.exe`, at most twice: the second only to addresses that did not answer within 1.2 s. Windows sends the ARP requests that go with it. The neighbor (ARP) table is only read. |
| discovery, local network only | the multicast groups `239.255.255.250:1900` and `224.0.0.251:5353` | One SSDP `M-SEARCH` and one mDNS query for `_services._dns-sd._udp.local`, each twice, 0.5 s apart. |
| names | each device found | A NetBIOS name query (UDP 137). On the local network, also an mDNS reverse lookup (UDP 5353) and a unicast SSDP `M-SEARCH` (UDP 1900). |
| names | the adapter's own DNS servers, private addresses only | One reverse DNS (PTR) query per device found. A public DNS server gets nothing unless you allow it in Settings. |
| ports | each device found | A TCP connect to each port of the list (default: 20 common ports), closed again at once. No data is sent on the connection. "Probe ports automatically" turns this off. |
| titles, local network only | a device with port 80, 8080 or 5000 (HTTP), or 443 or 8443 (HTTPS) open | One `GET /` with `User-Agent: LanRing/<version>`. No cookies, no credentials, no redirects followed, no proxy. Only the page title is read. |
| titles, local network only | a device whose SSDP reply named a description URL | One `GET` of that URL, only if it is plain `http://` on the same device's private address. |

A range that is not on the local network gets the pings, NetBIOS, DNS and
the TCP ports only.

What you start from a device's menu (web page, Remote Desktop, SSH,
ping, shares, Wake-on-LAN) runs only when you click it.

**Excluded hosts** (Settings › Exclude: addresses, ranges, MAC addresses)
get no packet addressed to them at all, not even from the menu. They can
still appear passively, from Windows' neighbor table or a multicast
reply, marked "not probed". To be sure that not even the first ping goes
out, exclude by address: a MAC is only known once the device has been
seen. If the list does not parse, LanRing sends nothing until you fix it.

LanRing **never** sends anything to the internet: no update check, no
telemetry, no crash reports, no online lookups. The only internet links
in the program are the two Support links, opened in your browser when you
click them. It never opens a listening port, so **Windows Firewall has
nothing to ask about**, and it never sends your Windows credentials.
[SECURITY.md](SECURITY.md) has the details, the trust model and how to
report a vulnerability.

## Usage

Start `LanRing.exe` and press **Scan**. With the range field empty,
LanRing scans the network of the best adapter (the chip next to the field
picks another one); type a CIDR (`192.168.77.0/24`), a range
(`192.168.77.10-50`) or one address to scan something else.

| Input | Action |
|---|---|
| Scan, Enter in the range field, F5 | scan |
| Stop, Esc | stop the scan (Esc clears the selection when nothing runs) |
| click a segment or a row | select the device (the other view follows) |
| double click, Enter | the default action: open the device's web page |
| right click | the device menu (browser, Remote Desktop, SSH, shares, ping, Wake-on-LAN, rename, copy, probe again, don't probe, mark as known, forget) |
| ↑ / ↓ | move the selection |
| F2 | rename the device (Enter saves, Esc cancels) |
| Ctrl+C | copy the IP address of the hovered or selected device |
| Ctrl+F | search |
| click a /24 block · click the center | zoom in · back to the overview (ranges larger than a /24) |

Settings (gear icon): language, theme, ring layout, the port list, probe
ports automatically, resolve names, timeouts, gentle mode, show offline
known devices, mark new devices, scan on start, the exclude list, Support
and About.

### Command line

```text
LanRing.exe --cli [TARGET] [options]     scan and print the hosts
LanRing.exe --cli --help                 all options

TARGET       a CIDR (192.168.77.0/24), a range (192.168.77.10-50) or one
             address; omitted = the network of the best adapter
--json | --csv            output format (default: a table); --all adds
                          the addresses that did not answer
--ports <list|default|none>, --no-ports, --no-names, --no-dns, --no-http
--exclude <ip|cidr|range|mac,...>   send nothing at all to these hosts
--gentle                  pace the sweep
--adapter <name|index>, --list-adapters
--allow-public, --max-hosts <N>     safety rules (default 4096 addresses)
--known, --remember       join with / update the remembered devices
--wake <MAC> [--broadcast <ip>]     send a Wake-on-LAN packet
```

Exit codes: 0 done, 1 could not run, 2 usage error, 3 refused by a safety
rule (a public range, too many addresses), 130 interrupted with Ctrl+C
(the partial results are printed).

`LanRing.exe` is a GUI program that attaches to the calling console.
cmd.exe does not wait for it: use `start /wait LanRing.exe --cli ...` or
redirect the output to a file; in PowerShell, pipe it (`| Out-String`).
The console build `lanring-cli.exe` (see [Build from source](#build-from-source))
has neither quirk.

`LanRing.exe --demo` shows the demo network from the screenshots without
sending anything; `--demo=wide` shows a /22.

## Known limitations

* **IPv4 only.**
* **Names depend on the devices.** A device that answers none of
  NetBIOS, mDNS, DNS or UPnP shows its address and vendor only. Phones
  and tablets often use a random ("private") MAC address per network, so
  their vendor shows as "Private".
* **HTTPS titles of some older devices are missing.** Windows refuses
  the outdated TLS settings of some routers and NAS boxes, and LanRing
  does not change Windows' system-wide TLS settings. A title served over
  plain HTTP still shows.
* **A device that answers late can be missed on the first scan.** When
  Windows has no fresh neighbor (ARP) entry for a device and it answers
  slowly, it may only appear after the scan has ended. Scanning again
  (F5) usually finds it.
* **Large ranges take longer than the address count suggests.** They are
  scanned one /24 at a time, paced so that Windows' neighbor cache does
  not overflow; the demo /22 takes about 20 seconds.
* **Measured on one PC.** The timings and real-network tests come from
  the author's Windows 11 PC on a wired home network. Wi-Fi, Windows 10
  and real networks larger than a /24 have not been tested yet. Reports are
  welcome.

## Support

If LanRing helped you, you can support my open-source work ☕: by card,
Apple Pay or Google Pay from any country via a
[Monobank jar](https://send.monobank.ua/jar/4w6egVrfe2), or with crypto
(USDT TRC-20, BTC): see
[DONATE.md](https://github.com/dimanester/.github/blob/main/DONATE.md).
The same channels are in the app (♥ Support, at the bottom of the left
panel or in Settings); it opens nothing by itself and makes no network
requests.

Bug reports and ideas are welcome in
[Issues](https://github.com/dimanester/lanring/issues).

## Build from source

LanRing is written in Rust and cross-compiled for Windows from Linux or
WSL with mingw-w64. `rust-toolchain.toml` pins the compiler; rustup
installs it on first use.

```bash
sudo apt install gcc-mingw-w64-x86-64                      # linker and windres
cargo build --release --locked --target x86_64-pc-windows-gnu -p lanring
# -> target/x86_64-pc-windows-gnu/release/lanring.exe (single portable exe, ~16 MB)
cargo build --release --locked --target x86_64-pc-windows-gnu -p lanring-engine --bin lanring-cli
```

`.cargo/config.toml` links statically with mingw-w64 (no extra DLLs) and
sets `scripts/winrun.sh` as the runner, so `cargo run` / `cargo test` with
`--target x86_64-pc-windows-gnu` execute on the Windows host when building
from WSL. `lanring-cli.exe` is the same command line as a console
program.

Releases are built by [GitHub Actions](.github/workflows/release.yml) from
a version tag on a main commit that passed CI: the same build, a check that
the exe imports only system DLLs, a SHA-256 file and a build provenance
attestation. See [CHANGELOG.md](CHANGELOG.md) for what changed.

## Development

### Test

```bash
cargo test --workspace                                              # Linux
LANRING_WIN_FIXED=1 cargo test --target x86_64-pc-windows-gnu -p lanring-win   # Windows host
LANRING_WIN_FIXED=1 cargo test --target x86_64-pc-windows-gnu -p lanring       # Windows host
bash scripts/check-net-rules.sh                                     # no listening sockets, no stray URLs
```

The Windows host tests that send packets run only when asked:
`LANRING_NET_TESTS=1` for loopback and this PC's own address, `=lan` for
the gateway (`crates/win/README.md`). CI runs rustfmt, the network rules,
clippy (Linux and the Windows target) and the Linux tests, and builds the
exe ([ci.yml](.github/workflows/ci.yml)). Every network parser is fuzzed
in the Linux tests (`crates/core/tests/robustness.rs`).

The GUI has a scripted test harness (`--script` / `--script-file`, see
[crates/app/README.md](crates/app/README.md)) that injects input, takes
screenshots and dumps the state as JSON. Scripted runs never touch the
user's settings or clipboard, never launch anything, and without `--demo`
have no network backend at all. `--demo` runs the real scan pipeline over
a simulated network: that is what the screenshots show.

### Layout

| Crate | What |
|---|---|
| `crates/core` (`lanring-core`) | platform-independent: address ranges, MAC vendors, packet builders and bounded parsers, the host model, device kinds, known devices, export, the demo network |
| `crates/win` (`lanring-win`) | Windows primitives: adapters, the neighbor table, ICMP, UDP, TCP probes, DNS, WinHTTP, Wake-on-LAN, shell actions |
| `crates/engine` (`lanring-engine`) | the scan pipeline over a `Backend` trait (Windows or simulator), `known.json`, and the CLI |
| `crates/app` (`lanring`) | the GUI exe (eframe/egui on Direct3D 12) with the ring |

[SPEC.md](SPEC.md) is the original design document and the cross-crate
contracts; each crate's README has its design notes and measurements.

## License

[MIT](LICENSE) © 2026 Dmytro Nesterenko
