# Changelog

All notable changes to LanRing are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.0] - 2026-12-01

First public release: a LAN scanner for Windows 10 and 11 (x64) that
draws your network as a ring. A single portable exe, no installer, no
administrator rights.

### Added

- **The subnet as a ring**: one segment per address, clockwise from 12
  o'clock, lit when a device answers, with bands for latency and four
  service groups and the device names around it. The compact layout (the
  default) gives the room to the devices; the uniform one gives every
  address an equal slot. A radar sweep and a pulse for each device found
  while the scan runs.
- **Fast discovery without administrator rights**: ICMP and Windows'
  neighbor (ARP) table, SSDP and mDNS on the local network. A home /24 is
  swept in about 2 seconds.
- **Device details**: names from NetBIOS, mDNS, reverse DNS and UPnP, the
  MAC address and its vendor (IEEE table built in), latency and TTL, open
  TCP ports from an editable list (20 common ports by default), web page
  titles over HTTP and HTTPS, UPnP model names. Every name is shown as
  plain text and the tooltip says where it came from.
- **Device kinds** (computer, phone, printer, TV and media, speaker,
  camera, storage, smart device, gateway and more), colored by kind or by
  state.
- **Host table** next to the ring: sortable, searchable, columns to show
  or hide; selecting in one view selects in the other.
- **Quick actions** from one menu on the ring and the table: open in the
  browser (per web port), Remote Desktop, SSH, open shares, ping in a
  console, Wake-on-LAN, rename, copy, probe again.
- **Known devices**: custom names, first and last seen, offline devices
  outlined, new devices marked until you mark them as known, kept per
  network in `%APPDATA%\LanRing`. A rescan merges into the current view.
- **Ranges beyond a /24**: CIDRs, ranges and single addresses; up to 4096
  addresses by default (65536 after a confirmation) with an overview of
  /24 blocks and an animated zoom into a block.
- **Control over what is sent**: an exclude list (addresses, ranges,
  MACs) that gets no packet at all, "Don't probe" per device, gentle
  mode, port probes and name lookups that can be turned off, a
  confirmation before scanning a range that is not private, and no scan
  on the very first start. No internet traffic, no telemetry, no
  listening sockets and no firewall prompts.
- **Notes** when something limits a scan (Wi-Fi client isolation, a full
  neighbor cache, ICMP unavailable and others).
- **Export** of the table as CSV or JSON; CSV cells that could start a
  spreadsheet formula are neutralized.
- **Command line**: `LanRing.exe --cli [TARGET]` with table, JSON or CSV
  output, the same exclude list and safety rules, Wake-on-LAN and the
  known devices; documented exit codes.
- **Ukrainian and English** interface, light and dark themes following
  Windows, per-monitor DPI, Windows 11 look.
- **Demo mode** (`--demo`, `--demo=wide`): a built-in synthetic network,
  no traffic.

### Notes

- IPv4 only. Names depend on what each device answers, and HTTPS titles
  of some older devices are missing because Windows refuses their TLS:
  see [Known limitations](https://github.com/dimanester/lanring#known-limitations).

[Unreleased]: https://github.com/dimanester/lanring/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/dimanester/lanring/releases/tag/v0.1.0
