# 🦉 OTrack

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0c10?style=flat-square"/>
  <img src="https://img.shields.io/badge/Category-OReconnaissance-blue?style=flat-square"/>
  <img src="https://img.shields.io/badge/License-Source_by_2027-red?style=flat-square"/>
  <img src="https://img.shields.io/badge/Part%20of-OwlSec%20Toolkit-7b5ea7?style=flat-square"/>
  <img src="https://img.shields.io/badge/Version-1.0-cyan?style=flat-square"/>
</p>

> **OTrack** — Defensive Network Diagnostics Suite

---

> ⚠️ **AUTHORISED USE ONLY** — Use only on systems you own or have explicit written permission to test. Unauthorised use is illegal.

---

## 📌 Overview

OTrack is a defensive network diagnostics suite with an interactive terminal menu. It brings the everyday checks of network troubleshooting into one place: your public IP with GeoIP, local interfaces, routes and ARP table, DNS and reverse-DNS lookups, a threaded TCP port scanner, traceroute with a route card, ping and ping sweep, SSL/TLS certificate inspection, HTTP security-header scoring, WHOIS, banner grabbing and a subnet calculator.

---

## ✨ Features

- Public IP with GeoIP location and a combined local/public network identity summary
- Local info: OS, interfaces, routes and ARP table
- DNS lookup (A, AAAA, MX, NS, TXT, CNAME, SOA) and reverse DNS for an IP or CIDR (stops at 100)
- Threaded TCP port scanner with port ranges and TCP banner grabbing
- Traceroute with a route card, ping and ICMP ping sweep (stops at 254)
- SSL inspector (certificate, cipher, expiry) and HTTP header analysis with a security-header score
- WHOIS lookup and a CIDR subnet calculator with subnet splitting

---

## ⚙️ Requirements

- **Linux**
- **No Python installation needed** — runs as a standalone executable
- Optional: traceroute and whois for the Traceroute and WHOIS modules

---

## 🚀 Usage

```bash
./OTrack
./OTrack --help
```

---

## 📦 Part of OwlSec Toolkit

This tool is part of the **OwlSec** suite — a collection of 275+ security and privacy tools.

🔗 [owlsec.org](https://owlsec.org)

---

## ©️ License

© 2026 Owlsec LLC. All rights reserved — source will be published by 1 January 2027.

*Tools are distributed as pre-built executables until their source is published, by 1 January 2027 at the latest.*

---

## 🔍 Verification & Transparency

This tool is a pre-built executable until its source is published. These files let you see exactly what is inside it,
without the source:

- [`SBOM.cdx.json`](SBOM.cdx.json) — CycloneDX inventory: SHA-256 of this
  binary, bundled CPython version, and every bundled library with its exact
  version and license. Feed it to Grype, Trivy or Dependency-Track to audit
  our dependencies for CVEs yourself.
- [`THIRD-PARTY-NOTICES.md`](THIRD-PARTY-NOTICES.md) — the full license text
  of every third-party component, extracted from this binary.

**No telemetry, no analytics, no licence check-in.** This tool does not phone
home. Verify that claim yourself:

```bash
sudo strace -f -e trace=network ./OTrack --help   # watch every network call
firejail --net=none ./OTrack --help               # deny the network entirely
```

Release signing, GPL compliance and vulnerability reporting:
[**TRUST.md**](https://github.com/owlsecx/owl-os/blob/main/TRUST.md)
