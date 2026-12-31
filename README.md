<h1 align="center">🦉 OTrack</h1>

<p align="center"><b>Defensive Network Diagnostics Suite</b></p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Category-ORecon-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0--only-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Python-3.8%2B-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/OwlSec-Toolkit-0a0a0a?style=flat-square&labelColor=b30000" alt="OwlSec Toolkit"/>
  <img src="https://img.shields.io/badge/Version-2.0.0-0a0a0a?style=flat-square&labelColor=b30000"/>
</p>

<p align="center">
  <a href="https://github.com/owlsecx/OTrack/releases/tag/v2.0.0"><b>⬇️ Download v2.0.0</b></a> ·
  <a href="https://owlsec.org"><b>owlsec.org</b></a>
</p>

---

> ⚠️ **AUTHORISED USE ONLY** — Use only on systems you own or have explicit written permission to test. Unauthorised use is illegal.

## 📌 Overview

OTrack is a defensive network diagnostics suite with an interactive terminal menu. It brings the everyday checks of network troubleshooting into one place: your public IP with GeoIP, local interfaces, routes and ARP table, DNS and reverse-DNS lookups, a threaded TCP port scanner, traceroute with a route card, ping and ping sweep, SSL/TLS certificate inspection, HTTP security-header scoring, WHOIS, banner grabbing and a subnet calculator.

---

## ✨ Features

- Public IP with GeoIP location and a combined local/public network identity summary
- Local info: OS, interfaces, routes and ARP table
- DNS lookup (A, AAAA, MX, NS, TXT, CNAME, SOA) and reverse DNS for an IP or CIDR (stops at 100)
- Threaded TCP port scanner with port ranges and TCP banner grabbing
- Traceroute with a route card, ping and ICMP ping sweep (stops at 254)
- SSL inspector (certificate, trust, cipher, expiry; also of sites with a bad certificate) and HTTP header analysis with a security-header score
- WHOIS directly at the registries (no `whois` command needed) and a CIDR subnet calculator with subnet splitting
- Every function also from the command line, with TXT, JSON or HTML output

---

## ⚙️ Requirements

- **Linux**
- **Python 3.8+**, standard library only
- The commands `ip`, `ping`, `traceroute` and `dig` (or `host`) for the functions that use them

## 📥 Install

```bash
git clone https://github.com/owlsecx/OTrack.git
cd OTrack
pip install .          # installs the `OTrack` command
# or run it without installing:
python3 -m otrack
```

## 🚀 Usage

```bash
OTrack                                   # interactive menu
OTrack ssl owlsec.org
OTrack dns owlsec.org --json
OTrack ports 192.168.1.1 1-500 -o router.html
OTrack trace owlsec.org
OTrack --self-test
OTrack --help                            # all commands

# without installing:
python3 -m otrack --help
```

## 🗂️ Project layout

A Python package (`otrack/`): `actions`, `banner`, `certificate`, `constants_app`, `deps`, `entry_point`, `help`, `htmlkit`, `input_helpers`, `lookups`, `menu`, `modules`, `network_helpers`, `results`, `save_dialog`, `ui`.

---

## 🤝 Feedback and security

Report suspected vulnerabilities privately to **team@owlsec.org**. See the [security policy](https://github.com/owlsecx/owl-os/blob/main/SECURITY.md).

For non-security bugs and suggestions, [open an issue](https://github.com/owlsecx/OTrack/issues). Pull requests are welcome.

---

## 📦 Part of OwlSec Toolkit

This tool is part of the [OwlSec collection](https://github.com/owlsecx/owl-os#tools) of 313 open-source tools. [Owl OS 1.0 Security Core](https://owlsec.org) includes 275+ original tools and 100+ industry-standard tools.

🔗 [owlsec.org](https://owlsec.org)

---

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC

Released under the [GNU General Public License v3.0 only](LICENSE) (SPDX: `GPL-3.0-only`).
