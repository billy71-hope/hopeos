# hopOS 1.0.0

[![License GPL-3.0](https://img.shields.io/badge/license-GPL--3.0-1D5FD1)](LICENSE)
[![Based on Debian 13](https://img.shields.io/badge/based%20on-Debian%2013%20trixie-12804F)](https://www.debian.org/)
[![Website](https://img.shields.io/badge/website-billy71--hope.github.io%2Fhopos-14202B)](https://billy71-hope.github.io/hopos/)

**🇫🇷 [Version française](README.md)**

> **hopOS** is a free and open-source **penetration testing distribution based on Debian 13**, built by a computer science student from Benin. It ships graphical apps for every step of an authorized engagement, a voice assistant (**hopAI**), a hardened system out of the box and signed updates. Runs live from a USB stick or installs on disk.

![hopOS desktop](site/assets/img/bureau-hopos-800.webp)

## Why hopOS?

| | |
|---|---|
| **Independent** | Built on Debian 13 "trixie", like Parrot OS. No Kali packages: Kali tools stay optional (`sudo hopos-outils kali activer`). |
| **Graphical** | Missions, Radar, Arsenal, Shield, Anonymity and Vaults: every security task with the mouse, not only the terminal. |
| **Verified tools** | ~270 security tools from Debian plus 40 reference tools fetched from their official sources at pinned versions with SHA-256 checks (Metasploit, Burp Suite, ZAP, Ghidra, nuclei, NetExec, Impacket, Responder, SecLists, Exploit-DB…). |
| **Hardened** | Firewall, VPN kill switch, USBGuard, AIDE integrity checks, real-time antivirus, sealed journal, full-disk encryption. |
| **Private** | Network profiles (client, home, public), MAC/hostname disguise, Tor, WireGuard/OpenVPN, disposable browser, leak test. |
| **Assisted** | hopAI (hopAI): offline voice recognition and speech, powered by Claude through your own subscription. |
| **Up to date** | Signed APT repository: `sudo hopos update` updates Debian, hopOS apps and tools in one command. |

## The apps

| App | What it does |
|---|---|
| **Control Center** | Overview of the machine and access to everything |
| **Missions** | One folder per engagement: encrypted notes, timestamped evidence (SHA-256), scope, checklists, report |
| **Radar** (Sentinel, Wi-Fi, Web, Traffic) | Network map, Wi-Fi and web audits, traffic analysis, attack detection |
| **Arsenal** | Offensive console that brings the tools together |
| **Shield** | Firewall, kill switch, panic button |
| **Anonymity** | Network profiles, VPN, Tor, leak test |
| **Vaults** | Encrypted folders |

## Download and install

1. Download the ISO from the [website](https://billy71-hope.github.io/hopos/) (light edition, about 4 GB).
2. Check its SHA-256 checksum.
3. Write it to a USB stick (8 GB minimum) with balenaEtcher or `dd`.
4. Boot from the stick: **Live system** to try it, **Start installer** to install it.
5. Install the security tools, online:

```bash
sudo apt update
sudo apt install hopos-outils-debian   # ~270 tools from Debian
sudo hopos-outils installer            # 40 reference tools, checksum-verified
```

Full guide (French): [docs/guide-utilisateur.md](docs/guide-utilisateur.md).

## Build the ISO

```bash
git clone https://github.com/billy71-hope/hopos.git && cd hopos
sudo ./build.sh --neuf --rapide --leger    # light edition
sudo ./build.sh --neuf                     # full edition
```

Requirements: a Debian-based machine, `sudo`, about 80 GB of free disk space.

## Contributing

Contributions, bug reports and translations are welcome: see [CONTRIBUTING.md](CONTRIBUTING.md). The interface and documentation are currently in French; English translations are a great first contribution.

## Legal

hopOS is for **authorized** security testing, learning and defense only. Testing systems you do not own or have written permission to test is illegal.

hopOS is an independent project, not affiliated with or endorsed by the Debian project or any other distribution. hopOS's own code is licensed under the [GPL-3.0](LICENSE); every included program keeps its own license.

## Author

**Hope Silas Godwin ALLISSOU**, computer science student at ESGC-VAK (Benin) — [About me](https://billy71-hope.github.io/hopos/auteur.html) · [LinkedIn](https://www.linkedin.com/in/hope-allissou-4bbb37402/)
