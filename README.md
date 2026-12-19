# Net-monit V14.0

**Self-hosted network and infrastructure monitoring platform**: devices, servers, websites and now **network traffic**.

Copyright (c) 2024-2026 Abdullah · abuabdullah.be@outlook.com · https://infoxtek.com

## What is new in V14.0 (major)
- **🔔 Alerts window (Devices page)**: one screen for who is notified and when (first alert + 2 escalation steps, e-mail / SMS / call), per device and per metric (e.g. CPU pages the NOC after 30 s, Disk mails storage after 10 min). Plain-English summary under every editor.
- **Edit Layout** can be saved again and again (the Save button no longer stays on "Saving…").
- New installs default to port **5052** (upgrades keep their port).

## What was new in V13.0 (major; version numbers now run .0 - .9, then the next major)
- **Upgrader**: no longer stops when documentation files are missing from the zip; lists missing core files and how to extract again.
- New installs default to port **5051** (upgrades keep their port).
- **Tile metrics are readable at every size**: cells are measured, never overlap or get cut off; they switch from normal to compact to inline layout only when the tile is small. Hover a cell for its full text.

## What was new in V12.10
- **Free-size dashboard tiles**: drag the corner handle to any size; the metric cells re-arrange to the tile's width and height (1x1, 1x2, 2x2, 3x4 ...).
- **WinRM** tells you whether a silent server is up (firewall blocks 5985) or off / wrongly resolved, with the IP it resolved.

## What was new in V12.9
- **License no longer flips to "Invalid Key"**: the machine identity is pinned and checked with facts that do not change.
- **WinRM**: exact cause for every failure (DNS / port / password / Kerberos), HTTPS option, empty-password message.
- **Shared drives** read correctly (no more fake 0.0 %); disk capacity and free % on tiles and in reports.
- Tiles re-flow with their size, Credential security page redesigned, Word **User Manual** included in `docs\`.

## What was new in V12.8
- **Upgrader hardened**: it now ends leftover old Net-monit processes, waits for the port, finds the real port the new version started on (`data/active_port.txt`) and prints the exact address to open. It no longer rolls back a good upgrade because of a port mix-up. (Cause of the old-error-after-upgrade and first-run roll-back reports.)
- **Dashboard tiles are ordered fewest metrics first** until you save your own layout; **Auto order** button re-applies it.
- `Test-WinRM.bat <server>` shows step by step where a WinRM connection fails, with Windows' exact message. More WinRM hints (Kerberos / DNS).

## What was new in V12.7
- **WinRM / PowerShell fixed** (`if is not recognized`), saved passwords no longer lost when you edit a device, SNMP polling fixed.
- **Dashboard tiles show what you ticked**: latency, packet loss, CPU, memory, every disk, bandwidth. CPU numbers are now accurate.
- **Reports**: weekly / monthly / yearly / custom, per device or status, CSV + PDF, e-mailed every week by default.
- **Credential security**: Admin chooses the encryption for stored passwords and the hash for access tokens. Tokens are e-mailed in plain text only if you tick the box.
Details: `CHANGELOG.md`.

## Traffic Analyzer (since V12.0)
See which connections, hosts, services, programs and countries use your network, live. It is a Python port of the engine of [Sniffnet](https://github.com/GyulyVGC/sniffnet) built into Net-monit (same Flask + SQLite platform).
- Capture from a network card, read a .pcap/.pcapng file, or collect NetFlow v5/v9/IPFIX from routers and switches.
- Live chart, ranked hosts / services (6,000+) / programs / countries, connection search and details, country and AS lookup, reverse DNS, blacklist, favorites.
- Notifications (traffic above a limit, favorite active, blacklisted address) by sound, e-mail, SMS, voice call, webhook, audit log.
- PCAP export, CSV report, history in SQLite, mini-monitor window, links to your monitored devices.
Guide: `docs/DOC-Traffic-Analyzer-Guide.md`. Technical notes and parity with Sniffnet: `docs/DOC-Sniffnet-Integration.md`.

Everything else from V11.3 and patches 01-08 is included (see `CHANGELOG.md`).

## Core features
- **Monitoring**: Ping, SNMP, SSH, PowerShell, disk/shared folder, HTTP/HTTPS with SSL expiry; 13 device types; custom dashboard views.
- **Alerting**: warning/critical thresholds per device, type, method or globally; L1/L2/L3 escalation; e-mail, SMS, voice call; audit log.
- **Speed test**: built-in WAN test and browser test with live gauge.
- **Network scan**: TCP/UDP port scan and device discovery.
- **Administration**: users (Admin/Supervisor/View), selectable AES-256-GCM / ChaCha20 credential encryption and Argon2id / scrypt token hashing, backup/restore, reports.
- **Licensing**: 30-day trial, then a free offline Ed25519 key tied to the installation's Device ID and Activation Code.

## Install
**Windows**: right-click `Setup.bat`, Run as administrator. Installs to `C:\NetMonit-V12.8`, service `Net_Monit_V128`, opens http://localhost:5050. Traffic capture needs **no extra software** on Windows (built-in capture); installing Npcap is optional and only adds MAC addresses, VLAN tags and advanced filters.
**Linux**: `chmod +x setup.sh && sudo bash setup.sh`. Installs to `/opt/netmonit-v128`, service `netmonit-v128`, port 5050. The service may capture packets (`CAP_NET_RAW`).
**Manual**: `pip install -r requirements.txt` then `python app.py` (or `NETMON_PORT=5050 python app.py`). Packet capture needs Administrator/root.

## First login
The admin account is `admin@email.com`. Its **random first-run token** is written to `data/FIRST-RUN-ADMIN-TOKEN.txt` on the first start (the file is deleted after you log in). Log in with it and change it in the Admin Panel at once.

## If the Windows service stops right after it starts
1. Open `C:\NetMonit-V12.8\logs\service.log` and read the last lines: the reason is written there.
2. `Address already in use` / `10013` / `forbidden by its access permissions`: Windows reserves some ports (Hyper-V, WSL, Docker). Since V12.0 patch 01 Net-monit then takes the next free port automatically; the port in use is in `data\active_port.txt` and the log. List the reserved ranges with `netsh int ipv4 show excludedportrange protocol=tcp`.
3. `No module named ...`: a Python package did not install. Open Command Prompt as Administrator and run `C:\NetMonit-V12.8\venv\Scripts\python.exe -m pip install -r C:\NetMonit-V12.8\requirements.txt`, read the error, then start the service again.
4. Still stuck: run `C:\NetMonit-V12.8\venv\Scripts\python.exe C:\NetMonit-V12.8\app.py` in an Administrator Command Prompt; the error is printed on screen.

## Upgrading from V11.3
V12 installs side by side. A new install folder has a new Device ID, so request a new free license key (Settings > License). To keep your devices and history copy `config.yaml` and the `data` folder from V11.3 into the V12 folder before the first start.

## Configuration
`config.yaml`: port (`server: port: 5050`), SMTP, polling intervals, speed-test engine. Traffic settings (databases, blacklist, retention, notifications) are set in the Traffic page.

## Project structure (new in V12)
```
monitor/traffic/    capture, parser, engine, flows (NetFlow/IPFIX), geo, blacklist, notify, store, manager, api
templates/traffic.html   static/js/traffic.js   static/css/traffic.css
static/flags  static/img/svc  static/sounds     (from Sniffnet resources, see NOTICE.md)
tests/              traffic tests incl. ports of Sniffnet's own unit tests
licenses/  NOTICE.md  CHANGELOG.md
```

## Support and licensing
abuabdullah.be@outlook.com · https://infoxtek.com. Third-party notices: `NOTICE.md`.
