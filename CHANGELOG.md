# Net-monit changelog

## V14.0 (2026-12-18) — MAJOR release (new feature build), complete project, fresh-install port 5052 (upgrades keep their installed port)
Versions: V13.0 -> V14.0 (a feature build = next major; bug fixes would be V14.1 ... V14.9, then V15.0). Folder `C:\NetMonit-V14.0`, service `Net_Monit_V140` / `netmonit-v140`.

### New: "Alerts & escalation" window — per device, per metric (Devices page > **🔔 Alerts**, also `/devices#notify=<id>`)
One window answers "who gets told, and when":
1. **Device default**: first alert (at once, or only if the problem lasts N sec/min/h = ignore blips) + up to 2 escalation steps ("still not fixed after N ..."), each step with its own **e-mail, SMS and voice-call** recipients (chips: type, Enter). A plain-English line shows the result ("After 1 min: e-mail ops@... -> Still bad after 10 min: e-mail lead@... + SMS ...").
2. **Per metric** (only what the device reports: ping/SNMP/WinRM/SSH/disk/URL metrics, device-unreachable, watched Windows services, watched tasks): alert on/off, warning, critical (inherited values shown grey) and either **Device default** or **Customize** = this metric's OWN steps, recipients, trigger mode and repeat reminder. "Use device default" removes it again.
- Storage: `thresholds[metric].policy` inside the existing `device_notify.thresholds_json` (no schema change). Policy = `{notify, trigger, repeat_min, steps:[{after_sec, emails, sms, call} x1..3]}`.
- Engine (`monitor/alerts.py`): `process_alerts` now derives levels / times / recipients / trigger mode / cooldown / repeat PER METRIC (`_policy_for`, `_apply_policy`, `_params`). A metric without a policy behaves exactly as in V13. Policy step 1 replaces the confirm wait (`wait_sec` still works when no policy steps exist). `repeat_min` 0 = never repeat. Device-unreachable / services / tasks (no thresholds) take a policy too. A policy with `notify:false` silences that one metric only.
- Server (`monitor/threshold_meta.py` `clean_policy`, called from `validate_thresholds`): max 3 steps, times ascending, e-mails/phones validated, unknown keys dropped, errors name the metric (HTTP 400, nothing saved).
- Saving the default moves the old "level-1 CC" list into step 1 (the To list); everything else maps 1:1 to the old fields (levels, times, per-level e-mail/SMS/call). The old Notify window code stays in devices.js but is no longer reachable from the button.
### Fix: Edit Layout "Saving…" forever on the second save (owner report)
- Cause: `saveLayout()` disabled the button and set "Saving…" and only re-enabled it when the save FAILED. After a successful save the banner was just hidden, so the next Edit Layout session opened with a dead "Saving…" button.
- Fix: the button is reset every time edit mode opens/closes and in a `finally`; 25 s request timeout; a second click while saving is ignored; a failing refresh can no longer keep the editor open.
### Tests
`tests/test_v140_alert_policy.py` (23, fake clock: first-alert timing, escalation recipients, SMS/call per step, per-metric off, immediate, repeat, legacy wait_sec, offline policy, sanitiser), `tests/test_v140_endpoint.py` (12: real endpoint + SQLite + engine, 400 on bad data, non-admin 401), `tests/ui_alert_policy.js` (Chromium, 26 checks incl. payload mapping, invalid e-mail/phone, unfinished text on Save, steps out of order, server error keeps the window and the Save button usable). The Chromium run found and fixed 3 bugs of the new window before release (phone numbers split on spaces; editor re-render on blur lost the field being edited; blur re-entrancy).
Not verified: a real Windows browser, real SMTP/SMS/voice delivery, an existing production database.

## V13.0 (2026-12-17) — MAJOR release, complete project, fresh-install port 5051 (upgrades keep their installed port)
**Version numbering corrected (owner rule): sub-versions run .0 to .9, then the next major.** V12.10 and V12.11 broke that; this release is V13.0. A V12.11 package was built but never installed (its upgrade stopped before touching the PC), so V12.11 no longer exists. Next: bug fixes = V13.1, V13.2 ... V13.9, then V14.0; a big feature set = the next major. Version, folder and service names: `V13.0`, `C:\NetMonit-V13.0`, `Net_Monit_V130` / `netmonit-v130`. The default port for NEW installs is now **5051** (one above 5050; ports are incremental; an upgrade always keeps the port the old install uses, e.g. 50113).
**Fix: the upgrader stopped with "package incomplete: files/docs/DOC-Admin-Guide.docx missing"** (owner screenshot, V11.3 -> upgrade). The zip is intact (tested: `unzip -t` clean, `files/docs` has 26 files); on the owner's PC the `docs` folder did not arrive (extraction / antivirus). The upgrader no longer stops for documentation: everything under `docs/` and `tests/` is OPTIONAL (missing or damaged = skipped with a note). A missing/damaged CORE file still stops, but now lists every missing file at once and tells how to extract again.

**Fix: dashboard tile metric cells overlapped, were cut off and showed a scrollbar** (owner screenshot: "40.1%" printed over "Disk E:", values hidden, scrollbar inside the tile).
- **Cause (mine, V12.9/V12.10):** `fitMetricGrid` set `grid-auto-rows: minmax(62px, 104px)`. A track with fixed min/max lengths never grows to its content, so every row stayed at 62 px while a disk cell (value + label + 2-line "X GB free of Y GB (Z% free)" note) needs ~75 px; `justify-content:center` then pushed the overflow above and below the cell. The old code guessed sizes instead of measuring.
- **Fix:** `fitMetricGrid` now lays the grid out for real for every density level and every column count, reads back the tallest cell, rejects any layout in which a value is cut off or the content is taller than the tile, and keeps the most readable one that fits. Levels (a fixed-size tile steps down only when it must): **normal** -> **compact** (smaller type) -> **inline** (value and label on one line, the free-space note stays visible on one line below) -> **inline, value + label only** (full text in the cell's hover tooltip). Extra tile height is shared evenly between rows (cap 120 px) and the block is centred. Tiles whose height follows their content grow instead. If the tile is too small for even the last level it scrolls from the top (never overlaps).
- Auto margins replace `justify-content:center` in a cell, so text can never leave its cell; every cell now has a hover tooltip with the full text.
- Re-layout only runs when width, height or content changed (no observer loops).
**Tests**: `tests/ui_metric_layout.js` (Chromium: 10 tile sizes x real CSS and real `fitMetricGrid`: 0 overlaps, 0 text outside its cell, 0 clipped values; scrolling only for the 200x130 tile, which is physically too small for 8 cells). Not verified: a real Windows browser with the owner's data. Limit: a tile as small as 330x235 holding 8 cells with disk notes cannot show the notes (they move into the hover tooltip); make the tile taller (about 330x330) to see them.

## V12.10 (2026-12-16) — complete project, port 5050 (upgrades keep their installed port)
- **Dashboard tiles are free-sized.** The CSS grid (spans, fixed aspect) was replaced by a flex-wrap layout: every tile has its own width/height. Edit Layout > drag the corner handle = pixel-exact resize (min 200 x 130, live size label), saved as `w_px` / `h_px` in the user's layout (old span layouts still load). Presets 1x1 / 2x1 / 1x2 / 2x2 remain. The Columns buttons set the width of a 1x tile (`--unit-w`). A tile is only as tall as its content unless resized (no more stretching to the tallest neighbour).
- **Metric cells re-flow to the tile's real width AND height** (`pickMetricCols` / `fitMetricGrid`): 1, 2, 3 ... columns x as many rows as needed, chosen to fill the tile; cells are never narrower than ~100 px, wider than 280 px or taller than 104 px, so a lone metric in a big tile is a compact centred cell instead of a giant box. (V12.9's fit never ran: it tested the wrong parent element. Found by rendering the page in headless Chromium.) Bandwidth shows `x%` with `y Mb/s` underneath instead of a truncated one-liner.
- **WinRM, host that times out on TCP 5985** (owner screenshot: other servers work, one does not): the pre-flight now probes 5986 / 445 / 135 / 3389 on the resolved IP and says whether the server IS up (firewall blocks WinRM; Public-profile rule only allows the local subnet) or looks off / wrong DNS address (the IP it resolved is printed). Pure function `unreachable_message()` is unit-tested.
- Manual: tile resize chapter rewritten, new WinRM messages (`docs/Net-monit_User-Manual_V12.10.docx`, 40 pages).
**Tests**: `tests/test_v129_backend.py` 24, `tests/ui_dashboard_order.js` 10, plus the earlier suites; visual check in Chromium (screenshots of default / drag / presets). Not verified: real Windows / WinRM / UNC share / SMTP.

## V12.9 (2026-12-15) — complete project, port 5050 (upgrades keep their installed port)
**Fixes**
- **License showed "Invalid Key" on and off although it was activated.** Cause (from the owner's screenshot: the stored key is cryptographically valid for the Device ID / Activation Code shown on that very page): the identity was RE-COMPUTED at every start from `uuid.getnode()` (a NIC MAC that Windows can report differently per process, or a random number when no adapter is ready) and `wmic` (4 s timeout), and `Activate` validated against a freshly computed pair instead of the displayed one. Now the identity is PINNED (`system_settings.license_pin`) the first time it matches the key, found among the stored pair, today's pair and every adapter-MAC / CPU-id variant of this machine; continuity is proved by machine id OR host name OR any adapter MAC, so a copied database is still refused. The page shows the stored, stable pair.
- **WinRM "Cannot bind argument to parameter 'String' because it is an empty string"**: `ConvertTo-SecureString` on an empty password (the saved password had been deleted by the V12.6 edit bug). Now: a clear "No password is saved ..." message, and the device list shows "⚠ No password saved".
- **WinRM "Cannot reach WinRM ..." gave no cause.** A pre-flight from the Net-monit server now names DNS failure / refused port / dropped port / "5986 is open: use HTTPS" before PowerShell starts. New device options: **WinRM transport (HTTP 5985 / HTTPS 5986)** and **HTTPS certificate (verify / skip)**. `New-PSSessionOption` can no longer break a connection.
- **Shared drive showed 0.0 % / 0.0 GB.** (1) The form hard-coded `remote:true`, so `\\server\share` was read through WinRM (Windows double hop); new field **Where the check runs** (Automatic: UNC from the Net-monit server, drive letter on the device; UNC read as the account typed on the device). (2) `Get-PSDrive` returns empty Used/Free for some drives and 0 was displayed as real; now CIM / `GetDiskFreeSpaceEx`, and a size of 0 is an ERROR, never 0 %.
- **"Credentials stored as plain text — re-save to encrypt"** was shown for every AES-256-GCM password (the test only knew `ENC:`, not `ENC2:`). Fixed; plain-text passwords are encrypted at the next start.
- Settings > Users had its own add-user / reset-token without the plain-text option; now shared with the Admin panel.
**New**
- Tiles show every disk with **total capacity, used %, free GB and free %**; bandwidth is on by default for PowerShell devices and an amber note explains a missing value.
- **Reports** include a **Disk capacity** table (total / used / free, GB and %), per-disk history and bandwidth (CSV, PDF, preview).
- Tile metric cells re-flow with the tile's size and shape (3×1, 2×2, taller ...), also while drag-resizing.
- **Credential security** page redesigned (aligned cards, status tiles, tags) — the radio buttons were stretched by a global `input{width:100%}` rule.
- **User manual** (Word): `docs/Net-monit_User-Manual_V12.9.docx`, 39 pages, every page, button and field, credentials and encryption, WinRM, troubleshooting.
- Reference file name: `Net-monit_Claude-Reference_V12.9.md` (project_claude reference_version).
**Tests**: `tests/test_v127_backend.py` (71), `tests/test_v129_backend.py`, `tests/test_v129_license.py` (15), `tests/ui_dashboard_order.js`. Not verified: a real Windows host/WinRM/UNC share, real SMTP, the Windows service.

## V12.8 (2026-12-12) — complete project, port 5050 (upgrades keep their installed port)
- **Upgrade from V11.x rolled back on the first run, and afterwards the OLD `if is not recognized` error still appeared.** Cause (from the owner's log: `config.yaml port=50113` but `data/active_port.txt=50114`): the old app had been serving on a fallback port and an orphaned `python.exe` survived `sc stop`. The upgrader only probed the configured port, so a busy port made the new version start on the next port, the probe saw nothing and rolled back; later the browser on the old port still talked to the old process. Reproduced (configured port busy -> new app on port+1). Fix in `upgrade_to_v128.py`: end every python/pythonw process running from the install folder, wait for the ports to free, wait up to 150 s, accept the new version on the configured port OR the fresh `active_port.txt`, print `OPEN THIS ADDRESS`, warn about anything still listening on the old port, and roll back only when nothing answers at all (the log tail is printed first).
- **Dashboard**: tiles with fewer metrics first (then by name) until a layout is saved; **Auto order** button; the existing Edit Layout positions always win.
- **WinRM**: `Test-WinRM.bat <server>` / `scripts/Test-WinRM.ps1` (DNS, port 5985, local WinRM service, TrustedHosts, real login) shows Windows' exact error; extra hints for Kerberos/SPN and DNS failures.

## V12.7 (2026-12-11) — complete project, port 5050 (upgrades keep their installed port)

**Fixes**
- **WinRM / PowerShell "remote" never worked: `if : The term 'if' is not recognized ...`.** Root cause: the TrustedHosts line was `Set-Item ... -Value (if ($cur) {...} else {...})`; `if` is a statement, so inside `( )` PowerShell treats it as a command. Reproduced on PowerShell 7.4; correct form is `$(if ...)`. The whole launcher was rebuilt: script, host and credentials now travel in environment variables and the constant launcher is passed with `-EncodedCommand` (no quoting problems, password no longer on the command line), `Set-ExecutionPolicy` removed from the remote block, TrustedHosts is best-effort, and errors are translated into cause + fix.
- **Editing a device deleted its saved password.** The edit form sends a blank password as "keep it", but the PUT replaced the whole stored device, so the PowerShell/SSH/share password (and any key the form does not send, e.g. per-device thresholds, poll interval) vanished after every edit — WinRM then ran without credentials. Now: blank = keep, unknown keys survive.
- **SNMP polling raised `TypeError: check() missing 1 required positional argument: 'host'` on every poll.** The scheduler called `snmp_check.check(host, ...)`; the function takes `(device_id, host, ...)`.
- **"Metrics to monitor" ticks did nothing** (drawn, never saved). Now stored as `metrics_enabled` and applied after every check: an unticked metric is not collected, recorded, alerted on or shown.
- **PowerShell devices had no latency / packet loss / bandwidth.** Latency and loss come from a real ping run by the server (left out, with a note, when ICMP is blocked — never a made-up 100 % loss); bandwidth is measured per adapter over ~1 s against its link speed.
- **Wrong CPU numbers.** Windows used `Win32_Processor.LoadPercentage` (coarse, often stale). Now: Task-Manager-equivalent `% Processor Utility` counter, else per-core raw deltas, else LoadPercentage (`cpu_source` says which). Linux/SSH used `top -bn1` (average SINCE BOOT on its first screen), broke on comma-decimal locales and mistook the `%CPU` column header for the CPU line; now two iterations 1 s apart with `LC_ALL=C` and a `/proc/stat` fallback; memory uses MemAvailable; every mount is read.
- **Multiple disks**: every fixed drive / mount is collected and shown on the tile (`disk_pct` = the fullest, still used for alerting).
- `Setup-Windows.ps1`: registry `Version` said 10.0; `[Math]::Clamp` (does not exist in Windows PowerShell 5.1) replaced.
- `metric_history` ran a full-table DELETE on every insert; now at most once an hour, with indexes.

**New**
- **Reports** page (`/reports`): daily / weekly / monthly / yearly / custom dates, all devices or a selection, status filter, CSV and PDF download. **Automatic report by e-mail, weekly by default** (frequency, weekday, hour, recipients, formats, scope editable). Backed by hourly roll-ups kept 400 days (`metric_hourly`, `poll_hourly`) because raw samples only live 14 days. History starts when V12.7 first runs.
- **Credential security** (Admin tab): choose the cipher for stored passwords (AES-256-GCM default, ChaCha20-Poly1305, AES-256-GCM-SIV, Fernet legacy) and the hash for access tokens (Argon2id default, scrypt, PBKDF2-SHA512, PBKDF2-SHA256). Changing the cipher re-encrypts every PowerShell / SSH / share / SMTP / SMS / call password at once (config.yaml backed up first); legacy values are migrated automatically at start-up. Token hashes move to the chosen scheme at each user's next login. Admin only.
- **Token e-mails**: the plain-text token is e-mailed only when "E-mail the token in plain text" is ticked (create user and reset token). Unticked = a notification with no secret. E-mail text is HTML-escaped.

**Tests**: `tests/test_v127_backend.py` (70 checks, includes real PowerShell 7.4 runs of the launcher and the metrics script against stubbed Windows data). Not verified: a real Windows host over a real WinRM link, real SMTP, real Windows service.

## V12.6 (2026-11-24) — complete project, port 5050 (upgrades of V11.x keep their old port, e.g. 50113)

- **Fix: WAN speed test "download --" / waiting, then upload.** Root cause found: since about October 2026 `speed.cloudflare.com` answers HTTP 429 to non-browser clients that send **no Referer** on `/__down`; with a Referer it answers 200 (Cloudflare Community thread "Can third-party speed tests and mobile apps use speed.cloudflare.com?", GitHub gnosis/gnosis_vpn-exit_os#15 of 20 Nov 2026). Net-monit sent only a User-Agent. It now runs a small preflight (no Referer -> this dashboard -> Cloudflare's own page), uses what Cloudflare accepts for an hour, sends `Origin` with uploads, and says plainly when Cloudflare refuses everything (with Retry-After). `speedtest.referer: auto|off|"url"` in config.yaml. The browser "PC test" was never affected (browsers send a Referer).
- `Diagnose-SpeedTest.bat` step 5 proves it on your PC: 8 downloads without and with each Referer, accepted counts, the IP Cloudflare sees.
- Tests: `tests/test_speedtest_referer.py` (10; a local server imitates Cloudflare's rule) and `tests/test_speedtest_engine_default.py` (4). Not verified against the real Cloudflare from the build machine (no internet there).
- Includes V12.5 (default engine back to the built-in Cloudflare test) and V12.4 (Traffic self-heal + Reset capture, version labels, repair-mode upgrader).

## V12.5 (2026-11-24) — complete project, port 5050 (upgrades of V11.x keep their old port, e.g. 50113)

- **Fix (my V12.4 mistake): WAN speed test read 23-30 Mbps with 160+ ms latency against Vienna / İzmir while speedtest.net showed ~513 Mbps.** V12.4 made `speedtest-cli` the default engine; it picks faraway servers from Speedtest.net's list (the same bug V10.8 had with Frankfurt, fixed in V10.9). `speedtest_check.py` is now **byte-identical to the V11.3 patch 08 file** and the built-in Cloudflare (DXB) test is the default again. `speedtest-cli` is opt-in only (`speedtest.engine: auto`). Guard tests: `tests/test_speedtest_engine_default.py`.
- **Cloudflare HTTP 429/503 ("download --")** is Cloudflare refusing downloads for your public IP; it cannot be fixed in code. `Diagnose-SpeedTest.bat` now has a step that says whether Cloudflare is refusing your IP right now (8 parallel downloads, status codes, Retry-After, the IP Cloudflare sees). Own-server target (LibreSpeed) is documented in the Setup Guide A5b and as a commented example in `config.yaml`.
- Everything from V12.4 (V12.5 keeps it): version labels, Traffic self-heal + Reset capture, repair-mode upgrader. V12.4's TLS-strictness change and its "auto + fallback" speed-test logic are removed.

## V12.4 (2026-11-23) — complete project, port 5050 (upgrades of V11.x keep their old port, e.g. 50113)

Everything in V12.2 and V12.2-patch-01, plus:

- **Fix:** every visible "V11.3" label (sidebar "About" link, page title, footers) now says V12.4.
- **Fix: Traffic Analyzer stuck on "A capture is already running. Stop it first." with no Stop button.** A capture that died by itself (adapter disabled, raw socket closed by Windows, collector crash) stayed marked "running" on the server. Now: a dead capture is detected, shown as "Stopped (error)" with the reason, and never blocks the next Start. The status call can no longer fail silently (the page used to show "Idle" when it did), and a new **Reset capture** button / `POST /api/traffic/reset` clears any stuck state.
- **(WRONG, reverted in V12.5)** ~~WAN speed test: default engine `auto`~~ — Default engine was changed to `auto`: a nearby Speedtest.net server inside your ISP first (ping is no longer measured to Cloudflare), Cloudflare second. If Cloudflare answers but refuses the download, the test switches to the Speedtest.net engine instead of showing "--". `speedtest.engine: builtin` in config.yaml restores the old behaviour. The relaxed TLS-strictness setting from patch 01 stays (certificates are still verified).
- **New:** `Diagnose-SpeedTest.bat` shows step by step where a speed test fails.
- **Upgrader:** can be re-run on an install that already says V12.x (it refreshes files instead of "STOPPED: already ..."), finds the Windows service by scanning for Net-monit services, and verifies that the process answering on the port really is the new version.

## V12.2 patch 01 (2026-11-23)

- **Fix:** sidebar link, page title and footers still said "Net-monit V11.3" (inherited from V12.0). Now V12.2 everywhere; About shows the live version, port and patches.
- **Fix (probable):** WAN speed test with no download. The speed-test code is identical to V11.3, so the cause is the environment. Python 3.13+ enables strict certificate checking, which fails behind firewalls/proxies that inspect HTTPS; the test now relaxes only that strictness (certificates are still verified).
- **New:** `Diagnose-SpeedTest.bat` shows step by step where a speed test fails (DNS, TCP, TLS strict/relaxed, 1 MB download, the real test).
- Upgrader: after the restart it checks that the answering process is really V12.2 (an old process holding the port is restarted or reported) instead of only checking that something answers.

## V12.2 (includes V12.0 + patch 01)

- **Default port is now 5050** everywhere (app, service, installers, firewall rule, docs). The old 50113/50120 sit in the Windows dynamic port range (49152-65535) that Windows hands to outgoing connections and that Hyper-V/WSL/Docker reserve; on affected machines the service started and stopped at once. Port 5050 fixed it on the reporting machine; the root cause was inferred from that result, not from a captured error.
- **Port pre-flight** (`monitor/portcheck.py`): ports inside a Windows *excluded* range are skipped automatically; ports inside the *dynamic* range are logged as a warning. Existing installs keep whatever port they use (the upgrader pins it).
- **Npcap step in setup** (`setup/Install-Npcap.ps1`, called by Setup.bat and both wizards): already installed -> skip; OEM installer in `setup\deps` -> fully silent; otherwise downloads the newest free installer from npcap.com, verifies its signature and opens Npcap's own wizard. Npcap's free edition has no silent mode and may not be redistributed, so a 100% silent install is only possible with the paid OEM edition. Npcap stays optional: built-in capture works without it.
- About page shows the port actually in use.
- Folder `C:\NetMonit-V12.2`, service `Net_Monit_V122` / `netmonit-v122`.
- New: `V11.8-to-V12.2` upgrade package (keeps data, config, license, service name and port).

## V12.0 patch 01

- **Fix: the Windows service stopped right after starting.** The service now checks that its port can really be bound. Windows reserves port blocks (Hyper-V, WSL, Docker) and a bind there fails with error 10013; Net-monit now logs the reason, takes the next free port and records it in `data\active_port.txt` (the installer reads it, opens the right URL and adds the firewall rule for it).
- **Fix: the Traffic Analyzer's automatic start and old-data cleanup never ran under the Windows service** (the service does not call `initialize()`). They run now.
- **Windows capture without Npcap**: built-in capture with raw sockets (needs Administrator / Local System only). Npcap, when installed, is used automatically for MAC addresses, VLAN tags and advanced filters. Npcap's free edition cannot be redistributed or installed silently, so it is not bundled.
- The interface list no longer depends on scapy (works on a bare Windows install).
- Installer: verifies that every required Python package imports after `pip install` and says clearly if one is missing or the service did not stay running.

## V12.0 (new major release, port 50120)

**New: Traffic Analyzer** (sidebar > Traffic). Everything Sniffnet's engine does, built into Net-monit on the same Flask + SQLite + Python platform.

- Capture from a network card (native on Linux, built-in on Windows with no extra software, scapy on macOS), from a .pcap/.pcapng file, or collect NetFlow v5 / v9 / IPFIX from routers and switches.
- Live chart (incoming above the line, outgoing below), totals, ranked hosts, services, programs and countries; bytes / bits / packets.
- Connections: search, exact match with `=`, filters (program, host, country, AS, protocol, service, IP, port, direction, favorites, blacklisted), sorting, paging, detail panel with latency.
- Service detection (6,000+ ports) with categories, country and AS of every remote host (GeoLite2 or IPinfo databases), reverse DNS, program names, bogon and local-network detection.
- Favorites, an IP blacklist, notifications (traffic above a limit, a favorite active, a blacklisted address contacted) with sounds, e-mail, SMS, voice call, webhook, audit log and a notification log.
- Save packets to .pcap, CSV report, capture history in SQLite, mini-monitor window, automatic start with the service, retention setting.
- Traffic hosts are linked to your monitored Net-monit devices.

**Included from V11.3 patches 06-08**: context-aware "apply to" buttons that really apply, much faster saving (bulk notify loading, no full re-poll after a device save, batched database writes), custom dashboard views and a dashboard that remembers its tab, Save / Save & close / Cancel in every editing window.

**Fixes**: missing favicon (404 on every page); README login instructions (the first-run token is random, in `data/FIRST-RUN-ADMIN-TOKEN.txt`).

**Upgrade notes**: V12 installs side by side (`C:\NetMonit-V12.0`, service `Net_Monit_V120`, Linux `/opt/netmonit-v120`, port 50120). Like earlier major releases a new install folder has a new Device ID, so request a new free license key. To keep your devices and history, copy `config.yaml` and the `data` folder of V11.3 into the V12 folder before the first start (the database is extended automatically). Windows live capture needs no extra software and a service running as Local System (Npcap is optional); Linux needs `CAP_NET_RAW` (the supplied systemd unit grants it).
