# Net-monit V12.10 — Windows monitoring (WinRM), Reports and Credential security
Step by step. No IT knowledge needed.

## Part 1. Monitor a Windows server with PowerShell / WinRM

Net-monit logs in to the Windows server and reads CPU, memory, every disk and network use. Latency and packet loss are measured by a normal ping from the Net-monit server.

### Step 1.1 — Prepare the Windows server you want to monitor (do this ON that server, once)
1. Press the Windows key, type **PowerShell**, right-click **Windows PowerShell** → **Run as administrator**.
2. Type this and press Enter: `Enable-PSRemoting -Force`
3. If the server is not in a domain and you will use an IP address, also type: `winrm quickconfig -q`
4. Check the firewall allows **TCP port 5985** from the Net-monit server (the command in step 2 normally opens it for the Domain and Private networks; on a **Public** network profile it does not — then run `Enable-PSRemoting -Force -SkipNetworkProfileCheck` and restrict the firewall rule to the Net-monit server's IP).
5. Make sure the account you will use is an **Administrator** on that server, or a member of the group **Remote Management Users** (and, for CPU/disk counters, **Performance Monitor Users**).

### Step 1.2 — Add the device in Net-monit
1. Open Net-monit → **Devices** → **Add device**.
2. Device type **Windows server**, check method **PowerShell (Windows)**.
3. **Remote monitoring: Remote (WinRM)**.
4. **Username**: `DOMAIN\user` for a domain account, or `SERVERNAME\user` (or `.\user` is NOT accepted from another PC — type the server name) for a local account.
5. **Password**: the account's password. It is stored encrypted.
6. Under **Metrics to monitor** tick what you want on the dashboard tile: Latency, Packet loss, CPU %, Memory %, Disk %, Bandwidth %. **Only ticked metrics are collected, alerted on and shown.** (Bandwidth is off by default.)
7. Click **Save**, then press **Test** on the device row. The result line shows every value, one per disk, for example `CPU: 12.4% | Memory: 61.0% | Disk C: 43.2% | Disk D: 88.9% | Bandwidth: 2.1% | Latency: 1 ms | Loss: 0.0%`.

### Step 1.3 — If the Test fails (the message tells you what to do)
**Fastest way to see the real reason:** on the Net-monit server open the install folder, hold Shift, right-click empty space → *Open PowerShell window here* (as Administrator) and run `.\Test-WinRM.bat srv-fs.mydomain.local` (your server name). It checks DNS, port 5985, the local WinRM service, TrustedHosts and a real login, and prints Windows' exact message for the step that fails.

| Message says | What it means | Fix |
|---|---|---|
| username/password rejected | Wrong user/password or not allowed | Use `DOMAIN\user`; make the account an Administrator or member of Remote Management Users on the target |
| Cannot reach WinRM | Port 5985 blocked or WinRM off | Step 1.1 point 2 and 4 |
| not trusted for NTLM / TrustedHosts | Connecting by IP without a domain | The Net-monit service adds the IP itself when it runs as Administrator/LocalSystem (the installer does this). Otherwise on the Net-monit PC, PowerShell as Administrator: `Set-Item WSMan:\localhost\Client\TrustedHosts -Value 'THE-SERVER-IP' -Force` |
| ICMP ping blocked (note in the result) | The server does not answer ping | Allow "File and Printer Sharing (Echo Request - ICMPv4-In)" in the firewall, or untick Latency and Packet loss |

**Editing a device keeps its saved password.** Leave the password box empty to keep it (V12.7 fixed a bug where saving an edit deleted the password).

**Local mode** (Remote = Local) measures the PC that runs Net-monit itself, not the IP you typed.

## Part 2. Reports

1. Click **Reports** in the left menu (Admin and Supervisor roles).
2. **Period**: Daily (last 24 h), Weekly (7 days), Monthly (30 days), Yearly (365 days) or **Custom dates** (pick From and To).
3. **Status**: tick Healthy / Warning / Critical / Offline to list only devices that had that status (choose whether it means "at any time in the period" or "right now"). Nothing ticked = all.
4. **Devices**: tick the devices you want, or none for all. Use the search box to find them.
5. Press **Preview** to see it on screen, **Download PDF** or **Download CSV** to save a file. The CSV opens in Excel.
6. **Automatic report by e-mail** (bottom of the page, **on by default, every Monday 08:00, PDF + CSV**). Admin can change: how often (daily / weekly / monthly), day, hour, PDF/CSV, recipients (empty = the admin + manager e-mails from Settings), and the devices/statuses to include (tick them above, press "Use the devices & statuses ticked above", Save). **Send one now** tests it. E-mail needs SMTP set up in Settings first.

What is in a report: availability % per device (healthy polls ÷ all polls), polls in each status, minimum / average / maximum of every metric, % of time in warning / critical, and the alert list.
**Important:** history for reports starts when V12.7 is first started. A yearly report run in the first week only contains that week; the report says so at the top.

## Part 3. Credential security (Admin panel → Credential security)

Net-monit keeps two kinds of secrets:
- **Passwords it must send to other systems** (PowerShell, SSH, shared folder, SMTP, SMS and call gateway). These are **encrypted** (reversible) — a hash cannot be used here, because Net-monit has to type the real password into the other system.
- **Access tokens** (what people type to sign in). These are only **hashed** (one way). Nobody, including you, can read them back.

**Encryption options** — AES-256-GCM (recommended), ChaCha20-Poly1305, AES-256-GCM-SIV, Fernet (old, 128-bit, not recommended). Pick one → **Apply cipher & re-encrypt everything now**. Every stored password is re-encrypted at once; a copy of `config.yaml` is saved first as `config.yaml.bak-before-recrypt`. On first start of V12.7 old passwords are upgraded automatically to AES-256-GCM.

**Token hash options** — Argon2id (recommended), scrypt, PBKDF2-SHA512, PBKDF2-SHA256. Pick one → **Apply token hash**. New and reset tokens use it immediately; each existing user is moved to it the next time they sign in (a hash cannot be converted without the plain token).

**Only an Admin can see or change this page.**

**Protect the key.** The encryption key is the file `data\secret.key`. Whoever can read both that file and `config.yaml` can decrypt the passwords. In File Explorer: right-click the install folder → Properties → Security → leave only **Administrators** and **SYSTEM**. Keep a separate copy of `secret.key` somewhere safe; without it the stored passwords cannot be recovered (you would have to type them again).

## Part 4. Creating and resetting tokens

Admin Panel → Users. **Add new user** and **Reset token** both have a box **"E-mail the token to the user in plain text"**.
- **Unticked (default)**: the user gets an e-mail saying their account exists / token was reset. **No token in the e-mail.** Give the token to them yourself, or they use **Forgot your token?** on the sign-in page.
- **Ticked**: the e-mail contains the token itself.
- Changing a user's **role** issues a new token and e-mails it in plain text (you are asked to confirm), because there is no other way for the user to learn it.

## Part 5. Upgrading (V11.x / V12.x → V12.8)
1. Extract the upgrade zip, right-click `Upgrade-to-V12.8.bat` → **Run as administrator**, type your current install folder.
2. Wait for the line **DONE ... OPEN THIS ADDRESS: http://localhost:PORT**. **Use exactly that address** (and bookmark it). The upgrader now ends leftover old Net-monit processes first. If it prints a WARNING that another port is still in use, restart the PC or end any `python.exe` of Net-monit in Task Manager — an old copy still answering on its old port is what shows old errors.
3. Press Ctrl+F5 in the browser. The footer must say **V12.8**.
