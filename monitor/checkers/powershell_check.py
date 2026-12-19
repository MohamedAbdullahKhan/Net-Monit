# =============================================================================
# Net-monit V14.0
# Copyright (c) 2024-2026 Abdullah. All rights reserved.
# Contact: abuabdullah.be@outlook.com
# Unauthorised copying, modification or distribution of this software
# is strictly prohibited without prior written permission from the author.
# =============================================================================
"""
powershell_check.py  --  V14.0
Polls Windows hosts (CPU / memory / every disk / bandwidth) locally or over WinRM.

V12.7 rewrite of how PowerShell is launched
  * ROOT CAUSE of "if : The term 'if' is not recognized ..." on every WinRM poll (V4.0 - V12.6): the TrustedHosts line was
        Set-Item ... -Value (if ($cur) {...} else {...})
    `if` is a statement, not an expression, so inside ( ) PowerShell treats it as a command name. The correct form is
    $( if ... ). Reproduced on PowerShell 7.4 and fixed.
  * Nothing is spliced into a command string any more. The script body, host and credentials travel in environment
    variables (NM_PS_BODY / NM_PS_HOST / NM_PS_USER / NM_PS_PASS) and the small constant launcher is passed with
    -EncodedCommand. No quoting problems, no 32 k command-line limit, and the password no longer appears in the
    process command line.
  * `Set-ExecutionPolicy` inside the remote block is gone (it throws when a Group Policy owns the policy and is not
    needed for a ScriptBlock). Adding the target to TrustedHosts is best-effort and reported, not fatal.
  * Errors are translated into a one-line cause + fix (credentials / WinRM not enabled / firewall / TrustedHosts).
  * latency_ms / packet_loss_pct for PowerShell, SSH and SNMP devices come from add_ping_metrics() (a real ping from the
    monitoring server); they are only reported when ICMP actually answers, never as a made-up 100 % loss.
"""
import base64
import json
import logging
import os
import shutil
import subprocess
from pathlib import Path

log = logging.getLogger("monitor.ps_check")

SCRIPT_PATH = Path(__file__).resolve().parent.parent.parent / "scripts" / "windows_metrics.ps1"

# Constant launchers. They only read environment variables, so no user data is ever placed in code text.
_LAUNCH_LOCAL = r"""
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
try {
    $body = [System.Text.Encoding]::UTF8.GetString([System.Convert]::FromBase64String($env:NM_PS_BODY))
    $sb = [ScriptBlock]::Create($body)
    & $sb
} catch {
    @{ error = $_.Exception.Message } | ConvertTo-Json -Compress
    exit 1
}
"""

_LAUNCH_REMOTE = r"""
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
try {
    $body = [System.Text.Encoding]::UTF8.GetString([System.Convert]::FromBase64String($env:NM_PS_BODY))
    $sb   = [ScriptBlock]::Create($body)
    $h    = $env:NM_PS_HOST
    # Best effort: WinRM refuses IP-address targets with NTLM unless the target is in TrustedHosts.
    # (V12.7: $(if ...) -- the old "(if ...)" was the 'if is not recognized' error.)
    try {
        $cur = (Get-Item WSMan:\localhost\Client\TrustedHosts -ErrorAction Stop).Value
        if ($cur -ne '*' -and (@($cur -split ',' | ForEach-Object { $_.Trim() }) -notcontains $h)) {
            $new = $(if ($cur) { "$cur,$h" } else { $h })
            Set-Item WSMan:\localhost\Client\TrustedHosts -Value $new -Force -ErrorAction Stop
        }
    } catch { }
    $icArgs = @{ ComputerName = $h; ScriptBlock = $sb; ErrorAction = 'Stop' }
    if ($env:NM_PS_USER) {
        # V12.9: ConvertTo-SecureString throws "Cannot bind argument to parameter 'String' because it is an empty string"
        # when no password is stored; say what is really wrong instead.
        if (-not $env:NM_PS_PASS) { throw 'NO_PASSWORD_STORED' }
        $sec = ConvertTo-SecureString $env:NM_PS_PASS -AsPlainText -Force
        $icArgs.Credential = New-Object System.Management.Automation.PSCredential($env:NM_PS_USER, $sec)
        $icArgs.Authentication = 'Negotiate'
    }
    if ($env:NM_PS_SSL -eq '1') { $icArgs.UseSSL = $true }
    if ($env:NM_PS_PORT) { $icArgs.Port = [int]$env:NM_PS_PORT }
    # Session options are a nicety (timeouts, optional certificate skip): never let them break the connection.
    $so = $null
    try {
        if ($env:NM_PS_SKIPCA -eq '1') { $so = New-PSSessionOption -SkipCACheck -SkipCNCheck -SkipRevocationCheck -OperationTimeout 30000 }
        else { $so = New-PSSessionOption -OperationTimeout 30000 }
    } catch { $so = $null }
    if ($so) { $icArgs.SessionOption = $so }
    Invoke-Command @icArgs
} catch {
    @{ error = $_.Exception.Message } | ConvertTo-Json -Compress
    exit 1
}
"""


def _powershell_binary():
    """Find whichever PowerShell is available on this machine."""
    for candidate in ("pwsh", "powershell.exe", "powershell"):
        if shutil.which(candidate):
            return candidate
    return None


def _read_script() -> str:
    try:
        return SCRIPT_PATH.read_text(encoding="utf-8-sig")
    except FileNotFoundError:
        log.warning("windows_metrics.ps1 not found at %s -- using inline fallback", SCRIPT_PATH)
        return _inline_fallback_script()


def _inline_fallback_script() -> str:
    """Minimal metrics script used only when windows_metrics.ps1 is missing."""
    return r"""
try {
    $os  = Get-CimInstance Win32_OperatingSystem
    $mem = [math]::Round((($os.TotalVisibleMemorySize - $os.FreePhysicalMemory) / $os.TotalVisibleMemorySize) * 100, 1)
    $cpu = [math]::Round((Get-CimInstance Win32_Processor | Measure-Object -Property LoadPercentage -Average).Average, 1)
    $disks = @(); $worst = 0
    foreach ($d in (Get-CimInstance Win32_LogicalDisk -Filter "DriveType=3")) { if ($d.Size -gt 0) {
        $u = [math]::Round((($d.Size - $d.FreeSpace) / $d.Size) * 100, 1); $disks += @{ drive = $d.DeviceID; used_pct = $u }
        if ($u -gt $worst) { $worst = $u } } }
    @{ cpu_pct = $cpu; cpu_source = "loadpct"; memory_pct = $mem; disk_pct = $worst; disks = @($disks);
       hostname = $env:COMPUTERNAME } | ConvertTo-Json -Compress -Depth 4
} catch { @{ error = $_.Exception.Message } | ConvertTo-Json -Compress; exit 1 }
"""


def friendly_error(raw: str, host: str = "", remote: bool = True) -> str:
    """One-line cause + fix for the errors people actually hit. The original text is appended so nothing is hidden."""
    t = (raw or "").strip()
    low = t.lower()
    hint = ""
    if "no_password_stored" in low or "empty string" in low:
        hint = ("No password is saved for this device (older Net-monit versions deleted it when you edited the device). "
                "Open the device -> Edit, type the password again, Save.")
    elif "is not recognized" in low and "'if'" in low:
        hint = "Net-monit older than V12.7 built an invalid WinRM command. Upgrade to V12.7."
    elif "access is denied" in low or "logon failure" in low or "0x8007052e" in low or "unauthorized" in low or "authentication" in low and "fail" in low:
        hint = ("Windows rejected the username/password. Use DOMAIN\\user (or .\\user / HOST\\user for a local account), "
                "and the account must be an Administrator or in 'Remote Management Users' on %s." % (host or "the target"))
    elif "kerberos" in low or "0x80090322" in low or "spn" in low.split() or "target principal name" in low:
        hint = ("Kerberos login failed. Put the server's exact FQDN (e.g. srv-fs.mydomain.local) in Host -- not an alias or an IP -- "
                "make sure the clocks of both machines are within 5 minutes of the domain controller, and use DOMAIN\\user.")
    elif "cannot be resolved" in low or "name or service not known" in low or "no such host" in low:
        hint = "The server name cannot be resolved by DNS from the Net-monit server. Fix DNS or use the IP address (then it must be in TrustedHosts)."
    elif "trustedhosts" in low or "default authentication may be used with an ip address" in low:
        hint = ("The target is not trusted for NTLM. Net-monit tries to add it to TrustedHosts automatically; that needs the "
                "Net-monit service to run as Administrator/LocalSystem. Manually: Set-Item WSMan:\\localhost\\Client\\TrustedHosts -Value '%s' -Force" % (host or "<ip>"))
    elif ("cannot connect" in low or "winrm cannot complete" in low or "wsmanfault" in low or "5985" in low or "5986" in low
          or "timed out" in low or "the client cannot connect" in low):
        hint = ("The network path to %s is fine (port reachable) but WinRM did not accept the request. On the TARGET, as Administrator, run: "
                "Enable-PSRemoting -Force   then   winrm enumerate winrm/config/listener   (there must be a listener for HTTP 5985 or HTTPS 5986). "
                "Check that Host is the server's exact name, and that the firewall rule 'Windows Remote Management' is enabled for the "
                "network profile the server is on (Domain/Private/Public)." % (host or "the target"))
    elif "no powershell interpreter" in low:
        hint = "Install PowerShell 7 (pwsh) or run Net-monit on Windows."
    elif "winrm" in low and ("not running" in low or "service" in low):
        hint = "The WinRM service on the Net-monit server is not running. Run: Start-Service WinRM (Administrator)."
    return (hint + " [" + t[:300] + "]") if hint else t[:500]



def _open_ports(ip, ports, timeout=1.5):
    """Which of `ports` accept a TCP connection on `ip` (probed in parallel; used to tell 'server is down' from 'WinRM is blocked')."""
    import socket, concurrent.futures as cf
    def one(pt):
        try:
            sk = socket.create_connection((ip, pt), timeout=timeout); sk.close(); return pt
        except Exception:
            return None
    with cf.ThreadPoolExecutor(max_workers=max(1, len(ports))) as ex:
        return sorted(x for x in ex.map(one, ports) if x)


def unreachable_message(host, ip, all_ips, port, refused, up_ports, other_winrm_port, timeout=4):
    """Exact, actionable one-paragraph cause for 'TCP <port> not reachable' (pure function, unit-tested)."""
    ips = ", ".join(all_ips[:4]) + (" ..." if len(all_ips) > 4 else "")
    head = f"TCP port {port} on {host} (resolves to {ips}) "
    head += "refused the connection." if refused else f"did not answer within {int(timeout)}s."
    if other_winrm_port:
        use = 'plain HTTP (set "WinRM transport" to HTTP)' if other_winrm_port == 5985 else 'HTTPS (set "WinRM transport" to HTTPS, port 5986)'
        return head + f" But port {other_winrm_port} IS open on that server: use {use}."
    if refused:
        return head + (" The server is up but nothing listens there: WinRM is not enabled. On the TARGET, as Administrator, run: "
                       "Enable-PSRemoting -Force")
    if up_ports:
        names = {445: "file sharing 445", 135: "RPC 135", 3389: "Remote Desktop 3389"}
        up = ", ".join(names.get(p, str(p)) for p in up_ports)
        return head + (f" The server IS up (it answers on {up}), so a firewall is blocking WinRM. On the TARGET open the rule "
                       f"'Windows Remote Management (HTTP-In)' for the network profile the server is on (on a Public profile it only allows the "
                       f"local subnet; Net-monit is in another subnet), or run: Enable-PSRemoting -Force -SkipNetworkProfileCheck. "
                       f"Also check any network firewall between this server and the host.")
    return head + (f" No other port answers on {ip} either, so the server is switched off or unreachable from this server, the DNS name points to a "
                   f"wrong / old address ({ip}), or a firewall blocks this server completely. Check that {ip} really is that server, and try "
                   f"'ping {ip}' from this machine.")


def preflight(host, ssl=False, port=None, timeout=4.0):
    """Cheap, exact network test from the Net-monit server BEFORE starting PowerShell. Returns None when WinRM's port answers,
    otherwise a precise cause. (The Windows message 'WinRM cannot complete the operation' hides whether the cause is DNS, a closed
    port or the WinRM service itself.)"""
    import socket
    port = int(port or (5986 if ssl else 5985))
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        return f"DNS: this server cannot resolve '{host}' ({exc.strerror or exc}). Fix DNS / the host name, or enter the IP address (an IP then needs TrustedHosts or HTTPS)."
    all_ips = []
    for inf in infos:
        if inf[4][0] not in all_ips:
            all_ips.append(inf[4][0])
    last = None
    for fam, typ, proto, _c, addr in infos[:4]:
        sk = socket.socket(fam, typ, proto); sk.settimeout(timeout)
        try:
            sk.connect(addr); sk.close(); return None
        except Exception as exc:
            last = exc
        finally:
            try: sk.close()
            except Exception: pass
    ip = all_ips[0]
    other = 5985 if port == 5986 else 5986
    probe = _open_ports(ip, [other, 445, 135, 3389])
    return unreachable_message(host, ip, all_ips, port, isinstance(last, ConnectionRefusedError),
                               [p for p in probe if p != other], other if other in probe else None, timeout)


def _run(launcher: str, body: str, host: str, username, password, timeout: int, ssl=False, port=None, skip_ca=False):
    """Run `launcher` with the data in env vars. Returns (rc, stdout, stderr)."""
    binary = _powershell_binary()
    if not binary:
        return None, "", "No PowerShell interpreter found on PATH. Install PowerShell 7 (pwsh) or run the app on a Windows host."
    env = dict(os.environ)
    env["NM_PS_BODY"] = base64.b64encode(body.encode("utf-8")).decode("ascii")
    env["NM_PS_HOST"] = host or ""
    env["NM_PS_USER"] = username or ""
    env["NM_PS_PASS"] = password or ""
    env["NM_PS_SSL"] = "1" if ssl else "0"
    env["NM_PS_PORT"] = str(port) if port else ""
    env["NM_PS_SKIPCA"] = "1" if skip_ca else "0"
    enc = base64.b64encode(launcher.encode("utf-16-le")).decode("ascii")
    cmd = [binary, "-NoProfile", "-NonInteractive"]
    if os.name == "nt":
        cmd += ["-ExecutionPolicy", "Bypass"]
    cmd += ["-EncodedCommand", enc]
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, env=env,
                           **({"creationflags": 0x08000000} if os.name == "nt" else {}))   # CREATE_NO_WINDOW
        return r.returncode, (r.stdout or ""), (r.stderr or "")
    except subprocess.TimeoutExpired:
        return None, "", f"PowerShell check timed out after {timeout}s"
    except Exception as exc:
        return None, "", f"Subprocess error: {exc}"


def _parse_json_line(stdout: str):
    lines = [l.strip() for l in stdout.splitlines() if l.strip().startswith(("{", "["))]
    if not lines:
        return None
    try:
        return json.loads(lines[-1])
    except json.JSONDecodeError as exc:
        return {"error": f"JSON parse error: {exc} -- raw: {lines[-1][:200]}"}


def run_ps_script(host, script_body, remote=False, username=None, password=None, timeout=45, ssl=False, port=None, skip_ca=False):
    """General helper used by service_check.py / task_check.py / disk checks: run a script body (local or WinRM), return parsed
    JSON or {"error": "..."}. Never raises."""
    if remote:
        if not host:
            return {"error": "No host / IP address is set for this device."}
        if username and not password:
            return {"error": friendly_error("NO_PASSWORD_STORED", host, True)}
        pf = preflight(host, ssl=ssl, port=port)
        if pf:
            return {"error": pf}
    rc, out, err = _run(_LAUNCH_REMOTE if remote else _LAUNCH_LOCAL, script_body, host, username, password, timeout, ssl, port, skip_ca)
    data = _parse_json_line(out)
    if data is None:
        return {"error": friendly_error(err or out or "PowerShell produced no JSON output", host, remote)}
    if isinstance(data, dict) and data.get("error"):
        data["error"] = friendly_error(str(data["error"]), host, remote)
    return data


def conn_args(pc: dict) -> dict:
    """Keyword arguments for run_ps_script()/check() from a device's `powershell` block (HTTPS, custom port, skip cert check)."""
    pc = pc or {}
    return {"ssl": bool(pc.get("use_ssl")), "port": pc.get("port") or None, "skip_ca": bool(pc.get("skip_cert_check"))}


def check(host, remote=False, use_winrm=True, username=None, password=None, timeout=60, ssl=False, port=None, skip_ca=False):
    """
    Run the metrics script against `host`.
      remote=True  -> WinRM (Invoke-Command) to `host`
      remote=False -> runs on the machine that runs Net-monit (the metrics are THIS machine's)
    Returns the metrics dict + reachable. Latency/loss are added by add_ping_metrics() in the scheduler.
    """
    data = run_ps_script(host, _read_script(), remote=bool(remote), username=username, password=password, timeout=timeout,
                         ssl=ssl, port=port, skip_ca=skip_ca)
    if not isinstance(data, dict):
        return {"reachable": False, "error": "Unexpected output from the metrics script"}
    if data.get("error"):
        return {"reachable": False, "error": str(data["error"])[:600]}
    if data.get("cpu_pct") is None and data.get("memory_pct") is None:
        return {"reachable": False, "error": "The metrics script returned no CPU and no memory value"}
    data["reachable"] = True
    for k in ("disks", "nics"):                  # PowerShell 5.1 can collapse a 1-element array into an object
        if isinstance(data.get(k), dict):
            data[k] = [data[k]]
    for k in [k for k, v in data.items() if v is None]:
        data.pop(k)                              # null bandwidth etc. => "not measured", never a fake 0
    return data


# ---------------------------------------------------------------------------------------------------------------------
# Latency / packet loss for methods that do not measure them themselves (PowerShell, SSH, SNMP).
# ---------------------------------------------------------------------------------------------------------------------
def add_ping_metrics(host, metrics, timeout_ms=1000, count=4):
    """Adds latency_ms + packet_loss_pct from a real ping. If ICMP is blocked but the primary check worked, the two
    values are simply left out (and a warning is added) -- a firewall that drops ping is not 100 % packet loss."""
    try:
        from . import ping_check
        p = ping_check.check(host, timeout_ms=timeout_ms, count=count)
    except Exception as exc:                      # never let the extra ping break the real check
        metrics.setdefault("warnings", []).append(f"ping not available: {exc}")
        return metrics
    if p.get("reachable"):
        if p.get("latency_ms") is not None:
            metrics["latency_ms"] = p["latency_ms"]
        metrics["packet_loss_pct"] = p.get("packet_loss_pct", 0.0)
    elif metrics.get("reachable"):
        metrics.setdefault("warnings", []).append("ICMP ping is blocked or unanswered, so latency and packet loss are unavailable (the host itself answered the check).")
    return metrics


# Back-compat names (older code / tests)
def build_remote_invoke_command(host, username, password, script_body):
    """Deprecated: kept so old callers import. Returns a readable command; the poller uses run_ps_script() instead."""
    return _LAUNCH_REMOTE
