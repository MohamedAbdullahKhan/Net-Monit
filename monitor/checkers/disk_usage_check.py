# =============================================================================
# Net-monit V14.0
# Copyright (c) 2024-2026 Abdullah. All rights reserved.
# Contact: abuabdullah.be@outlook.com
# Unauthorised copying, modification or distribution of this software
# is strictly prohibited without prior written permission from the author.
# =============================================================================
"""
disk_usage_check.py
Polls free/used disk space on a "shared drive" target - a local/UNC
Windows share or a Linux/NFS mount path - and reports it as disk_pct so
it slots straight into the existing warning/critical threshold engine
(defaults.thresholds.disk_pct) and email alerting, exactly like the
disk_pct already produced by the SSH and PowerShell host checkers.

Two backends, chosen by device.disk.os:
  "windows" - runs PowerShell locally or via WinRM (Invoke-Command),
              reusing the same pwsh/powershell.exe discovery as
              powershell_check.py. Accepts a drive letter ("Z:") or a
              UNC path ("\\fileserver\\share").
  "linux"   - runs `df -P <path>` over SSH, reusing the same paramiko
              connection pattern as ssh_check.py. <path> is wherever the
              share is mounted on that Linux host (e.g. /mnt/shared).

Returns: {"reachable": bool, "disk_pct": float, "free_gb": float,
          "total_gb": float, "error": str (on failure)}
"""
import re
import shutil
import paramiko


def check(device):
    disk_cfg = device.get("disk", {})
    os_type = disk_cfg.get("os", "windows")
    path = disk_cfg.get("path")

    if not path:
        return {"reachable": False, "error": "No 'disk.path' configured for this shared drive"}

    if os_type == "linux":
        return _check_linux(
            host=device["host"],
            path=path,
            port=disk_cfg.get("port", 22),
            username=disk_cfg.get("username", "monitor"),
            password=disk_cfg.get("password"),
            key_path=disk_cfg.get("key_path"),
        )
    return _check_windows(
        host=device["host"],
        path=path,
        remote=_resolve_remote(disk_cfg.get("remote"), path),
        username=disk_cfg.get("username"),
        password=disk_cfg.get("password"),
    )


# --------------------------------------------------------------------------
# Windows: drive letter or UNC path, via local/remote PowerShell
# --------------------------------------------------------------------------
_WIN_SCRIPT = r"""
$ErrorActionPreference = 'Stop'
try {
    $p = '__PATH__'
    $total = [uint64]0; $avail = [uint64]0
    if ($p -match '^[A-Za-z]:\\?$') {
        # Local or mapped drive letter: WMI/CIM is exact (Get-PSDrive returns EMPTY Used/Free for some drives -> the old "0.0 %").
        $dl = $p.Substring(0,1).ToUpper() + ':'
        $d = Get-CimInstance Win32_LogicalDisk -Filter ("DeviceID='" + $dl + "'")
        if (-not $d) { throw ("Drive " + $dl + " does not exist on this machine") }
        $total = [uint64]$d.Size; $avail = [uint64]$d.FreeSpace
    } else {
        # UNC share (\\server\share) or any folder: GetDiskFreeSpaceEx honours the caller's quota and works for UNC paths.
        Add-Type -Namespace NetMonit -Name Fs -MemberDefinition '[System.Runtime.InteropServices.DllImport("kernel32.dll", CharSet=System.Runtime.InteropServices.CharSet.Unicode, SetLastError=true)] public static extern bool GetDiskFreeSpaceEx(string dir, out ulong avail, out ulong total, out ulong free);'
        $q = $p.TrimEnd('\') + '\'
        $drv = $null
        try {
            # Local run with an account typed on the device: connect to the share AS that account (NM_PS_* are set by Net-monit).
            if ($env:NM_PS_USER -and $env:NM_PS_PASS -and $p.StartsWith('\\')) {
                $sec  = ConvertTo-SecureString $env:NM_PS_PASS -AsPlainText -Force
                $cred = New-Object System.Management.Automation.PSCredential($env:NM_PS_USER, $sec)
                $drv  = New-PSDrive -Name ('NM' + [guid]::NewGuid().ToString('N').Substring(0, 6)) -PSProvider FileSystem -Root $p.TrimEnd('\') -Credential $cred -ErrorAction Stop
            }
            [uint64]$a = 0; [uint64]$t = 0; [uint64]$f = 0
            if (-not [NetMonit.Fs]::GetDiskFreeSpaceEx($q, [ref]$a, [ref]$t, [ref]$f)) {
                $c = [System.Runtime.InteropServices.Marshal]::GetLastWin32Error()
                throw ("Windows could not read '" + $p + "': " + (New-Object System.ComponentModel.Win32Exception $c).Message)
            }
            $total = $t; $avail = $a
        } finally { if ($drv) { Remove-PSDrive -Name $drv.Name -Force -ErrorAction SilentlyContinue } }
    }
    if ($total -le 0) { throw ("Windows reported a size of 0 bytes for '" + $p + "' - check the path and the permissions of the monitoring account") }
    $used = $total - $avail
    @{ disk_pct = [math]::Round(($used / $total) * 100.0, 1); free_gb = [math]::Round($avail / 1GB, 2); total_gb = [math]::Round($total / 1GB, 2);
       used_gb = [math]::Round($used / 1GB, 2); free_pct = [math]::Round(($avail / $total) * 100.0, 1) } | ConvertTo-Json -Compress
} catch {
    @{ error = $_.Exception.Message } | ConvertTo-Json -Compress
    exit 1
}
"""


def _windows_ps_snippet(path):
    return _WIN_SCRIPT.replace("__PATH__", path.replace("'", "''"))


def _decorate(r, path, label=""):
    """Add the per-disk list the dashboard/report use, and refuse impossible numbers instead of showing a fake 0."""
    if not r.get("reachable"):
        return r
    total = r.get("total_gb")
    if not total or total <= 0:
        return {"reachable": False, "error": f"The size of '{path}' came back as 0 -- not showing a made-up 0 %. Check the path/permissions."}
    r.setdefault("used_gb", round(total - r.get("free_gb", 0), 2))
    r.setdefault("free_pct", round(100.0 - r["disk_pct"], 1))
    r["disks"] = [{"drive": label or path, "used_pct": r["disk_pct"], "size_gb": total, "free_gb": r.get("free_gb"),
                   "free_pct": r["free_pct"], "used_gb": r["used_gb"]}]
    return r


def _resolve_remote(setting, path):
    """Where the check runs. "remote"/"local" are explicit. Everything else (missing, "auto", or the old hard-coded True that
    every device saved before V12.9) means AUTO: a UNC share (\\\\server\\share) is read by the Net-monit server itself, because a
    remote session cannot reach a share (Windows 'double hop') -- that was the 0.0 % tile; a drive letter is read ON the device."""
    if setting == "remote":
        return True
    if setting in ("local", False):
        return False
    return not str(path or "").startswith("\\\\")


def _check_windows(host, path, remote=True, username=None, password=None, timeout=45):
    from . import powershell_check
    data = powershell_check.run_ps_script(host, _windows_ps_snippet(path), remote=bool(remote), username=username,
                                          password=password, timeout=timeout)
    if not isinstance(data, dict):
        return {"reachable": False, "error": "Unexpected output from the disk script"}
    if data.get("error"):
        err = str(data["error"])
        if remote and path.startswith("\\\\") and ("denied" in err.lower() or "access" in err.lower()):
            err += " [A UNC share cannot be read THROUGH a remote session (Windows 'double hop'). Untick 'run on the device' (remote) so Net-monit's own server reads the share.]"
        return {"reachable": False, "error": err[:700]}
    data["reachable"] = True
    return _decorate(data, path)


# --------------------------------------------------------------------------
# Linux/NFS: mount path, via SSH (same approach as ssh_check.py)
# --------------------------------------------------------------------------
def _check_linux(host, path, port=22, username="monitor", password=None, key_path=None, timeout=8):
    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())

    try:
        connect_kwargs = dict(hostname=host, port=port, username=username, timeout=timeout)
        if key_path:
            connect_kwargs["pkey"] = paramiko.RSAKey.from_private_key_file(key_path)
        elif password:
            connect_kwargs["password"] = password
        else:
            return {"reachable": False, "error": "No SSH credentials configured (key_path or password)"}

        client.connect(**connect_kwargs)

        safe_path = path.replace("'", "'\''")
        command = f"df -Pk '{safe_path}' | tail -1"
        stdin, stdout, stderr = client.exec_command(command, timeout=timeout)
        output = stdout.read().decode(errors="ignore")
        err = stderr.read().decode(errors="ignore")

        # df -Pk: Filesystem 1K-blocks Used Available Capacity Mounted-on
        match = re.search(r"\S+\s+(\d+)\s+(\d+)\s+(\d+)\s+(\d+)%", output)
        if not match:
            return {"reachable": False, "error": (err or f"Path not found or not mounted: {path}").strip()[:300]}

        total_kb, used_kb, avail_kb, pct = match.groups()
        r = {
            "reachable": True,
            "disk_pct": float(pct),
            "free_gb": round(int(avail_kb) / (1024 * 1024), 2),
            "total_gb": round(int(total_kb) / (1024 * 1024), 2),
            "used_gb": round(int(used_kb) / (1024 * 1024), 2),
        }
        return _decorate(r, path)

    except paramiko.AuthenticationException:
        return {"reachable": False, "error": "SSH authentication failed"}
    except Exception as exc:  # noqa: BLE001
        return {"reachable": False, "error": str(exc)}
    finally:
        client.close()
