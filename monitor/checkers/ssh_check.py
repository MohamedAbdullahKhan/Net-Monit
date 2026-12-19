# =============================================================================
# Net-monit V14.0
# Copyright (c) 2024-2026 Abdullah. All rights reserved.
# Contact: abuabdullah.be@outlook.com
# Unauthorised copying, modification or distribution of this software
# is strictly prohibited without prior written permission from the author.
# =============================================================================
"""
ssh_check.py
Polls Linux/Unix hosts over SSH for CPU / memory / disk utilization, for
boxes that don't run an SNMP agent. Uses plain POSIX tools (top, free, df)
that exist on virtually every distro, so no agent install is required on
the target - just SSH access for a (read-only) monitoring user.

Auth: prefer an SSH key (key_path) over a password. Either way, create a
dedicated low-privilege "monitor" user on each target rather than using root.
"""
import paramiko
import re


def parse_output(output, err=""):
    """Pure parser of the command output (separate so it can be unit-tested without an SSH server)."""
    metrics = {"reachable": True}
    sec = {}
    cur = None
    for ln in output.splitlines():
        if ln.startswith("##"):
            cur = ln[2:].strip(); sec[cur] = []
        elif cur:
            sec[cur].append(ln)

    # CPU -----------------------------------------------------------------------------------------------------
    cpu = None
    m = re.search(r"([\d.]+)\s*%?\s*id\b", re.sub(r"(\d),(\d)", r"\1.\2", " ".join(sec.get("CPU", []))))
    if m:
        cpu = round(max(0.0, min(100.0, 100.0 - float(m.group(1)))), 1)
    if cpu is None:
        stat = [l for l in sec.get("STAT", []) if l.startswith("cpu")]
        if len(stat) >= 2:
            a = [int(x) for x in stat[0].split()[1:9]]; b = [int(x) for x in stat[1].split()[1:9]]
            dt = sum(b) - sum(a); didle = (b[3] + b[4]) - (a[3] + a[4])
            if dt > 0:
                cpu = round(max(0.0, min(100.0, (1 - didle / dt) * 100.0)), 1)
    if cpu is not None:
        metrics["cpu_pct"] = cpu

    # Memory --------------------------------------------------------------------------------------------------
    mem = {}
    for ln in sec.get("MEM", []):
        mm = re.match(r"(\w+):\s+(\d+)", ln)
        if mm:
            mem[mm.group(1)] = int(mm.group(2))
    if mem.get("MemTotal"):
        avail = mem.get("MemAvailable")
        if avail is None:
            avail = mem.get("MemFree", 0) + mem.get("Buffers", 0) + mem.get("Cached", 0)
        metrics["memory_pct"] = round((mem["MemTotal"] - avail) / mem["MemTotal"] * 100, 1)
        metrics["memory_total_gb"] = round(mem["MemTotal"] / 1048576, 1)
        metrics["memory_used_gb"] = round((mem["MemTotal"] - avail) / 1048576, 1)

    # Disks ---------------------------------------------------------------------------------------------------
    disks = []
    for ln in sec.get("DF", []):
        parts = ln.split()
        if len(parts) >= 6 and parts[4].endswith("%") and parts[1] != "0":
            try:
                disks.append({"drive": parts[5], "used_pct": float(parts[4].rstrip("%")),
                              "size_gb": round(int(parts[1]) / 1048576, 1), "free_gb": round(int(parts[3]) / 1048576, 1)})
            except ValueError:
                pass
    if disks:
        worst = max(disks, key=lambda d: d["used_pct"])
        metrics["disks"] = disks
        metrics["disk_pct"] = worst["used_pct"]
        metrics["disk_worst"] = worst["drive"]

    if len(metrics) == 1:
        return {"reachable": False, "error": (err.strip() or "The SSH command returned no data")[:300]}

    return metrics



def check(host, port=22, username="monitor", password=None, key_path=None, timeout=8):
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

        # V12.7 accuracy fixes (every one of these made the Linux numbers wrong before):
        #  * CPU: `top -bn1` prints the average SINCE BOOT on its first screen. Two iterations 1 s apart (-bn2 -d1) and the
        #    LAST %Cpu line is the real current load. Fallback: two /proc/stat reads 1 s apart.
        #  * LC_ALL=C: on a German/French/... locale top prints "93,7 id" and the old regex found nothing.
        #  * Memory: "used" in `free` includes cache on older procps; use total - available (what the kernel can really give).
        #  * Disk: every real mount (not only "/"); disk_pct = the fullest one.
        command = (
            "export LC_ALL=C; "
            "echo '##CPU'; top -bn2 -d1 | grep -E '^%?Cpu\\(s\\)' | tail -1; "
            "echo '##STAT'; head -1 /proc/stat; sleep 1; head -1 /proc/stat; "
            "echo '##MEM'; grep -E '^(MemTotal|MemAvailable|MemFree|Buffers|Cached):' /proc/meminfo; "
            "echo '##DF'; df -P -x tmpfs -x devtmpfs -x squashfs -x overlay -x iso9660 2>/dev/null | tail -n +2"
        )
        stdin, stdout, stderr = client.exec_command(command, timeout=timeout + 6)
        output = stdout.read().decode(errors="ignore")
        err = stderr.read().decode(errors="ignore")

        return parse_output(output, err)

    except paramiko.AuthenticationException:
        return {"reachable": False, "error": "SSH authentication failed"}
    except Exception as exc:  # noqa: BLE001
        return {"reachable": False, "error": str(exc)}
    finally:
        client.close()
