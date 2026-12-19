# windows_metrics.ps1  (Net-monit V14.0)
# Collects CPU %, memory %, EVERY fixed disk, and NIC bandwidth % from a Windows host and prints ONE line of JSON.
# Runs locally (powershell.exe / pwsh) or as the ScriptBlock of Invoke-Command (WinRM) from powershell_check.py.
# Compatible with Windows PowerShell 5.1 and PowerShell 7. No [Math]::Clamp (does not exist on .NET Framework).
#
# Test by hand on the Windows host:   powershell.exe -NoProfile -File windows_metrics.ps1
#
# V12.7 accuracy notes
#  - CPU: Win32_Processor.LoadPercentage (used up to V12.6) is a coarse snapshot that is often stale or stuck.
#    Order of methods now: (1) Get-Counter '% Processor Utility' = the number Task Manager shows (English Windows),
#    (2) two raw samples of Win32_PerfRawData_PerfOS_Processor per core (works on every language), (3) LoadPercentage.
#    The field "cpu_source" says which one was used.
#  - Memory: (total - free) / total, same as Task Manager's "In use" within a few percent.
#  - Disks: one entry per fixed drive (DriveType 3); disk_pct = the fullest drive; disk_worst = its letter.
#  - Bandwidth: bytes/s measured over a ~1 s window on every adapter that reports a link speed, divided by the link
#    speed. bandwidth_pct = the busiest adapter (same rule as the SNMP check).

$ErrorActionPreference = "Stop"
$warn = New-Object System.Collections.ArrayList

function Get-NicRaw {
    try {
        Get-CimInstance Win32_PerfRawData_Tcpip_NetworkInterface -ErrorAction Stop |
            Where-Object { $_.CurrentBandwidth -gt 0 -and $_.Name -notmatch 'isatap|Teredo|Loopback|Pseudo|WFP|QoS|Filter' }
    } catch { $null }
}

function Get-CpuRawPerCore {
    try { Get-CimInstance Win32_PerfRawData_PerfOS_Processor -ErrorAction Stop | Where-Object { $_.Name -ne '_Total' } } catch { $null }
}

try {
    $nicA = Get-NicRaw
    $cpuA = Get-CpuRawPerCore
    $t0   = Get-Date

    # ---- CPU method 1: Task-Manager-equivalent counter (also provides the 1 s sampling window) ----
    $cpu = $null; $cpuSource = $null
    try {
        $c = Get-Counter -Counter '\Processor Information(_Total)\% Processor Utility' -SampleInterval 1 -MaxSamples 2 -ErrorAction Stop
        $v = $c.CounterSamples | Select-Object -Last 1 -ExpandProperty CookedValue
        if ($null -ne $v) { $cpu = [Math]::Min(100.0, [Math]::Max(0.0, [double]$v)); $cpuSource = "utility" }
    } catch { }

    if ($null -eq $cpuSource) { Start-Sleep -Milliseconds 1000 }
    $nicB = Get-NicRaw
    $cpuB = Get-CpuRawPerCore
    $elapsed = ((Get-Date) - $t0).TotalSeconds

    # ---- CPU method 2: raw per-core delta ----
    if ($null -eq $cpu -and $null -ne $cpuA -and $null -ne $cpuB) {
        $vals = @()
        foreach ($y in $cpuB) {
            $x = $cpuA | Where-Object { $_.Name -eq $y.Name } | Select-Object -First 1
            if ($x) {
                $dN = [double]$y.PercentProcessorTime - [double]$x.PercentProcessorTime
                $dD = [double]$y.Timestamp_Sys100NS   - [double]$x.Timestamp_Sys100NS
                if ($dD -gt 0) { $vals += [Math]::Min(100.0, [Math]::Max(0.0, (1.0 - $dN / $dD) * 100.0)) }
            }
        }
        if ($vals.Count -gt 0) { $cpu = ($vals | Measure-Object -Average).Average; $cpuSource = "rawdelta" }
    }
    # ---- CPU method 3: last resort ----
    if ($null -eq $cpu) {
        $lp = (Get-CimInstance Win32_Processor | Measure-Object -Property LoadPercentage -Average).Average
        if ($null -ne $lp) { $cpu = [double]$lp; $cpuSource = "loadpct" }
    }

    # ---- Memory ----
    $os = Get-CimInstance Win32_OperatingSystem
    $totalKb = [double]$os.TotalVisibleMemorySize
    $freeKb  = [double]$os.FreePhysicalMemory
    $memPct  = [Math]::Round((($totalKb - $freeKb) / $totalKb) * 100.0, 1)

    # ---- Disks (all fixed drives) ----
    $diskList = New-Object System.Collections.ArrayList
    $worstPct = 0.0; $worstDrive = ""
    foreach ($d in (Get-CimInstance Win32_LogicalDisk -Filter "DriveType=3")) {
        if ($d.Size -gt 0) {
            $used = [Math]::Round((([double]$d.Size - [double]$d.FreeSpace) / [double]$d.Size) * 100.0, 1)
            [void]$diskList.Add(@{ drive = [string]$d.DeviceID; label = [string]$d.VolumeName; used_pct = $used;
                                   size_gb = [Math]::Round([double]$d.Size / 1GB, 1); free_gb = [Math]::Round([double]$d.FreeSpace / 1GB, 1) })
            if ($used -ge $worstPct) { $worstPct = $used; $worstDrive = [string]$d.DeviceID }
        }
    }

    # ---- Bandwidth ----
    $bwPct = $null; $bwMbps = $null; $nics = New-Object System.Collections.ArrayList
    if ($null -ne $nicA -and $null -ne $nicB) {
        $sumBps = 0.0; $maxPct = 0.0
        foreach ($b in $nicB) {
            $a = $nicA | Where-Object { $_.Name -eq $b.Name } | Select-Object -First 1
            if ($a) {
                $dT = ([double]$b.Timestamp_Sys100NS - [double]$a.Timestamp_Sys100NS) / 10000000.0
                if ($dT -gt 0) {
                    $bps  = (([double]$b.BytesTotalPersec - [double]$a.BytesTotalPersec) * 8.0) / $dT
                    $link = [double]$b.CurrentBandwidth
                    $pct  = [Math]::Min(100.0, [Math]::Max(0.0, ($bps / $link) * 100.0))
                    $sumBps += [Math]::Max(0.0, $bps)
                    if ($pct -gt $maxPct) { $maxPct = $pct }
                    [void]$nics.Add(@{ name = [string]$b.Name; mbps = [Math]::Round([Math]::Max(0.0, $bps) / 1000000.0, 2);
                                       link_mbps = [Math]::Round($link / 1000000.0, 0); used_pct = [Math]::Round($pct, 2) })
                }
            }
        }
        if ($nics.Count -gt 0) { $bwPct = [Math]::Round($maxPct, 2); $bwMbps = [Math]::Round($sumBps / 1000000.0, 2) }
    }
    if ($null -eq $bwPct) { [void]$warn.Add("bandwidth counters not available on this host") }

    $result = @{
        cpu_pct      = $(if ($null -ne $cpu) { [Math]::Round([double]$cpu, 1) } else { $null })
        cpu_source   = $cpuSource
        memory_pct   = $memPct
        memory_total_gb = [Math]::Round($totalKb / 1MB, 1)
        memory_used_gb  = [Math]::Round(($totalKb - $freeKb) / 1MB, 1)
        disk_pct     = [Math]::Round($worstPct, 1)
        disk_worst   = $worstDrive
        disks        = @($diskList)
        bandwidth_pct  = $bwPct
        bandwidth_mbps = $bwMbps
        nics         = @($nics)
        uptime_hours = [Math]::Round(((Get-Date) - $os.LastBootUpTime).TotalHours, 1)
        hostname     = $env:COMPUTERNAME
        sample_sec   = [Math]::Round($elapsed, 2)
        warnings     = @($warn)
    }
    $result | ConvertTo-Json -Compress -Depth 5
}
catch {
    @{ error = $_.Exception.Message } | ConvertTo-Json -Compress
    exit 1
}
