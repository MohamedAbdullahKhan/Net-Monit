# Test-WinRM.ps1 -- Net-monit V14.0
# Run on the Net-monit server (PowerShell as Administrator):  .\Test-WinRM.ps1 -Server srv-fs.mydomain.local
# Shows step by step where a WinRM connection to a Windows server stops working, with the exact Windows message.
param([Parameter(Mandatory = $true)][string]$Server, [string]$User = "")
$ErrorActionPreference = "Continue"
Write-Host "`n[1/5] DNS lookup of $Server ..." -ForegroundColor Cyan
try { (Resolve-DnsName $Server -ErrorAction Stop | Where-Object { $_.IPAddress } | Select-Object -First 3 | ForEach-Object { "  -> " + $_.IPAddress }) } catch { Write-Host "  FAILED: $($_.Exception.Message)" -ForegroundColor Red }
Write-Host "`n[2/5] Can this PC reach TCP 5985 (WinRM) on $Server ?" -ForegroundColor Cyan
$t = Test-NetConnection -ComputerName $Server -Port 5985 -WarningAction SilentlyContinue
if ($t.TcpTestSucceeded) { Write-Host "  OK - port 5985 open" -ForegroundColor Green } else { Write-Host "  CLOSED. On $Server run (Administrator):  Enable-PSRemoting -Force   and allow TCP 5985 in the firewall." -ForegroundColor Red }
Write-Host "`n[3/5] WinRM service on THIS PC:" -ForegroundColor Cyan
Get-Service WinRM | Format-Table Status, Name -AutoSize | Out-String | Write-Host
Write-Host "[4/5] Is $Server in TrustedHosts here? (needed only for IP addresses / non-domain PCs)" -ForegroundColor Cyan
try { Write-Host ("  TrustedHosts = '" + (Get-Item WSMan:\localhost\Client\TrustedHosts).Value + "'") } catch { Write-Host "  cannot read: $($_.Exception.Message)" -ForegroundColor Yellow }
Write-Host "`n[5/5] Real login test (a password box will open) ..." -ForegroundColor Cyan
if ($User) { $cred = Get-Credential -UserName $User -Message "Account on $Server" } else { $cred = Get-Credential -Message "DOMAIN\user on $Server" }
try {
    $r = Invoke-Command -ComputerName $Server -Credential $cred -Authentication Negotiate -ErrorAction Stop -ScriptBlock { "$env:COMPUTERNAME  CPU-counter-ok=" + [bool](Get-Counter '\Processor(_Total)\% Processor Time' -ErrorAction SilentlyContinue) }
    Write-Host "  SUCCESS: $r" -ForegroundColor Green
    Write-Host "  WinRM works. In Net-monit use exactly this host name and this account." -ForegroundColor Green
} catch {
    Write-Host "  FAILED. Windows says:" -ForegroundColor Red
    Write-Host ("  " + $_.Exception.Message)
    Write-Host "`n  Send this text to your administrator / to Claude." -ForegroundColor Yellow
}
Read-Host "`nPress Enter to close"
