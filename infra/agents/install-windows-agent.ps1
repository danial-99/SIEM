# Installs the Wazuh 5.0.0 agent on a Windows 10/11 laptop and enrolls it with a one-time token.
# Run in PowerShell **as Administrator**, on the laptop that gets the agent:
#
#   powershell -ExecutionPolicy Bypass -File install-windows-agent.ps1 -TokenFile .\lt-aman.token -AgentName lt-aman
#
# What it does: downloads the official MSI, checks its SHA512 against Wazuh's published checksum
# (stops if it differs), installs it silently in group "windows", starts the service, waits for enrollment.
param(
  [Parameter(Mandatory)] [string] $TokenFile,
  [Parameter(Mandatory)] [ValidatePattern('^[A-Za-z0-9._-]{1,64}$')] [string] $AgentName,
  [string] $Group = 'windows',
  [string] $Version = '5.0.0'
)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'   # much faster Invoke-WebRequest on Windows PowerShell 5.1

$admin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $admin) { throw 'Run this in PowerShell as Administrator (right-click > Run as administrator).' }
if (-not (Test-Path $TokenFile)) { throw "Token file not found: $TokenFile" }
$token = (Get-Content $TokenFile -Raw).Trim()
if ($token.Length -lt 20) { throw 'The token file looks empty or wrong.' }
if (Get-Service WazuhSvc -ErrorAction SilentlyContinue) {
  throw 'A Wazuh agent is already installed here. Remove it first (Settings > Apps > Wazuh Agent), or ask IT to re-enroll it.'
}

$base = "https://packages.wazuh.com/production/5.x"
$msiName = "wazuh-agent-$Version.msi"
$work = Join-Path $env:TEMP "companyguard-agent"
New-Item -ItemType Directory -Force $work | Out-Null
$msi = Join-Path $work $msiName

Write-Host "Downloading $msiName ..."
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
Invoke-WebRequest -UseBasicParsing "$base/windows/$msiName" -OutFile $msi
# The checksum is served as binary/octet-stream, so save it to a file and read it as text
# (Windows PowerShell 5.1 would otherwise hand back raw bytes).
$sumFile = "$msi.sha512"
Invoke-WebRequest -UseBasicParsing "$base/checksums/wazuh/$Version/$msiName.sha512" -OutFile $sumFile
$expected = ((Get-Content $sumFile -Raw) -split '\s+')[0].Trim().ToLower()
Remove-Item $sumFile -Force
$actual = (Get-FileHash $msi -Algorithm SHA512).Hash.ToLower()
if ($expected -notmatch '^[0-9a-f]{128}$') { Remove-Item $msi -Force; throw "Could not read the published checksum. Nothing was installed." }
if ($actual -ne $expected) {
  Remove-Item $msi -Force
  throw "Checksum mismatch: the download is not the official package. Nothing was installed."
}
$sig = Get-AuthenticodeSignature $msi
if ($sig.Status -ne 'Valid' -or $sig.SignerCertificate.Subject -notmatch 'O="?Wazuh, Inc') {
  Remove-Item $msi -Force
  throw "The MSI is not validly signed by Wazuh, Inc ($($sig.Status)). Nothing was installed."
}
Write-Host 'Checksum OK (matches packages.wazuh.com) and signed by Wazuh, Inc.' -ForegroundColor Green

Write-Host "Installing (agent name '$AgentName', group '$Group') ..."
$log = Join-Path $work 'install.log'
$msiArgs = "/i `"$msi`" /q /l*v `"$log`" WAZUH_ENROLLMENT_TOKEN=`"$token`" WAZUH_AGENT_NAME=`"$AgentName`" WAZUH_AGENT_GROUP=`"$Group`""
$p = Start-Process msiexec.exe -ArgumentList $msiArgs -Wait -PassThru
$msiArgs = $null
$token = $null
if ($p.ExitCode -eq 1603) { throw "Install failed (1603). Restart Windows if an update is pending, then try again. Log: $log" }
if ($p.ExitCode -ne 0) { throw "Install failed (msiexec exit $($p.ExitCode)). Log: $log" }

Start-Service WazuhSvc
$ossecLog = 'C:\Program Files (x86)\ossec-agent\ossec.log'
Write-Host 'Waiting for enrollment (up to 2 minutes) ...'
$deadline = (Get-Date).AddMinutes(2)
$ok = $false
while ((Get-Date) -lt $deadline) {
  Start-Sleep 5
  if ((Test-Path $ossecLog) -and (Select-String -Path $ossecLog -Pattern 'enrollment succeeded' -Quiet)) { $ok = $true; break }
}
Remove-Item $msi -Force -ErrorAction SilentlyContinue

Get-Service WazuhSvc | Format-Table Name, Status -AutoSize
if ($ok) {
  Write-Host "Enrolled. '$AgentName' now reports to CompanyGuard." -ForegroundColor Green
  Write-Host "You can delete the token file now: $TokenFile"
} else {
  Write-Host 'Enrollment not confirmed yet. Last agent log lines:' -ForegroundColor Yellow
  if (Test-Path $ossecLog) { Get-Content $ossecLog -Tail 15 }
  Write-Host 'Common causes: the laptop cannot reach the manager on port 1517 (firewall / different network), or the token expired or was already used.'
}
