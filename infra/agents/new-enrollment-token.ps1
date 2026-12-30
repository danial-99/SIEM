# Creates a Wazuh 5.0 enrollment token for ONE agent and saves it to a file (it is not printed).
#
#   powershell -ExecutionPolicy Bypass -File infra\agents\new-enrollment-token.ps1 -Name lt-aman
#
# -Address is the IP the agent will connect to. It must be in the manager's listener certificate
# (setup-wazuh.sh: the laptop's LAN IP and the VMware host IPs). Default: this laptop's Wi-Fi/Ethernet IP.
# The token works once (-MaxUses 1) and expires after 2 days, so a leaked file is of little use.
param(
  [Parameter(Mandatory)] [ValidatePattern('^[A-Za-z0-9._-]{1,64}$')] [string] $Name,
  [string] $Address,
  [int] $MaxUses = 1,
  [string] $Ttl = '2d'
)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$dir = Join-Path $root 'infra\agents\tokens'

if (-not $Address) {
  $Address = (Get-NetIPAddress -AddressFamily IPv4 |
    Where-Object { $_.InterfaceAlias -match '^(Wi-Fi|Ethernet)' -and $_.IPAddress -notlike '169.254*' } |
    Select-Object -First 1).IPAddress
  if (-not $Address) { throw 'Could not find this laptop''s LAN IP. Pass -Address.' }
}

New-Item -ItemType Directory -Force $dir | Out-Null
$file = Join-Path $dir "$Name.token"
$errFile = [IO.Path]::GetTempFileName()
$token = cmd /c "docker exec single-node-wazuh.manager /var/wazuh-manager/bin/wazuh-manager-authd --create-enrollment-token --address $Address --ttl $Ttl --max-uses $MaxUses --description ""CompanyGuard $Name"" 2>""$errFile"""
$code = $LASTEXITCODE
$details = Get-Content $errFile -Raw -ErrorAction SilentlyContinue
Remove-Item $errFile -Force -ErrorAction SilentlyContinue
if ($code -ne 0 -or -not $token) {
  throw "Token not created (exit $code). $details  Is the address $Address in the manager certificate? Run start-lab.ps1 if Wazuh is down."
}

Set-Content -Path $file -Value ($token | Select-Object -First 1).Trim() -NoNewline -Encoding ascii
# Only the current user may read the file.
icacls $file /inheritance:r /grant:r "$($env:USERNAME):(R,W)" | Out-Null

Write-Host "Token for '$Name' saved to $file" -ForegroundColor Green
Write-Host "Agent connects to: ${Address}:1517  |  uses: $MaxUses  |  expires in: $Ttl"
Write-Host 'Copy the file to the target laptop (USB or a private chat), then run install-windows-agent.ps1 there as Administrator.'
