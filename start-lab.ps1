# Starts the Phase 2 lab: Wazuh (inside the Ubuntu WSL distro) and then the portal (PostgreSQL + API + UI).
# Usage:  powershell -ExecutionPolicy Bypass -File .\start-lab.ps1
#
# Why this script: the Wazuh files live in Ubuntu (/opt/companyguard). After a reboot Docker Desktop
# restarts the Wazuh containers before Ubuntu is up, they fail with exit code 127, and stay down.
# Starting them from inside Ubuntu fixes that.
$ErrorActionPreference = 'Stop'
$root = $PSScriptRoot
$wazuhDir = '/opt/companyguard/wazuh-docker/single-node'

# Via cmd so that Windows PowerShell 5.1 does not turn docker's stderr into a terminating error.
function Test-Docker { cmd /c 'docker info >nul 2>&1'; return $LASTEXITCODE -eq 0 }

function Wait-Until([scriptblock]$check, [int]$seconds, [string]$what) {
  $deadline = (Get-Date).AddSeconds($seconds)
  while ((Get-Date) -lt $deadline) {
    if (& $check) { return }
    Start-Sleep 5
  }
  throw "Timed out waiting for $what"
}

if (-not (Test-Path (Join-Path $root '.env'))) {
  throw '.env is missing. Run once:  wsl -u root bash infra/make-portal-env.sh'
}

# 1. Docker Desktop
if (-not (Test-Docker)) {
  Write-Host 'Starting Docker Desktop...'
  Start-Process "$env:ProgramFiles\Docker\Docker\Docker Desktop.exe"
  Wait-Until { Test-Docker } 240 'Docker Desktop'
}

# 2. Wazuh (from inside Ubuntu, so the bind-mounted certificates exist)
Write-Host 'Starting Wazuh...'
# Docker Desktop's WSL integration shows up in Ubuntu a little after the Windows engine is ready.
Wait-Until { cmd /c 'wsl -d Ubuntu -u root -- docker info >nul 2>&1'; $LASTEXITCODE -eq 0 } 120 'Docker inside Ubuntu (Docker Desktop > Settings > Resources > WSL integration > Ubuntu)'
wsl -d Ubuntu -u root -- bash -c "cd $wazuhDir && docker compose up -d"
if ($LASTEXITCODE -ne 0) { throw 'Wazuh did not start. Was infra/wazuh/setup-wazuh.sh run?' }
Wait-Until { (cmd /c 'docker inspect -f "{{.State.Health.Status}}" single-node-wazuh.manager 2>nul') -eq 'healthy' } 300 'the Wazuh manager'

# 3. Portal
Write-Host 'Starting the portal...'
Push-Location $root
try { docker compose up -d } finally { Pop-Location }
if ($LASTEXITCODE -ne 0) { throw 'The portal did not start.' }
Wait-Until { try { (Invoke-WebRequest -UseBasicParsing -TimeoutSec 5 http://127.0.0.1:3000/).StatusCode -eq 200 } catch { $false } } 180 'the portal'

docker ps --format 'table {{.Names}}\t{{.Status}}'
Write-Host ''
Write-Host 'Portal:          http://127.0.0.1:3000' -ForegroundColor Green
Write-Host 'Wazuh dashboard: https://localhost:8443  (user: admin)' -ForegroundColor Green
