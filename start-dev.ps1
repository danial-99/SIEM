# Starts the portal on this laptop with in-memory demo data (no Docker needed).
# Usage:  powershell -ExecutionPolicy Bypass -File .\start-dev.ps1
$ErrorActionPreference = 'Stop'
$root = $PSScriptRoot
$mvn = "$env:USERPROFILE\.m2\tools\apache-maven-3.10.2\bin\mvn.cmd"
if (-not (Test-Path $mvn)) { $mvn = Join-Path $root 'backend\mvnw.cmd' }

if (-not $env:CG_DEMO_PASSWORD) {
  Write-Host 'CG_DEMO_PASSWORD is not set. A random password will be printed in the backend console.' -ForegroundColor Yellow
}
if (-not (Test-Path (Join-Path $root 'frontend\node_modules'))) {
  Push-Location (Join-Path $root 'frontend'); npm install; Pop-Location
}

Start-Process powershell -ArgumentList '-NoExit', '-Command', "cd '$root\backend'; & '$mvn' spring-boot:run"
Start-Process powershell -ArgumentList '-NoExit', '-Command', "cd '$root\frontend'; npm run dev"
Write-Host 'Backend: http://localhost:8080   Portal: http://localhost:5173' -ForegroundColor Green
