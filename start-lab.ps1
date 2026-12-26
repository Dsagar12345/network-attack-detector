# Starts the lab. start-lab.cmd runs this, so you don't have to change any PowerShell settings.

Set-Location $PSScriptRoot

docker version --format '{{.Server.Version}}' | Out-Null
if ($LASTEXITCODE -ne 0) {
    Write-Output 'Docker is not running. Open Docker Desktop, wait until it says "Engine running", and try again.'
    exit 1
}

# Without this setting, Docker would take every build for a change and restart everything each time.
$env:BUILDX_NO_DEFAULT_ATTESTATIONS = '1'
docker compose build
if ($LASTEXITCODE -ne 0) { exit 1 }
docker compose up --detach --wait
if ($LASTEXITCODE -ne 0) { exit 1 }

# If my Active Directory lab is on and lies next to this folder, its Splunk gets the alerts too.
$settings = Join-Path $PSScriptRoot '..\ad-attack-detection-lab\.env'
if ((Test-Path $settings) -and (docker ps --quiet --filter 'name=^splunk$' --filter 'network=ad-lab_lab')) {
    $env:SPLUNK_PASSWORD = (Get-Content $settings -Raw | ConvertFrom-StringData).SPLUNK_PASSWORD
    docker compose --file docker-compose.yml --file docker-compose.splunk.yml up --detach splunk-sender
    if ($LASTEXITCODE -eq 0) { Write-Output 'The Splunk of the Active Directory lab gets the alerts too.' }
}

Write-Output ''
Write-Output 'The alerts:  http://localhost:8090'
Write-Output ''
Write-Output 'Next: docker compose exec office normal-day'
