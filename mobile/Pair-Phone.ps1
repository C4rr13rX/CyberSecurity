$ErrorActionPreference = 'Stop'
$adb = (Get-Command adb.exe -CommandType Application | Select-Object -First 1).Source
$serial = & $adb -d get-serialno
if ($LASTEXITCODE -ne 0 -or !$serial -or $serial -eq 'unknown') {
    throw 'Connect one authorized Android device by USB.'
}
$state = & $adb -s $serial get-state
if ($LASTEXITCODE -ne 0 -or $state -ne 'device') { throw 'The phone is not authorized.' }
$root = Join-Path $env:LOCALAPPDATA 'Paranoid\Phone'
New-Item -ItemType Directory -Path $root -Force | Out-Null
$pair = Join-Path $root 'pair.json'
if (Test-Path $pair) {
    $old = Get-Content -Raw $pair | ConvertFrom-Json
    if ($old.serial -ne $serial) { throw 'A different phone is paired. Archive its evidence before changing devices.' }
}
@{ serial = $serial; adb = $adb } | ConvertTo-Json | Set-Content $pair -Encoding utf8NoBOM
Write-Output 'Paired locally. Enable USB export in Paranoid Mobile to sync.'
