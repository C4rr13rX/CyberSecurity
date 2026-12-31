$ErrorActionPreference='Stop'
$ui=(Resolve-Path "$PSScriptRoot\..\ui").Path
$root="$env:LOCALAPPDATA\Paranoid\Phone"
if ((Test-Path "$root\pair.json") -and !(Test-Path "$root\pause")) {
    Start-Process python -ArgumentList '-u',('"' + "$PSScriptRoot\sync.py" + '"') -WindowStyle Hidden -WorkingDirectory $PSScriptRoot
}
Start-Process "$ui\node_modules\electron\dist\electron.exe" -WorkingDirectory $ui -ArgumentList ('"'+$ui+'"') -WindowStyle Normal
