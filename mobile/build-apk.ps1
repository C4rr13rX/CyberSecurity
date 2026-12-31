$ErrorActionPreference='Stop'
Set-Location $PSScriptRoot
$env:ANDROID_HOME="$env:LOCALAPPDATA\Android\Sdk"
$root="$env:LOCALAPPDATA\Paranoid"
New-Item -ItemType Directory -Force $root | Out-Null
if (!(Test-Path "$root\sign.xml")) {
 $bytes=[Security.Cryptography.RandomNumberGenerator]::GetBytes(32)
 ConvertTo-SecureString ([Convert]::ToBase64String($bytes)) -AsPlainText -Force | Export-Clixml "$root\sign.xml"
}
$env:PARANOID_SIGN=[System.Net.NetworkCredential]::new('',(Import-Clixml "$root\sign.xml")).Password
if (!(Test-Path "$root\mobile.p12")) {
 keytool -genkeypair -keystore "$root\mobile.p12" -storepass:env PARANOID_SIGN -keypass:env PARANOID_SIGN -alias paranoid -keyalg RSA -keysize 3072 -validity 9000 -dname "CN=Paranoid Local"
 if ($LASTEXITCODE) {exit 1}
}
$g=(Get-ChildItem "$env:USERPROFILE\.gradle\wrapper\dists\gradle-8.14.3-bin\*\gradle-8.14.3\bin\gradle.bat")[0]
& $g.FullName --offline --max-workers=2 assembleRelease
exit $LASTEXITCODE
