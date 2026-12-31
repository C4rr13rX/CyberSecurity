param([ValidateSet('codex','agy','claude')][string]$Provider='codex',[string]$Binary,[string]$Loader)
$ErrorActionPreference='Stop'
Set-Location $PSScriptRoot
$env:CXOS_PROVIDER=$Provider
$env:ANDROID_HOME="$env:LOCALAPPDATA\Android\Sdk"
$env:PARANOID_SIGN=[System.Net.NetworkCredential]::new('',(Import-Clixml "$env:LOCALAPPDATA\Paranoid\sign.xml")).Password
$dest="build/native/$Provider/arm64-v8a"
New-Item -Force -ItemType Directory $dest,"build/vendor/$Provider" | Out-Null
$hash=@{
 codex='D18547F82CD1C96D6610EFD397CF313A64DA3803BC2EE037FE20002FF65D624E'
 agy='FE315E1D117FCF52E03F611D521C2A30DB47A0571123CC615C9FBA408CDAB0E7'
 claude='A2230D0F55F27861AB333ED08F6CA78B995E67E7834E4DE0F19C07C3F909AE96'
}
Push-Location "build/vendor/$Provider"
try {
 if (!$Binary) {
  if ($Provider -eq 'agy') {
   Invoke-WebRequest 'https://storage.googleapis.com/antigravity-public/antigravity-cli/1.6.7-6098544143237120/android-arm/cli_android_arm64.tar.gz' -OutFile agy.tar.gz
   if ((Get-FileHash agy.tar.gz -Algorithm SHA512).Hash -ne 'e33d0dacd90c3eb0423e4cbab0fab9009c9a19c94ebf6f848af8b97cff81f4e3e3453eb65f03149ee6f8517f2873ce3828c0103d7e8fe1f341f7898cfcf294c1') {throw 'Invalid agy archive'}
   tar -xf agy.tar.gz antigravity
   $Binary=(Resolve-Path antigravity).Path
  } else {
   $name=if($Provider -eq 'codex'){'@openai/codex@0.180.0-linux-arm64'}else{'@anthropic-ai/claude-code-linux-arm64-musl@2.1.358'}
   $path=if($Provider -eq 'codex'){'package/vendor/aarch64-unknown-linux-musl/bin/codex'}else{'package/claude'}
   $tgz=npm pack $name --ignore-scripts --silent
   if ($LASTEXITCODE) {throw 'Package fetch failed'}
   tar -xf $tgz $path
   $Binary=(Resolve-Path $path).Path
  }
 }
 if ($Provider -eq 'claude' -and !$Loader) {
  Invoke-WebRequest 'https://dl-cdn.alpinelinux.org/alpine/v3.22/main/aarch64/musl-1.2.5-r14.apk' -OutFile musl.tar.gz
  if ((Get-FileHash musl.tar.gz).Hash -ne 'DE806FEA5AC826F4AFBDB66419B089BF449027EFA11DF442359D90D0F846DF59'){throw 'Invalid musl archive'}
  tar -xf musl.tar.gz lib/ld-musl-aarch64.so.1
  $Loader=(Resolve-Path lib/ld-musl-aarch64.so.1).Path
 }
} finally {Pop-Location}
if ((Get-FileHash $Binary).Hash -ne $hash[$Provider]) {throw 'Unexpected vendor binary'}
Copy-Item -LiteralPath $Binary -Destination "$dest/lib$Provider.so" -Force
if($Provider -eq 'claude'){
 if ((Get-FileHash $Loader).Hash -ne 'D7B76CB7DEE8FC3CD0A92AEB4CBB1349BBE328BA6818F9CE12B3E3C7B3CFA0FC'){throw 'Invalid compatibility loader'}
 Copy-Item -LiteralPath $Loader -Destination "$dest/libmusl.so" -Force
}
$g=(Get-ChildItem "$env:USERPROFILE\.gradle\wrapper\dists\gradle-8.14.3-bin\*\gradle-8.14.3\bin\gradle.bat")[0]
& $g.FullName --offline --max-workers=2 assembleRelease
exit $LASTEXITCODE
