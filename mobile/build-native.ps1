$ErrorActionPreference='Stop'
Set-Location "$PSScriptRoot/tunnel"
$env:GOOS='android'
$env:GOARCH='arm64'
$env:CGO_ENABLED='1'
$env:CC="$env:LOCALAPPDATA\Android\Sdk\ndk\27.1.12297006\toolchains\llvm\prebuilt\windows-x86_64\bin\aarch64-linux-android29-clang.cmd"
$dest='../src/main/jniLibs/arm64-v8a'
New-Item -ItemType Directory -Force $dest | Out-Null
go build -trimpath -ldflags="-s -w -extldflags=-Wl,-z,max-page-size=16384" -buildmode=c-shared -o "$dest/librelay.so" .
exit $LASTEXITCODE
