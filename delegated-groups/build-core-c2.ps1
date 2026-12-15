param(
    [string]$AndroidNdk = 'C:\Users\Eddie\AppData\Local\Android\Sdk\ndk\android-ndk-r27c'
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $MyInvocation.MyCommand.Path
$repo = Split-Path -Parent $root
$crate = Join-Path $repo 'secure-legion-core'
$out = Join-Path $root 'dist\core'
$cargoBin = Join-Path $env:USERPROFILE '.cargo\bin'
$env:PATH = "$cargoBin;$env:PATH"
$env:ANDROID_NDK_HOME = $AndroidNdk
$previousOpusDir = $env:LIBOPUS_LIB_DIR
$previousOpusStatic = $env:LIBOPUS_STATIC
Push-Location $crate
try {
    foreach ($abi in @('arm64-v8a', 'armeabi-v7a', 'x86_64')) {
        $opus = Join-Path $repo "opus-official\build\$abi"
        if (Test-Path -LiteralPath "$opus\lib\libopus.a") {
            $env:LIBOPUS_LIB_DIR = $opus
            $env:LIBOPUS_STATIC = '1'
        } elseif ($env:LIBOPUS_LIB_DIR -like "$repo\opus-official\build\*") {
            throw "Missing matching Opus build for $abi"
        }
        & (Join-Path $cargoBin 'cargo.exe') ndk -t $abi -o $out build --release --locked
        if ($LASTEXITCODE -ne 0) { throw "Core C2 native build failed for $abi" }
    }
} finally {
    $env:LIBOPUS_LIB_DIR = $previousOpusDir
    $env:LIBOPUS_STATIC = $previousOpusStatic
    Pop-Location
}
foreach ($abi in @('arm64-v8a', 'armeabi-v7a', 'x86_64')) {
    $source = Join-Path $out "$abi\libsecurelegion.so"
    if (!(Test-Path -LiteralPath $source)) { throw "Missing core library for $abi" }
    $destination = Join-Path $repo "app\src\main\jniLibs\$abi\libsecurelegion.so"
    Copy-Item -LiteralPath $source -Destination $destination
}
