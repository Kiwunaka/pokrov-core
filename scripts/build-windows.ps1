param(
  [string]$GoExecutable = "go",
  [string]$CCompiler = "x86_64-w64-mingw32-gcc",
  [string]$OutputDirectory,
  [string]$CronetLibrary,
  [string]$SlipstreamClient,
  [string]$RoomDirectory,
  [string]$RtcDirectory
)

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
$release = Get-Content -Raw -LiteralPath (Join-Path $root "config\release.json") | ConvertFrom-Json
$cronetPin = $release.engine.cronet_windows_amd64
$cronetModule = [regex]::Match([IO.File]::ReadAllText((Join-Path $root 'go.mod')),
  '(?m)^\s*github\.com/sagernet/cronet-go/lib/windows_amd64\s+(\S+)').Groups[1].Value
if ($cronetModule -ne $cronetPin.module_version) {
  throw 'Windows Cronet dependency pin does not match go.mod.'
}
$abiContract = Get-Content -Raw -LiteralPath (Join-Path $root "config\abi-contract.json") | ConvertFrom-Json
if (-not $OutputDirectory) {
  $OutputDirectory = Join-Path $root "dist\windows"
}
$OutputDirectory = [System.IO.Path]::GetFullPath($OutputDirectory)
New-Item -ItemType Directory -Force -Path $OutputDirectory | Out-Null

$goCommand = Get-Command $GoExecutable -ErrorAction SilentlyContinue
if (-not $goCommand) {
  throw "$($release.go_toolchain) is required."
}
$goVersion = (& $goCommand.Source env GOVERSION).Trim()
if ($LASTEXITCODE -ne 0 -or $goVersion -ne $release.go_toolchain) {
  throw "Expected $($release.go_toolchain), got '$goVersion'."
}
$compilerCommand = Get-Command $CCompiler -ErrorAction SilentlyContinue
if (-not $compilerCommand) {
  throw "MinGW-w64 compiler '$CCompiler' was not found."
}
$toolchainDirectory = Split-Path -Parent $compilerCommand.Source
$objdumpNames = if ($IsWindows) {
  @("x86_64-w64-mingw32-objdump.exe", "objdump.exe", "llvm-objdump.exe")
} else {
  @("x86_64-w64-mingw32-objdump", "objdump", "llvm-objdump")
}
$objdumpPath = $objdumpNames |
  ForEach-Object { Join-Path $toolchainDirectory $_ } |
  Where-Object { Test-Path -LiteralPath $_ -PathType Leaf } |
  Select-Object -First 1
if (-not $objdumpPath) {
  throw "MinGW-w64 objdump is required to verify the built DLL exports."
}

$outputPath = Join-Path $OutputDirectory $release.artifacts.windows
if ($SlipstreamClient) {
  $SlipstreamClient = [IO.Path]::GetFullPath($SlipstreamClient)
  if (-not (Test-Path -LiteralPath $SlipstreamClient -PathType Leaf)) {
    throw 'Pass the pinned upstream slipstream-client.exe.'
  }
  $slipstreamPin = $release.engine.slipstream.windows_amd64
  if ((Get-Item -LiteralPath $SlipstreamClient).Length -ne $slipstreamPin.size -or
      (Get-FileHash -Algorithm SHA256 -LiteralPath $SlipstreamClient).Hash -ne $slipstreamPin.sha256) {
    throw 'Slipstream native client does not match config/release.json.'
  }
}
$tags = @(
  "pokrov_client",
  "with_gvisor",
  "with_quic",
  "with_wireguard",
  "with_utls",
  "with_clash_api",
  "with_grpc",
  "with_awg",
  "tfogo_checklinkname0",
  "with_naive_outbound",
  "with_conntrack",
  "with_purego"
)
if ($SlipstreamClient) { $tags += "with_slipstream" }
if ($RoomDirectory) {
  if (!$SlipstreamClient) { throw 'Room support requires the installed native client directory.' }
  $RoomDirectory = (Resolve-Path -LiteralPath $RoomDirectory).Path
  if (!(Test-Path -LiteralPath "$RoomDirectory/pokrov-room.exe" -PathType Leaf)) { throw 'Room client missing.' }
  $tags += "with_room"
}
if ($RtcDirectory) {
  if (!$SlipstreamClient) { throw 'RTC requires the installed native client directory.' }
  $RtcDirectory = (Resolve-Path -LiteralPath $RtcDirectory).Path
  if (!(Test-Path -LiteralPath "$RtcDirectory/pokrov-rtc.exe" -PathType Leaf)) { throw 'RTC client missing.' }
  $tags += "with_olcrtc"
}
$tags = $tags -join ","

$previousGoos = $env:GOOS
$previousGoarch = $env:GOARCH
$previousCgo = $env:CGO_ENABLED
$previousCc = $env:CC
$previousToolchain = $env:GOTOOLCHAIN
$previousGoFlags = $env:GOFLAGS
$previousPath = $env:PATH
try {
  $env:GOOS = "windows"
  $env:GOARCH = "amd64"
  $env:CGO_ENABLED = "1"
  $env:CC = $compilerCommand.Source
  $env:GOTOOLCHAIN = "local"
  $env:GOFLAGS = "-buildvcs=false"
  $env:PATH = $toolchainDirectory + [IO.Path]::PathSeparator + $previousPath

  Push-Location $root
  try {
    & $goCommand.Source build `
      -trimpath `
      -tags $tags `
      -ldflags "-w -s -checklinkname=0 -buildid= -X github.com/Kiwunaka/POKROV-core/v2/hcommon/constants.Version=$($release.version)" `
      -buildmode=c-shared `
      -o $outputPath `
      ./platform/desktop
    if ($LASTEXITCODE -ne 0) {
      throw "Windows runtime build failed."
    }
  } finally {
    Pop-Location
  }
} finally {
  $env:GOOS = $previousGoos
  $env:GOARCH = $previousGoarch
  $env:CGO_ENABLED = $previousCgo
  $env:CC = $previousCc
  $env:GOTOOLCHAIN = $previousToolchain
  $env:GOFLAGS = $previousGoFlags
  $env:PATH = $previousPath
}

$objdumpOutput = @(& $objdumpPath -p $outputPath 2>&1)
if ($LASTEXITCODE -ne 0) {
  throw "Could not inspect Windows runtime exports."
}
$exportText = $objdumpOutput -join "`n"
$exportMatches = [regex]::Matches(
  $exportText,
  '(?m)^\s*\[\s*[0-9]+\](?:\s+\+base\[\s*[0-9]+\]\s+[0-9A-Fa-f]+)?\s+([A-Za-z_][A-Za-z0-9_]*)\s*$'
)
$llvmExportMatches = [regex]::Matches(
  $exportText,
  '(?m)^\s*[0-9]+\s+0x[0-9A-Fa-f]+\s+([A-Za-z_][A-Za-z0-9_]*)\s*$'
)
$actualExports = @(
  @($exportMatches) + @($llvmExportMatches) |
    ForEach-Object { $_.Groups[1].Value } |
    Sort-Object -Unique
)
foreach ($symbol in @($abiContract.desktop_abi.exports)) {
  if ($actualExports -notcontains [string]$symbol) {
    throw "Windows runtime is missing required export '$symbol'."
  }
}
Write-Host "Windows ABI exports verified: $(@($abiContract.desktop_abi.exports).Count) required symbols." -ForegroundColor Green

$cronetOutput = Join-Path $OutputDirectory "libcronet.dll"
$expectedCronetSize = [int64]$cronetPin.size
$expectedCronetSha256 = [string]$cronetPin.sha256

function Test-CronetIdentity {
  param([Parameter(Mandatory)][string]$Path)

  if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
    return $false
  }
  $file = Get-Item -LiteralPath $Path
  if ($file.Length -ne $expectedCronetSize) {
    return $false
  }
  $hash = (Get-FileHash -Algorithm SHA256 -LiteralPath $Path).Hash.ToLowerInvariant()
  return $hash -eq $expectedCronetSha256
}

if ($CronetLibrary) {
  $CronetLibrary = [System.IO.Path]::GetFullPath($CronetLibrary)
  if (-not (Test-CronetIdentity -Path $CronetLibrary)) {
    throw "Cronet library does not match the pinned size and SHA-256: $CronetLibrary"
  }
  if ($CronetLibrary -ne $cronetOutput) {
    Copy-Item -Force -LiteralPath $CronetLibrary -Destination $cronetOutput
  }
} elseif (-not (Test-CronetIdentity -Path $cronetOutput)) {
  throw "Pinned libcronet.dll is unavailable. Pass -CronetLibrary with the exact dependency recorded in config/release.json."
}

if (-not (Test-CronetIdentity -Path $cronetOutput)) {
  throw "Windows Cronet dependency failed its final identity check."
}

if ($SlipstreamClient) {
  $slipstreamOutput = Join-Path $OutputDirectory 'slipstream-client.exe'
  if ($SlipstreamClient -ne $slipstreamOutput) {
    Copy-Item -Force -LiteralPath $SlipstreamClient -Destination $slipstreamOutput
  }
  if ((Get-FileHash -Algorithm SHA256 -LiteralPath $slipstreamOutput).Hash -ne $slipstreamPin.sha256) {
    throw 'Copied Slipstream native client does not match config/release.json.'
  }
  Copy-Item -Force -LiteralPath (Join-Path $root 'third_party/slipstream/LICENSE') `
    -Destination (Join-Path $OutputDirectory 'slipstream-LICENSE.txt')
}

if ($RoomDirectory) {
  foreach ($name in 'pokrov-room.exe','OpenFlux-LICENSE.txt','SCTP-LICENSE.txt') {
    if ((Join-Path $RoomDirectory $name) -ne (Join-Path $OutputDirectory $name)) {
      Copy-Item -Force -LiteralPath (Join-Path $RoomDirectory $name) -Destination (Join-Path $OutputDirectory $name)
    }
  }
}
if ($RtcDirectory) {
  foreach ($name in 'pokrov-rtc.exe','olcRTC-LICENSE.txt','olcRTC-NOTICE.txt') {
    if ((Join-Path $RtcDirectory $name) -ne (Join-Path $OutputDirectory $name)) {
      Copy-Item -Force -LiteralPath (Join-Path $RtcDirectory $name) -Destination (Join-Path $OutputDirectory $name)
    }
  }
}
Get-FileHash -Algorithm SHA256 -LiteralPath $outputPath, $cronetOutput |
  Select-Object Path, Hash
