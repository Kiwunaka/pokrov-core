param(
  [string]$GoExecutable = "go",
  [string]$AndroidSdk,
  [string]$AndroidNdk,
  [string]$GomobileBinDirectory,
  [string]$OutputDirectory,
  [switch]$Arm64Only,
  [string]$SlipstreamNativeDirectory,
  [string]$RoomDirectory,
  [string]$RtcDirectory
)

$ErrorActionPreference = "Stop"
if ($RtcDirectory) {
  if (!$SlipstreamNativeDirectory) { throw 'RTC requires the installed native client directory.' }
  $RtcDirectory = (Resolve-Path -LiteralPath $RtcDirectory).Path
  if (!(Test-Path -LiteralPath "$RtcDirectory/pokrov-rtc-android" -PathType Leaf)) { throw 'RTC client missing.' }
}
if ($RoomDirectory) {
  if (!$SlipstreamNativeDirectory) { throw 'Room support requires the installed native client directory.' }
  $RoomDirectory = (Resolve-Path -LiteralPath $RoomDirectory).Path
  if (!(Test-Path -LiteralPath "$RoomDirectory/pokrov-room-android" -PathType Leaf)) { throw 'Room client missing.' }
}
$root = Split-Path -Parent $PSScriptRoot
$release = Get-Content -Raw -LiteralPath (Join-Path $root "config\release.json") | ConvertFrom-Json
if (-not $OutputDirectory) {
  $OutputDirectory = Join-Path $root "dist\android"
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

if (-not $AndroidSdk) {
  $AndroidSdk = if ($env:ANDROID_SDK_ROOT) { $env:ANDROID_SDK_ROOT } else { $env:ANDROID_HOME }
}
if (-not $AndroidSdk -or -not (Test-Path -LiteralPath $AndroidSdk -PathType Container)) {
  throw "Pass -AndroidSdk or set ANDROID_SDK_ROOT."
}
$AndroidSdk = [System.IO.Path]::GetFullPath($AndroidSdk)
if (-not $AndroidNdk) {
  $AndroidNdk = Join-Path (Join-Path $AndroidSdk "ndk") $release.engine.android_ndk
}
if (-not (Test-Path -LiteralPath $AndroidNdk -PathType Container)) {
  throw "Pinned Android NDK $($release.engine.android_ndk) is required: $AndroidNdk"
}
$AndroidNdk = [System.IO.Path]::GetFullPath($AndroidNdk)
$ndkPropertiesPath = Join-Path $AndroidNdk "source.properties"
if (-not (Test-Path -LiteralPath $ndkPropertiesPath -PathType Leaf)) {
  throw "Pinned Android NDK source.properties is missing."
}
$ndkRevisionMatch = [regex]::Match(
  [IO.File]::ReadAllText($ndkPropertiesPath),
  '(?m)^Pkg\.Revision\s*=\s*([^\r\n]+)\s*$'
)
if (-not $ndkRevisionMatch.Success -or $ndkRevisionMatch.Groups[1].Value.Trim() -ne $release.engine.android_ndk) {
  throw "Expected Android NDK $($release.engine.android_ndk)."
}

if (-not $GomobileBinDirectory) {
  $GomobileBinDirectory = Join-Path $root ("tmp\gomobile-" + $release.go_toolchain)
}
$GomobileBinDirectory = [System.IO.Path]::GetFullPath($GomobileBinDirectory)
New-Item -ItemType Directory -Force -Path $GomobileBinDirectory | Out-Null
$goExecutableSuffix = if ($IsWindows) { ".exe" } else { "" }
$gomobile = Join-Path $GomobileBinDirectory "gomobile$goExecutableSuffix"
$outputPath = Join-Path $OutputDirectory $release.artifacts.android
$target = if ($Arm64Only) { "android/arm64" } else { "android/arm,android/arm64,android/amd64" }
$expectedAbis = if ($Arm64Only) { @("arm64-v8a") } else { @("armeabi-v7a", "arm64-v8a", "x86_64") }
if ($SlipstreamNativeDirectory) {
  $SlipstreamNativeDirectory = [IO.Path]::GetFullPath($SlipstreamNativeDirectory)
  foreach ($abi in $expectedAbis) {
    $nativePath = Join-Path $SlipstreamNativeDirectory "$abi/libslipstream.so"
    if (-not (Test-Path -LiteralPath $nativePath -PathType Leaf)) {
      throw "Slipstream native CLI is missing $abi/libslipstream.so."
    }
    $nativePin = $release.engine.slipstream.android.$abi
    if ((Get-Item -LiteralPath $nativePath).Length -ne $nativePin.size -or
        (Get-FileHash -Algorithm SHA256 -LiteralPath $nativePath).Hash -ne $nativePin.sha256) {
      throw "Slipstream $abi native client does not match config/release.json."
    }
  }
}

function Test-GomobileTool {
  param([string]$Path, [string]$Name)

  if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { return $false }
  $identity = @(& $goCommand.Source version -m $Path 2>$null)
  if ($LASTEXITCODE -ne 0 -or $identity.Count -eq 0) { return $false }
  $goPattern = ':\s+' + [regex]::Escape($release.go_toolchain) + '$'
  $pathPattern = '(?m)^\s*path\s+github\.com/sagernet/gomobile/cmd/' + [regex]::Escape($Name) + '\s*$'
  $modulePattern = '(?m)^\s*mod\s+github\.com/sagernet/gomobile\s+v' + [regex]::Escape($release.engine.gomobile) + '(?:\s|$)'
  $metadata = $identity -join "`n"
  return $identity[0] -match $goPattern -and $metadata -match $pathPattern -and $metadata -match $modulePattern
}

$previousPath = $env:PATH
$previousGobin = $env:GOBIN
$previousToolchain = $env:GOTOOLCHAIN
$previousAndroidHome = $env:ANDROID_HOME
$previousAndroidSdkRoot = $env:ANDROID_SDK_ROOT
$previousAndroidNdk = $env:ANDROID_NDK
$previousAndroidNdkHome = $env:ANDROID_NDK_HOME
$previousAndroidNdkRoot = $env:ANDROID_NDK_ROOT
$previousCgoLdflags = $env:CGO_LDFLAGS
$previousGoFlags = $env:GOFLAGS
$previousNativeArgumentPassing = $PSNativeCommandArgumentPassing
try {
  $goBinDirectory = Split-Path -Parent $goCommand.Source
  $pathSeparator = [System.IO.Path]::PathSeparator
  $env:PATH = @($goBinDirectory, $GomobileBinDirectory, $previousPath) -join $pathSeparator
  $env:GOBIN = $GomobileBinDirectory
  $env:GOTOOLCHAIN = "local"
  $env:ANDROID_HOME = $AndroidSdk
  $env:ANDROID_SDK_ROOT = $AndroidSdk
  $env:ANDROID_NDK = $AndroidNdk
  $env:ANDROID_NDK_HOME = $AndroidNdk
  $env:ANDROID_NDK_ROOT = $AndroidNdk
  $env:CGO_LDFLAGS = "-O2 -g -s -w -Wl,-z,max-page-size=16384"
  $env:GOFLAGS = "-buildvcs=false"
  $PSNativeCommandArgumentPassing = "Standard"

  foreach ($toolName in @("gomobile", "gobind")) {
    $toolPath = Join-Path $GomobileBinDirectory "$toolName$goExecutableSuffix"
    if (-not (Test-GomobileTool -Path $toolPath -Name $toolName)) {
      & $goCommand.Source install "github.com/sagernet/gomobile/cmd/$toolName@v$($release.engine.gomobile)"
      if ($LASTEXITCODE -ne 0) { throw "Could not install $toolName." }
      if (-not (Test-GomobileTool -Path $toolPath -Name $toolName)) {
        throw "$toolName must use gomobile v$($release.engine.gomobile) and $($release.go_toolchain)."
      }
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
    "with_conntrack"
  )
  if ($SlipstreamNativeDirectory) { $tags += "with_slipstream" }
  if ($RoomDirectory) { $tags += "with_room" }
  if ($RtcDirectory) { $tags += "with_olcrtc" }
  $tags = $tags -join ","

  Push-Location $root
  try {
    & $gomobile bind `
      -androidapi 21 `
      -javapkg $release.android_package `
      -libname "pokrov-core" `
      -tags $tags `
      -trimpath `
      -ldflags "-w -s -checklinkname=0 -buildid= -X github.com/Kiwunaka/POKROV-core/v2/hcommon/constants.Version=$($release.version)" `
      -target $target `
      -o $outputPath `
      "github.com/sagernet/sing-box/experimental/libbox" `
      "./platform/mobile"
    if ($LASTEXITCODE -ne 0) {
      throw "Android runtime build failed."
    }
  } finally {
    Pop-Location
  }
} finally {
  $env:PATH = $previousPath
  $env:GOBIN = $previousGobin
  $env:GOTOOLCHAIN = $previousToolchain
  $env:ANDROID_HOME = $previousAndroidHome
  $env:ANDROID_SDK_ROOT = $previousAndroidSdkRoot
  $env:ANDROID_NDK = $previousAndroidNdk
  $env:ANDROID_NDK_HOME = $previousAndroidNdkHome
  $env:ANDROID_NDK_ROOT = $previousAndroidNdkRoot
  $env:CGO_LDFLAGS = $previousCgoLdflags
  $env:GOFLAGS = $previousGoFlags
  $PSNativeCommandArgumentPassing = $previousNativeArgumentPassing
}

$archive = [System.IO.Compression.ZipFile]::OpenRead($outputPath)
try {
  $aarEntries = @($archive.Entries | ForEach-Object { $_.FullName })
} finally {
  $archive.Dispose()
}
foreach ($abi in $expectedAbis) {
  if ($aarEntries -notcontains "jni/$abi/libpokrov-core.so") {
    throw "Android artifact is missing $abi/libpokrov-core.so."
  }
}

if ($SlipstreamNativeDirectory) {
  $archive = [IO.Compression.ZipFile]::Open($outputPath, [IO.Compression.ZipArchiveMode]::Update)
  try {
    foreach ($abi in $expectedAbis) {
      [IO.Compression.ZipFileExtensions]::CreateEntryFromFile($archive,
        (Join-Path $SlipstreamNativeDirectory "$abi/libslipstream.so"), "jni/$abi/libslipstream.so") | Out-Null
      $stream = $archive.GetEntry("jni/$abi/libslipstream.so").Open()
      try {
        $nativeHash = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($stream))
        if ($nativeHash -ne $release.engine.slipstream.android.$abi.sha256) {
          throw "Packaged Slipstream $abi native client does not match config/release.json."
        }
      } finally { $stream.Dispose() }
    }
    [IO.Compression.ZipFileExtensions]::CreateEntryFromFile($archive,
      (Join-Path $root 'third_party/slipstream/LICENSE'), 'META-INF/licenses/slipstream/LICENSE') | Out-Null
    if ($RtcDirectory) {
      [IO.Compression.ZipFileExtensions]::CreateEntryFromFile($archive,
        "$RtcDirectory/pokrov-rtc-android", 'jni/arm64-v8a/libpokrov_rtc.so') | Out-Null
      foreach ($license in 'olcRTC-LICENSE.txt','olcRTC-NOTICE.txt') {
        [IO.Compression.ZipFileExtensions]::CreateEntryFromFile($archive,
          "$RtcDirectory/$license", "assets/licenses/$license") | Out-Null
      }
    }
    if ($RoomDirectory) {
      [IO.Compression.ZipFileExtensions]::CreateEntryFromFile($archive,
        "$RoomDirectory/pokrov-room-android", 'jni/arm64-v8a/libpokrov_room.so') | Out-Null
      foreach ($license in 'OpenFlux-LICENSE.txt','SCTP-LICENSE.txt') {
        [IO.Compression.ZipFileExtensions]::CreateEntryFromFile($archive,
          "$RoomDirectory/$license", "assets/licenses/$license") | Out-Null
      }
    }
  } finally {
    $archive.Dispose()
  }
}

Get-FileHash -Algorithm SHA256 -LiteralPath $outputPath |
  Select-Object Path, Hash
