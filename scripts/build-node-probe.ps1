param(
  [Parameter(Mandatory)][string]$OutputDirectory,
  [string]$GoExecutable = "go"
)

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
$release = Get-Content -Raw -LiteralPath (Join-Path $root "config/release.json") | ConvertFrom-Json
$pin = $release.engine.cronet_linux_amd64
$go = (Get-Command $GoExecutable -CommandType Application).Source
$dest = [IO.Path]::GetFullPath($OutputDirectory)
$prior = $env:GOOS, $env:GOARCH, $env:CGO_ENABLED, $env:GOTOOLCHAIN
Push-Location $root
try {
  $env:GOOS = "linux"
  $env:GOARCH = "amd64"
  $env:CGO_ENABLED = "0"
  $env:GOTOOLCHAIN = "local"
  if ((& $go env GOVERSION) -ne $release.go_toolchain) { throw "Use $($release.go_toolchain) for the probe." }
  $module = & $go list -mod=readonly -m -json github.com/sagernet/cronet-go/lib/linux_amd64 | ConvertFrom-Json
  if ($LASTEXITCODE -or $module.Version -ne $pin.module_version -or !$module.Dir) {
    throw "Check the pinned Linux Cronet module in the Go cache."
  }
  $library = Join-Path $module.Dir "libcronet.so"
  if ((Get-Item -LiteralPath $library).Length -ne $pin.size -or
      (Get-FileHash -LiteralPath $library -Algorithm SHA256).Hash -ne $pin.sha256) {
    throw "Linux Cronet library does not match the release pin."
  }
  $tags = "pokrov_client,with_gvisor,with_quic,with_wireguard,with_utls,with_clash_api,with_grpc,with_awg,tfogo_checklinkname0,with_naive_outbound,with_conntrack,with_purego,with_slipstream"
  New-Item -ItemType Directory -Force -Path $dest | Out-Null
  & $go build -mod=readonly -trimpath -buildvcs=false -tags $tags -ldflags "-w -s -checklinkname=0" -o (Join-Path $dest "pokrov-node-probe") ./cmd/pokrov-node-probe
  if ($LASTEXITCODE) { throw "Node probe build failed." }
  Copy-Item -LiteralPath $library -Destination (Join-Path $dest "libcronet.so")
  Copy-Item -LiteralPath (Join-Path $module.Dir "LICENSE") -Destination (Join-Path $dest "LICENSE.cronet")
} finally {
  $env:GOOS, $env:GOARCH, $env:CGO_ENABLED, $env:GOTOOLCHAIN = $prior
  Pop-Location
}
