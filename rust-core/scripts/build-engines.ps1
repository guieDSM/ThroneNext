# Build only the external command line engines. The Rust daemon neither loads
# the Go backend nor needs its wrapper, SQLite code or RPC server.
[CmdletBinding()]
param(
    [string]$ModuleDirectory = (Join-Path $PSScriptRoot '..\..\core\server'),
    [switch]$Offline
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$module = (Resolve-Path -LiteralPath $ModuleDirectory).ProviderPath
$go = (Get-Command -Name go.exe -CommandType Application -ErrorAction Stop).Source
$workspace = Split-Path -Parent $PSScriptRoot
$target = Join-Path $workspace 'target'
$work = Join-Path $target 'engine-build'
$engines = Join-Path $target 'engines'
foreach ($directory in @($target, $work, $engines)) {
    $folder = [IO.Directory]::CreateDirectory($directory)
    if ($folder.Attributes -band [IO.FileAttributes]::ReparsePoint) {
        throw "Build output must be a regular directory: $directory"
    }
}
foreach ($file in @('go.mod', 'go.sum', 'sing-box.exe', 'xray.exe', 'libcronet.dll', 'cronet-LICENSE')) {
    foreach ($root in @($work, $engines)) {
        $path = Join-Path $root $file
        if ((Test-Path -LiteralPath $path) -and
            ((Get-Item -Force -LiteralPath $path).Attributes -band [IO.FileAttributes]::ReparsePoint)) {
            throw "Build output must be a regular file: $path"
        }
    }
}
Copy-Item -LiteralPath (Join-Path $module 'go.mod') -Destination $work -Force
# The CLI packages need two additional modules compared with core/server.
$checksums = @([IO.File]::ReadAllLines((Join-Path $module 'go.sum')))
$checksums += [IO.File]::ReadAllLines((Join-Path $PSScriptRoot 'engine-cli.sum'))
[IO.File]::WriteAllLines((Join-Path $work 'go.sum'), ($checksums | Sort-Object -Unique -CaseSensitive), [Text.UTF8Encoding]::new($false))

function Invoke-EngineGo {
    param([string[]]$Arguments)
    & $go @Arguments
    if ($LASTEXITCODE -ne 0) { throw "Go command failed with code $LASTEXITCODE" }
}

$overrides = @{
    CGO_ENABLED = '0'
    GOOS = 'windows'
    GOARCH = 'amd64'
    GOENV = 'off'
    GOFLAGS = '-buildvcs=false -mod=readonly -p=4'
    GOTOOLCHAIN = 'local'
    GOWORK = 'off'
}
if ($Offline) { $overrides.GOPROXY = 'off' }
$old = @{}
Push-Location -LiteralPath $work
try {
    foreach ($item in $overrides.GetEnumerator()) {
        $old[$item.Key] = [Environment]::GetEnvironmentVariable($item.Key, 'Process')
        [Environment]::SetEnvironmentVariable($item.Key, $item.Value, 'Process')
    }
    $tags = 'with_quic,with_gvisor,with_wireguard,with_utls,with_clash_api,with_tailscale,with_purego,with_naive_outbound,badlinkname,tfogo_checklinkname0'
    $options = @('build', '-mod=readonly', '-trimpath', '-ldflags', '-s -w -checklinkname=0')
    $cronet = 'github.com/sagernet/cronet-go/lib/windows_amd64'
    Invoke-EngineGo @('mod', 'download', $cronet)
    $lib = Invoke-EngineGo @('list', '-mod=readonly', '-m', '-f', '{{.Dir}}', $cronet)
    if ([string]::IsNullOrWhiteSpace($lib)) { throw 'Missing pinned Cronet module' }
    Invoke-EngineGo ($options + @('-tags', $tags, '-o', 'sing-box.exe', 'github.com/sagernet/sing-box/cmd/sing-box'))
    Invoke-EngineGo ($options + @('-o', 'xray.exe', 'github.com/xtls/xray-core/main'))
    Invoke-EngineGo @('mod', 'verify')
    Copy-Item -LiteralPath (Join-Path $lib 'libcronet.dll') -Destination $engines -Force
    Copy-Item -LiteralPath (Join-Path $lib 'LICENSE') -Destination (Join-Path $engines 'cronet-LICENSE') -Force
    foreach ($program in @('sing-box.exe', 'xray.exe')) {
        Copy-Item -LiteralPath (Join-Path $work $program) -Destination $engines -Force
    }
    Get-FileHash -Algorithm SHA256 -LiteralPath @(
        (Join-Path $engines 'sing-box.exe'), (Join-Path $engines 'xray.exe'), (Join-Path $engines 'libcronet.dll')
    )
} finally {
    foreach ($item in $old.GetEnumerator()) {
        [Environment]::SetEnvironmentVariable($item.Key, $item.Value, 'Process')
    }
    Pop-Location
}
