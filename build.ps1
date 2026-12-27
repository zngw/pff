# 交叉编译 pff 并注入版本号: 页面显示的版本与 GitHub 更新检查都依赖它
#
# 用法:
#   .\build.ps1                     # 默认版本 v1.1.0
#   .\build.ps1 -Version v1.2.0     # 自定义版本
param(
    [string]$Version = "v1.1.0"
)

$ErrorActionPreference = "Stop"
Set-Location (Split-Path -Parent $MyInvocation.MyCommand.Path)

$env:CGO_ENABLED = "0"
$ldflags = "-s -w -X main.version=$Version"

$targets = @(
    @{ OS = "windows"; Arch = "amd64"; Name = "pff-windows-amd64.exe" },
    @{ OS = "windows"; Arch = "arm64"; Name = "pff-windows-arm64.exe" },
    @{ OS = "linux";   Arch = "amd64"; Name = "pff-linux-amd64" },
    @{ OS = "linux";   Arch = "arm"; GOARM = "7"; Name = "pff-linux-arm" }
)

New-Item -ItemType Directory -Force bin | Out-Null

foreach ($target in $targets) {
    $env:GOOS = $target.OS
    $env:GOARCH = $target.Arch
    if ($target.GOARM) { $env:GOARM = $target.GOARM } else { Remove-Item Env:GOARM -ErrorAction SilentlyContinue }

    $out = Join-Path "bin" $target.Name
    go build -buildvcs=false -trimpath -ldflags $ldflags -o $out ./cmd/pff
    if ($LASTEXITCODE -ne 0) {
        throw "build failed: $($target.OS)/$($target.Arch)"
    }
    Write-Host "$($target.OS)/$($target.Arch) -> $out ($Version)"
}

Remove-Item Env:GOOS, Env:GOARCH, Env:GOARM -ErrorAction SilentlyContinue
