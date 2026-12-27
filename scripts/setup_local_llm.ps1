<#
.SYNOPSIS
    自动检测本机 llama-server 并从 ggml-org/llama.cpp Releases 安装最新 Windows CUDA 版本到 tools/llama-cpp/。
.DESCRIPTION
    1. 检查 PATH 与 tools/llama-cpp/ 是否已有支持 Qwen4 MoE + Engram (--jinja / --n-cpu-moe / -ot) 的新版 llama-server。
    2. 如未安装、版本过旧或指定 -Force，则从 GitHub API 获取 ggml-org/llama.cpp 最新 Release。
    3. 根据本机 nvidia-smi 报告的最高 CUDA 版本，匹配并下载对应的 win-cuda-*-x64.zip 与 cudart-llama-bin-win-cuda-*-x64.zip，解压至 tools/llama-cpp/。
#>

[CmdletBinding()]
param(
    [string]$InstallDir = "",
    [string]$CudaVersion = "",
    [switch]$Force
)

$ErrorActionPreference = "Stop"
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

$RepoRoot = Split-Path -Parent $PSScriptRoot
if ([string]::IsNullOrWhiteSpace($InstallDir)) {
    $InstallDir = Join-Path $RepoRoot "tools\llama-cpp"
}

function Get-DriverCudaVersion {
    try {
        $nvsmi = Get-Command "nvidia-smi" -ErrorAction SilentlyContinue
        if (-not $nvsmi) { return $null }
        $out = & $nvsmi.Source 2>&1 | Out-String
        if ($out -match "CUDA(?:\s+UMD)?\s+Version:\s*(\d+\.\d+)") {
            return [version]$Matches[1]
        }
    } catch {
        return $null
    }
    return $null
}

function Test-LlamaServerCapabilities {
    param([string]$ExePath)
    if (-not (Test-Path $ExePath)) {
        return @{ Exists = $false; VersionText = ""; SupportsQwen4 = $false }
    }
    try {
        $verOut = & $ExePath --version 2>&1 | Out-String
        $helpOut = & $ExePath --help 2>&1 | Out-String
        $hasJinja = $helpOut -match "--jinja"
        $hasMoeOrOt = ($helpOut -match "--n-cpu-moe") -or ($helpOut -match "--override-tensor") -or ($helpOut -match "-ot\b")
        return @{
            Exists = $true
            VersionText = ($verOut -split "`r?`n" | Select-Object -First 3) -join " | "
            SupportsQwen4 = ($hasJinja -and $hasMoeOrOt)
        }
    } catch {
        return @{ Exists = $true; VersionText = ""; SupportsQwen4 = $false }
    }
}

function Get-LatestRelease {
    $headers = @{
        "User-Agent" = "logspecter-setup-local-llm"
        "Accept"     = "application/vnd.github+json"
    }
    $releases = Invoke-RestMethod -Uri "https://api.github.com/repos/ggml-org/llama.cpp/releases?per_page=15" -Headers $headers -TimeoutSec 30
    foreach ($rel in $releases) {
        $hasWinCuda = $rel.assets | Where-Object { $_.name -match "^llama-.*-bin-win-cuda-[0-9]+(?:\.[0-9]+)?-x64\.zip$" } | Select-Object -First 1
        if ($hasWinCuda) {
            return $rel
        }
    }
    throw "在 ggml-org/llama.cpp 最近 15 个 Release 中均未找到 Windows CUDA 预编译包。"
}

function Select-CudaAssets {
    param(
        $Release,
        [version]$MaxDriverCuda,
        [string]$PreferredCuda
    )

    $binAssets = @()
    foreach ($asset in $Release.assets) {
        if ($asset.name -match "^llama-.*-bin-win-cuda-([0-9]+(?:\.[0-9]+)?)-x64\.zip$") {
            $ver = [version]$Matches[1]
            $binAssets += [PSCustomObject]@{
                Asset      = $asset
                CudaStr    = $Matches[1]
                CudaVer    = $ver
            }
        }
    }

    if ($binAssets.Count -eq 0) {
        throw "在 Release $($Release.tag_name) 中未找到 Windows CUDA (bin-win-cuda-*-x64.zip) 资源包。"
    }

    $chosen = $null
    if (-not [string]::IsNullOrWhiteSpace($PreferredCuda)) {
        $chosen = $binAssets | Where-Object { $_.CudaStr -eq $PreferredCuda } | Select-Object -First 1
        if (-not $chosen) {
            throw "未在 Release $($Release.tag_name) 中找到指定 CUDA 版本 ($PreferredCuda) 的压缩包。"
        }
    } else {
        if ($MaxDriverCuda) {
            $compatible = $binAssets | Where-Object { $_.CudaVer -le $MaxDriverCuda } | Sort-Object CudaVer -Descending
            if ($compatible) {
                $chosen = $compatible | Select-Object -First 1
            }
        }
        if (-not $chosen) {
            $chosen = $binAssets | Sort-Object CudaVer -Descending | Select-Object -First 1
        }
    }

    $cudartPattern = "^cudart-llama-bin-win-cuda-$([regex]::Escape($chosen.CudaStr))-x64\.zip$"
    $cudartAsset = $Release.assets | Where-Object { $_.name -match $cudartPattern } | Select-Object -First 1

    return @{
        MainAsset   = $chosen.Asset
        CudartAsset = $cudartAsset
        CudaStr     = $chosen.CudaStr
    }
}

Write-Host "=== 检查本机 llama-server 与 CUDA 环境 ===" -ForegroundColor Cyan
$driverCuda = Get-DriverCudaVersion
if ($driverCuda) {
    Write-Host "检测到 NVIDIA 驱动支持的最高 CUDA 版本: $driverCuda"
} else {
    Write-Warning "未通过 nvidia-smi 检测到 CUDA 版本，将选择最新可用的 Windows CUDA 构建。"
}

$localServerExe = Join-Path $InstallDir "llama-server.exe"
$tagFile = Join-Path $InstallDir ".release_tag"

$pathServer = Get-Command "llama-server.exe" -ErrorAction SilentlyContinue
if (-not $pathServer) {
    $pathServer = Get-Command "llama-server" -ErrorAction SilentlyContinue
}
if ($pathServer) {
    $pathCheck = Test-LlamaServerCapabilities -ExePath $pathServer.Source
    Write-Host "PATH 中发现 llama-server: $($pathServer.Source) ($($pathCheck.VersionText))"
}

$localCheck = Test-LlamaServerCapabilities -ExePath $localServerExe
if ($localCheck.Exists) {
    Write-Host "本地目录已有 llama-server: $localServerExe ($($localCheck.VersionText))"
}

Write-Host "正在查询 ggml-org/llama.cpp 最新 Release..." -ForegroundColor Cyan
$release = Get-LatestRelease
$latestTag = [string]$release.tag_name
Write-Host "最新官方 Release: $latestTag ($($release.published_at))"

$installedTag = ""
if (Test-Path $tagFile) {
    $installedTag = (Get-Content -Path $tagFile -Raw -ErrorAction SilentlyContinue).Trim()
}

if (-not $Force -and $localCheck.Exists -and $localCheck.SupportsQwen4 -and ($installedTag -eq $latestTag)) {
    Write-Host "本地 tools/llama-cpp/llama-server.exe 已是最新版本 ($latestTag) 且支持 Qwen4/MoE/Jinja，无需重复下载。" -ForegroundColor Green
    & $localServerExe --version
    exit 0
}

if ($localCheck.Exists -and -not $localCheck.SupportsQwen4) {
    Write-Warning "现有本地 llama-server 版本过旧或缺少 --jinja / MoE 参数，将升级到 $latestTag。"
}

$selected = Select-CudaAssets -Release $release -MaxDriverCuda $driverCuda -PreferredCuda $CudaVersion
Write-Host "已匹配资产包 (CUDA $($selected.CudaStr)):" -ForegroundColor Green
Write-Host "  - 主程序: $($selected.MainAsset.name) ($([math]::Round($selected.MainAsset.size / 1MB, 1)) MB)"
if ($selected.CudartAsset) {
    Write-Host "  - CUDA 运行时: $($selected.CudartAsset.name) ($([math]::Round($selected.CudartAsset.size / 1MB, 1)) MB)"
}

if (-not (Test-Path $InstallDir)) {
    New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null
}

$tempDir = Join-Path $InstallDir "_tmp_download"
if (Test-Path $tempDir) {
    Remove-Item -Path $tempDir -Recurse -Force
}
New-Item -ItemType Directory -Path $tempDir -Force | Out-Null

try {
    $assetsToInstall = @($selected.MainAsset)
    if ($selected.CudartAsset) {
        $assetsToInstall += $selected.CudartAsset
    }

    foreach ($asset in $assetsToInstall) {
        $zipPath = Join-Path $tempDir $asset.name
        Write-Host "正在下载 $($asset.name)..." -ForegroundColor Cyan
        $prevProgress = $ProgressPreference
        $ProgressPreference = "SilentlyContinue"
        try {
            Invoke-WebRequest -Uri $asset.browser_download_url -OutFile $zipPath -UseBasicParsing -TimeoutSec 600
        } finally {
            $ProgressPreference = $prevProgress
        }

        Write-Host "正在解压 $($asset.name) -> $InstallDir ..." -ForegroundColor Cyan
        Expand-Archive -Path $zipPath -DestinationPath $InstallDir -Force
    }
} finally {
    if (Test-Path $tempDir) {
        Remove-Item -Path $tempDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}

# 若压缩包额外套了一层子目录，自动展平到 InstallDir 根目录
if (-not (Test-Path $localServerExe)) {
    $found = Get-ChildItem -Path $InstallDir -Filter "llama-server.exe" -Recurse -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($found) {
        $subRoot = $found.DirectoryName
        Write-Host "检测到子目录结构 ($subRoot)，正在整理到 $InstallDir ..."
        Get-ChildItem -Path $subRoot | Move-Item -Destination $InstallDir -Force
        if ($subRoot -ne $InstallDir) {
            Remove-Item -Path $subRoot -Recurse -Force -ErrorAction SilentlyContinue
        }
    }
}

if (-not (Test-Path $localServerExe)) {
    throw "解压完成但未找到 $localServerExe，请检查压缩包结构。"
}

Set-Content -Path $tagFile -Value $latestTag -Encoding UTF8
Write-Host "=== llama.cpp ($latestTag, CUDA $($selected.CudaStr)) 安装完成 ===" -ForegroundColor Green
& $localServerExe --version
