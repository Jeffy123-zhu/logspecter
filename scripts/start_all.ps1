<#
.SYNOPSIS
    LogSpecter 幂等一键全量启动器：本地备用模型 (8080) + 主备网关 (8090) + 平台后端 (固定 8003) + 自动打开网页。
.DESCRIPTION
    1. 分别检测端口 8080 / 8090 / 8003：已运行则直接复用，未启动则通过 .venv\Scripts\python.exe 后台拉起。
    2. 8080 (llama-server) 通过后台 -LocalLlmWorker 异步加载，不阻塞网关与浏览器打开。
    3. -LocalLlmWorker 监控首次启动日志，若检测到显存不足 (OOM)，自动将 start_local_llm.ps1 中的
       --n-cpu-moe 从 24 调大为 30（必要时再将 --ctx-size 降为 16384）并重试。
#>

[CmdletBinding()]
param(
    [switch]$LocalLlmWorker,
    [switch]$NoBrowser,
    [switch]$RestartPlatform,
    [int]$LocalLlmPort = 8080,
    [int]$GatewayPort = 8090,
    [int]$PlatformPort = 8003
)

$ErrorActionPreference = "Stop"

$HostAddr = "127.0.0.1"
$RepoRoot = Split-Path -Parent $PSScriptRoot
$VenvPython = Join-Path $RepoRoot ".venv\Scripts\python.exe"
$GatewayScript = Join-Path $RepoRoot "llm_gateway.py"
$LocalLlmScript = Join-Path $PSScriptRoot "start_local_llm.ps1"

$StateDir = Join-Path $HOME ".logspecter"
if (-not (Test-Path $StateDir)) {
    New-Item -ItemType Directory -Path $StateDir -Force | Out-Null
}

# --- dependency self-check (non-fatal; surfaces missing tools early) ---
$MissingDeps = @()
foreach ($bin in @("git", "rg")) {
    if (-not (Get-Command $bin -ErrorAction SilentlyContinue)) { $MissingDeps += $bin }
}
try {
    & $VenvPython -c "import playwright" 2>$null
    if ($LASTEXITCODE -ne 0) { $MissingDeps += "playwright" }
} catch { $MissingDeps += "playwright" }
if ($MissingDeps.Count -gt 0) {
    Write-Host "[deps] WARNING missing: $($MissingDeps -join ', ')" -ForegroundColor Yellow
} else {
    Write-Host "[deps] OK git/rg/playwright" -ForegroundColor DarkGray
}
$StateFile = Join-Path $StateDir "server.json"
$ServerOutLog = Join-Path $StateDir "server.out.log"
$ServerErrLog = Join-Path $StateDir "server.err.log"
$GatewayOutLog = Join-Path $StateDir "gateway.out.log"
$GatewayErrLog = Join-Path $StateDir "gateway.err.log"
$LlamaOutLog = Join-Path $StateDir "llama_server.out.log"
$LlamaErrLog = Join-Path $StateDir "llama_server.err.log"
$LlamaWatchLog = Join-Path $StateDir "llama_launcher.log"

function Write-LauncherLog {
    param([string]$Message, [string]$LogFile = $LlamaWatchLog)
    $ts = (Get-Date).ToString("yyyy-MM-dd HH:mm:ss")
    Add-Content -Path $LogFile -Value "[$ts] $Message" -Encoding UTF8
}

function Test-TcpListening {
    param([string]$TargetHost, [int]$Port)
    $client = New-Object System.Net.Sockets.TcpClient
    try {
        $iar = $client.BeginConnect($TargetHost, $Port, $null, $null)
        $connected = $iar.AsyncWaitHandle.WaitOne(250, $false)
        if ($connected -and $client.Connected) {
            $client.EndConnect($iar)
            return $true
        }
        return $false
    } catch {
        return $false
    } finally {
        $client.Close()
    }
}

function Test-HttpOk {
    param([string]$Url, [int]$TimeoutSec = 2)
    try {
        $resp = Invoke-WebRequest -Uri $Url -UseBasicParsing -TimeoutSec $TimeoutSec -ErrorAction Stop
        return ($resp.StatusCode -ge 200 -and $resp.StatusCode -lt 400)
    } catch {
        return $false
    }
}

function Get-PlatformHealth {
    param([int]$Port)
    $url = "http://${HostAddr}:${Port}/api/health"
    try {
        $resp = Invoke-WebRequest -Uri $url -UseBasicParsing -TimeoutSec 2 -ErrorAction Stop
        if ($resp.StatusCode -ne 200) { return $null }
        return ($resp.Content | ConvertFrom-Json)
    } catch {
        return $null
    }
}

function Test-PlatformHealthy {
    param([int]$Port)
    $data = Get-PlatformHealth -Port $Port
    return ($null -ne $data -and $data.status -eq "ok" -and ($null -ne $data.tools_count))
}

function Get-ExpectedToolsCount {
    # 从当前源码注册表计算期望工具数，用于识别“运行着旧代码”的平台进程。
    try {
        $code = "from logspecter.platform.tools import DEFAULT_REGISTRY; print(len(DEFAULT_REGISTRY.list_tools()))"
        $out = & $VenvPython "-c" $code 2>$null
        $n = 0
        if ($null -ne $out) {
            $last = ($out | Select-Object -Last 1)
            if ([int]::TryParse([string]$last, [ref]$n) -and $n -gt 0) {
                return $n
            }
        }
    } catch {
        return 0
    }
    return 0
}

function Get-ExpectedBuild {
    # 代码级构建签名：工具数不变但源码有改动时也能触发重启。
    try {
        $code = "from logspecter.platform.build_info import build_signature; print(build_signature())"
        $out = & $VenvPython "-c" $code 2>$null
        if ($null -ne $out) {
            $value = ([string]($out | Select-Object -Last 1)).Trim()
            if ($value) { return $value }
        }
    } catch {
        return ""
    }
    return ""
}

function Stop-PlatformOnPort {
    param([int]$Port)
    if ($Port -eq $LocalLlmPort -or $Port -eq $GatewayPort) {
        return
    }
    $conns = Get-NetTCPConnection -LocalPort $Port -State Listen -ErrorAction SilentlyContinue
    if (-not $conns) {
        return
    }
    $targetPids = @()
    foreach ($c in $conns) {
        $procId = [int]$c.OwningProcess
        if ($procId -le 0) { continue }
        $procInfo = Get-CimInstance Win32_Process -Filter "ProcessId = $procId" -ErrorAction SilentlyContinue
        if ($null -eq $procInfo) { continue }
        if ($procInfo.Name -match "llama-server" -or $procInfo.CommandLine -match "llm_gateway\.py") {
            continue
        }
        if ($procInfo.CommandLine -match "logspecter") {
            $targetPids += $procId
            if ($procInfo.ParentProcessId -gt 0) {
                $parentInfo = Get-CimInstance Win32_Process -Filter "ProcessId = $($procInfo.ParentProcessId)" -ErrorAction SilentlyContinue
                if ($null -ne $parentInfo -and $parentInfo.Name -match "^python" -and $parentInfo.CommandLine -match "logspecter") {
                    $targetPids += [int]$parentInfo.ProcessId
                }
            }
        }
    }
    foreach ($tPid in ($targetPids | Select-Object -Unique)) {
        Stop-Process -Id $tPid -Force -ErrorAction SilentlyContinue
    }
    $deadline = (Get-Date).AddSeconds(5)
    while ((Get-Date) -lt $deadline) {
        if (-not (Test-TcpListening -TargetHost $HostAddr -Port $Port)) {
            break
        }
        Start-Sleep -Milliseconds 200
    }
}

function Get-StartLocalLlmIntParam {
    param([string]$ScriptPath, [string]$ParamName, [int]$Fallback)
    $content = Get-Content -Path $ScriptPath -Raw -Encoding UTF8
    $pattern = '\[int\]\$' + [regex]::Escape($ParamName) + '\s*=\s*(\d+)'
    if ($content -match $pattern) {
        return [int]$Matches[1]
    }
    return $Fallback
}

function Set-StartLocalLlmIntParam {
    param([string]$ScriptPath, [string]$ParamName, [int]$NewValue)
    $content = Get-Content -Path $ScriptPath -Raw -Encoding UTF8
    $pattern = '(\[int\]\$' + [regex]::Escape($ParamName) + '\s*=\s*)\d+'
    $updated = [regex]::Replace($content, $pattern, "`${1}$NewValue", 1)
    Set-Content -Path $ScriptPath -Value $updated -Encoding UTF8
}

function Start-LocalLlmWithOomRecovery {
    if ((Test-TcpListening -TargetHost $HostAddr -Port $LocalLlmPort) -or (Get-Process -Name "llama-server" -ErrorAction SilentlyContinue)) {
        Write-LauncherLog "8080 或 llama-server 已在运行，直接复用。"
        return 0
    }
    if (-not (Test-Path $LocalLlmScript)) {
        Write-LauncherLog "未找到 $LocalLlmScript，退出。"
        return 1
    }

    $oomPattern = "(?i)out of memory|cudaMalloc failed|failed to allocate|not enough memory|VRAM|CUDA error|ggml_cuda_compute_forward"
    $psExe = Join-Path $env:WINDIR "System32\WindowsPowerShell\v1.0\powershell.exe"
    $maxAttempts = 3

    for ($attempt = 1; $attempt -le $maxAttempts; $attempt++) {
        $nCpuMoe = Get-StartLocalLlmIntParam -ScriptPath $LocalLlmScript -ParamName "NCpuMoe" -Fallback 24
        $ctxSize = Get-StartLocalLlmIntParam -ScriptPath $LocalLlmScript -ParamName "CtxSize" -Fallback 32768
        Write-LauncherLog "第 $attempt 次启动本地 llama-server (port=$LocalLlmPort, NCpuMoe=$nCpuMoe, CtxSize=$ctxSize)..."

        $proc = Start-Process -FilePath $psExe `
            -ArgumentList @("-NoProfile", "-ExecutionPolicy", "Bypass", "-File", "`"$LocalLlmScript`"", "-Port", "$LocalLlmPort") `
            -WorkingDirectory $RepoRoot `
            -WindowStyle Hidden `
            -RedirectStandardOutput $LlamaOutLog `
            -RedirectStandardError $LlamaErrLog `
            -PassThru

        $ready = $false
        $deadline = (Get-Date).AddSeconds(240)
        while ((Get-Date) -lt $deadline) {
            if (Test-HttpOk -Url "http://${HostAddr}:${LocalLlmPort}/health" -TimeoutSec 2) {
                $ready = $true
                break
            }
            if ($proc.HasExited) {
                break
            }
            Start-Sleep -Seconds 1
        }

        if ($ready) {
            Write-LauncherLog "本地 llama-server ($LocalLlmPort) 就绪 (NCpuMoe=$nCpuMoe, CtxSize=$ctxSize)。"
            return 0
        }

        if (-not $proc.HasExited) {
            Write-LauncherLog "llama-server 启动超时 240s，仍在后台运行。"
            return 0
        }

        Start-Sleep -Milliseconds 300
        $combinedLog = ""
        if (Test-Path $LlamaOutLog) { $combinedLog += (Get-Content -Path $LlamaOutLog -Raw -ErrorAction SilentlyContinue) }
        if (Test-Path $LlamaErrLog) { $combinedLog += "`n" + (Get-Content -Path $LlamaErrLog -Raw -ErrorAction SilentlyContinue) }

        if ($combinedLog -match $oomPattern) {
            if ($nCpuMoe -lt 30) {
                Write-LauncherLog "检测到显存不足 (OOM)，自动将 start_local_llm.ps1 的 NCpuMoe 从 $nCpuMoe 调整为 30 并重试..."
                Set-StartLocalLlmIntParam -ScriptPath $LocalLlmScript -ParamName "NCpuMoe" -NewValue 30
                continue
            }
            if ($ctxSize -gt 16384) {
                Write-LauncherLog "再次检测到显存不足 (OOM)，自动将 start_local_llm.ps1 的 CtxSize 从 $ctxSize 降为 16384 并重试..."
                Set-StartLocalLlmIntParam -ScriptPath $LocalLlmScript -ParamName "CtxSize" -NewValue 16384
                continue
            }
        }

        Write-LauncherLog "llama-server 异常退出 (exit=$($proc.ExitCode))，请检查 $LlamaOutLog 与 $LlamaErrLog。"
        return 1
    }
    return 1
}

# 云端主备模式下不再启动/加载本地 Qwen：gateway_config.json 的 local_llm_enabled=false，
# 或 fallback 已指向非回环云端地址时自动跳过，避免占用显存与启动时间。
$LocalLlmDisabled = $false
try {
    $gwCfgPath = Join-Path $RepoRoot "gateway_config.json"
    if (Test-Path $gwCfgPath) {
        $gwCfg = Get-Content -Raw -Encoding UTF8 $gwCfgPath | ConvertFrom-Json
        if ($gwCfg.PSObject.Properties.Name -contains "local_llm_enabled" -and $gwCfg.local_llm_enabled -eq $false) {
            $LocalLlmDisabled = $true
        } elseif ($gwCfg.fallback -and "$($gwCfg.fallback.base_url)" -and "$($gwCfg.fallback.base_url)" -notmatch '^https?://(127\.0\.0\.1|localhost)') {
            $LocalLlmDisabled = $true
        }
    }
} catch {}

if ($LocalLlmWorker) {
    if ($LocalLlmDisabled) { exit 0 }
    $code = Start-LocalLlmWithOomRecovery
    exit $code
}

if (-not (Test-Path $VenvPython)) {
    throw "未找到虚拟环境 Python: $VenvPython"
}
if (-not (Test-Path $GatewayScript)) {
    throw "未找到网关入口脚本: $GatewayScript"
}

$psExe = Join-Path $env:WINDIR "System32\WindowsPowerShell\v1.0\powershell.exe"

# 1. 后台异步检查/启动本地 Qwen4 llama-server (8080)，不阻塞后续网页打开
$llamaRunning = (Test-TcpListening -TargetHost $HostAddr -Port $LocalLlmPort) -or ($null -ne (Get-Process -Name "llama-server" -ErrorAction SilentlyContinue))
if ($LocalLlmDisabled) {
    Write-Host "[8080] 本地大模型已在配置中禁用（云端主备模式），跳过启动。" -ForegroundColor DarkGray
} elseif ($llamaRunning) {
    Write-Host "[8080] 本地 llama-server 已在运行，直接复用。" -ForegroundColor Green
} else {
    Write-Host "[8080] 正在后台异步启动本地 llama-server (含 OOM 自动降级监控)..." -ForegroundColor Cyan
    Start-Process -FilePath $psExe `
        -ArgumentList @("-NoProfile", "-ExecutionPolicy", "Bypass", "-WindowStyle", "Hidden", "-File", "`"$PSCommandPath`"", "-LocalLlmWorker", "-LocalLlmPort", "$LocalLlmPort") `
        -WorkingDirectory $RepoRoot `
        -WindowStyle Hidden | Out-Null
}

# 2. 幂等检查/启动主备路由网关 (8090)
if ((Test-TcpListening -TargetHost $HostAddr -Port $GatewayPort) -and (Test-HttpOk -Url "http://${HostAddr}:${GatewayPort}/health" -TimeoutSec 6)) {
    Write-Host "[8090] LLM 主备网关已在运行，直接复用。" -ForegroundColor Green
} else {
    Write-Host "[8090] 正在启动 LLM 主备路由网关..." -ForegroundColor Cyan
    $gwProc = Start-Process -FilePath $VenvPython `
        -ArgumentList @("`"$GatewayScript`"") `
        -WorkingDirectory $RepoRoot `
        -WindowStyle Hidden `
        -RedirectStandardOutput $GatewayOutLog `
        -RedirectStandardError $GatewayErrLog `
        -PassThru

    $gwReady = $false
    $gwDeadline = (Get-Date).AddSeconds(15)
    while ((Get-Date) -lt $gwDeadline) {
        if (Test-HttpOk -Url "http://${HostAddr}:${GatewayPort}/health" -TimeoutSec 6) {
            $gwReady = $true
            break
        }
        if ($gwProc.HasExited) {
            break
        }
        Start-Sleep -Milliseconds 250
    }
    if (-not $gwReady) {
        throw "LLM 网关未能在 15 秒内就绪 (port=$GatewayPort)，请检查日志: $GatewayErrLog"
    }
    Write-Host "[8090] LLM 主备路由网关已就绪。" -ForegroundColor Green
}

# 3. 幂等检查/启动 LogSpecter 平台后端 (固定端口 $PlatformPort)
$env:LOGSPECTER_GATEWAY_URL = "http://${HostAddr}:${GatewayPort}/v1"
$env:LOGSPECTER_GATEWAY_ENABLED = "1"

if ($RestartPlatform) {
    Write-Host "[$PlatformPort] 正在重启 LogSpecter 平台后端..." -ForegroundColor Yellow
    Stop-PlatformOnPort -Port $PlatformPort
}

$expectedTools = Get-ExpectedToolsCount
$expectedBuild = Get-ExpectedBuild
$platformHealth = Get-PlatformHealth -Port $PlatformPort
$staleTools = ($null -ne $platformHealth -and $expectedTools -gt 0 -and [int]$platformHealth.tools_count -ne $expectedTools)
$staleBuild = ($null -ne $platformHealth -and $expectedBuild -and $platformHealth.build -and [string]$platformHealth.build -ne $expectedBuild)
if ($staleTools -or $staleBuild) {
    $reason = if ($staleTools) { "tools_count $($platformHealth.tools_count) -> $expectedTools" } else { "build $($platformHealth.build) -> $expectedBuild" }
    Write-Host "[$PlatformPort] 检测到平台代码已更新（$reason），自动重启以加载新工具/修复..." -ForegroundColor Yellow
    Stop-PlatformOnPort -Port $PlatformPort
    $platformHealth = $null
}

if ($null -ne $platformHealth) {
    Write-Host "[$PlatformPort] LogSpecter 平台后端已在运行（tools=$($platformHealth.tools_count)），直接复用。" -ForegroundColor Green
    $existingConn = Get-NetTCPConnection -LocalPort $PlatformPort -State Listen -ErrorAction SilentlyContinue | Select-Object -First 1
    $existingPid = if ($existingConn) { [int]$existingConn.OwningProcess } else { $null }
    $stateObj = @{
        url  = "http://${HostAddr}:${PlatformPort}"
        port = $PlatformPort
        pid  = $existingPid
    }
    Set-Content -Path $StateFile -Value ($stateObj | ConvertTo-Json) -Encoding UTF8
} elseif (Test-TcpListening -TargetHost $HostAddr -Port $PlatformPort) {
    throw "端口 $PlatformPort 已被非 LogSpecter 进程占用，请释放该端口后重试（为防止端口漂移，不再自动切换到其他端口）。"
} else {
    # --- 选一个可写的数据库 ---------------------------------------------------------
    # 默认库在受限环境里会退化成只读，服务起来后 _init_schema 直接抛
    # "attempt to write a readonly database"。这里先探一次，不可写就退到仓库内的副本。
    # 默认走多公司模式：不带 --db-path，每家公司在 ~/.logspecter/programs 下各一个库。
    # 只有显式设置 LOGSPECTER_DB_PATH 时才退回单库模式（多公司隔离会被关掉）。
    $DbArg = @()
    if ($env:LOGSPECTER_DB_PATH) {
        $DbArg = @("--db-path", $env:LOGSPECTER_DB_PATH)
        Write-Host "[$PlatformPort] 单库模式: $($env:LOGSPECTER_DB_PATH)" -ForegroundColor Yellow
    } else {
        Write-Host "[$PlatformPort] 多公司模式: 每家一个独立库 (~/.logspecter/programs)"
    }

    Write-Host "[$PlatformPort] 正在使用 .venv 启动 LogSpecter 平台后端 (网关=${env:LOGSPECTER_GATEWAY_URL})..." -ForegroundColor Cyan
    $platProc = Start-Process -FilePath $VenvPython `
        -ArgumentList (@("-m", "logspecter", "serve", "--host", $HostAddr, "--port", "$PlatformPort") + $DbArg) `
        -WorkingDirectory $RepoRoot `
        -WindowStyle Hidden `
        -RedirectStandardOutput $ServerOutLog `
        -RedirectStandardError $ServerErrLog `
        -PassThru

    $platReady = $false
    $platDeadline = (Get-Date).AddSeconds(20)
    while ((Get-Date) -lt $platDeadline) {
        if (Test-PlatformHealthy -Port $PlatformPort) {
            $platReady = $true
            break
        }
        if ($platProc.HasExited) {
            break
        }
        Start-Sleep -Milliseconds 250
    }
    if (-not $platReady) {
        throw "LogSpecter 平台后端未能在 20 秒内就绪 (port=$PlatformPort)，请检查日志: $ServerErrLog"
    }
    $startedHealth = Get-PlatformHealth -Port $PlatformPort
    if ($expectedTools -gt 0 -and $null -ne $startedHealth -and [int]$startedHealth.tools_count -ne $expectedTools) {
        Write-Host "[$PlatformPort] 警告：启动后 tools_count=$($startedHealth.tools_count)，期望 $expectedTools，可能仍在加载旧代码或安装。" -ForegroundColor Yellow
    }
    if ($expectedBuild -and $null -ne $startedHealth -and [string]$startedHealth.build -ne $expectedBuild) {
        Write-Host "[$PlatformPort] 警告：启动后 build=$($startedHealth.build)，期望 $expectedBuild。" -ForegroundColor Yellow
    }

    $stateObj = @{
        url  = "http://${HostAddr}:${PlatformPort}"
        port = $PlatformPort
        pid  = $platProc.Id
    }
    Set-Content -Path $StateFile -Value ($stateObj | ConvertTo-Json) -Encoding UTF8
    Write-Host "[$PlatformPort] LogSpecter 平台后端已就绪（tools=$($startedHealth.tools_count)）。" -ForegroundColor Green
}

$PlatformUrl = "http://${HostAddr}:${PlatformPort}"
if (-not $NoBrowser) {
    Write-Host "正在打开默认浏览器: $PlatformUrl" -ForegroundColor Cyan
    Start-Process $PlatformUrl
} else {
    Write-Host "平台访问地址: $PlatformUrl" -ForegroundColor Green
}
exit 0
