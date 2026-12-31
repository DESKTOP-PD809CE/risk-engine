# 本地一键启动脚本（Windows PowerShell）
# 用法：.\start.ps1                # 创建 .venv、安装依赖、启动服务
#       .\start.ps1 -SkipInstall  # 已安装依赖时跳过 pip install
param(
    [switch]$SkipInstall,
    [string]$Python = "python"
)

$ErrorActionPreference = "Stop"
Set-Location -LiteralPath $PSScriptRoot

$venvPython = Join-Path $PSScriptRoot ".venv\Scripts\python.exe"
if (-not (Test-Path -LiteralPath $venvPython)) {
    Write-Host "[start] 创建虚拟环境 .venv ..."
    & $Python -m venv .venv
}

if (-not $SkipInstall) {
    Write-Host "[start] 安装运行依赖 ..."
    & $venvPython -m pip install --upgrade pip | Out-Null
    & $venvPython -m pip install -r requirements.txt
}

if (-not (Test-Path -LiteralPath (Join-Path $PSScriptRoot ".env"))) {
    Copy-Item -LiteralPath (Join-Path $PSScriptRoot ".env.example") -Destination (Join-Path $PSScriptRoot ".env")
    Write-Host "[start] 已生成 .env（请修改 ADMIN_TOKEN / HASH_SALT；未启动 Redis 时会自动降级为进程内存储）"
}

$port = if ($env:PORT) { $env:PORT } else { "8080" }
Write-Host "[start] 启动 Risk Engine：http://127.0.0.1:$port  （管理后台 /admin，申诉页 /appeal）"
& $venvPython -m app
