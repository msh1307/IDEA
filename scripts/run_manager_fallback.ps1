param(
    [string]$Config = "",
    [string]$StageRoot = "",
    [string]$IdaInstallRoot = "C:\Program Files\IDA Professional 9.5",
    [string]$Profile = "lite"
)

$ErrorActionPreference = "Stop"
$FallbackRoot = $PSScriptRoot
$WindowsTemp = ""
$ArtifactRoot = ""
$ReplayRoot = ""
$WindowsUser = ""

if (-not $Config) {
    $defaultConfig = Join-Path $env:LOCALAPPDATA "ida-hybrid-manager\config.json"
    if (Test-Path -LiteralPath $defaultConfig) {
        $Config = $defaultConfig
    }
}

if ($Config) {
    if (-not (Test-Path -LiteralPath $Config)) {
        throw "Install config not found: $Config"
    }
    $settings = Get-Content -LiteralPath $Config -Raw | ConvertFrom-Json
    if ([int]$settings.version -ne 1) {
        throw "Unsupported install config version: $($settings.version)"
    }
    $StageRoot = [string]$settings.stage_root
    $IdaInstallRoot = [string]$settings.ida_install_root
    $Profile = [string]$settings.profile
    $WindowsTemp = [string]$settings.temp_root
    $ArtifactRoot = [string]$settings.artifact_root
    $ReplayRoot = [string]$settings.replay_root
    $WindowsUser = [string]$settings.windows_user
    if ([IO.Path]::GetFullPath([string]$settings.fallback_root) -ne [IO.Path]::GetFullPath($FallbackRoot)) {
        throw "Install config fallback_root does not match the launcher location."
    }
}

$env:IDA_MCP_CONNECT_HOST = "127.0.0.1"
$env:IDA_INSTALL_ROOT = $IdaInstallRoot
$env:IDA_MCP_PROFILE = $Profile
if ($StageRoot) {
    $env:IDA_MCP_STAGE_ROOT = $StageRoot
}
if ($WindowsTemp) {
    $env:IDA_WINDOWS_TEMP = $WindowsTemp
}
if ($ArtifactRoot) {
    $env:IDA_MCP_ARTIFACT_DIR = $ArtifactRoot
}
if ($ReplayRoot) {
    $env:IDA_MCP_REPLAY_DIR = $ReplayRoot
}
if ($WindowsUser) {
    $env:IDA_WINDOWS_USER = $WindowsUser
}

$venvPython = Join-Path $FallbackRoot ".venv\Scripts\python.exe"
$dependencyMarker = Join-Path $FallbackRoot ".ida-hybrid-manager-deps.sha256"
$dependencyHash = (Get-FileHash (Join-Path $FallbackRoot "pyproject.toml") -Algorithm SHA256).Hash.ToLowerInvariant()
$installedHash = if (Test-Path -LiteralPath $dependencyMarker) {
    (Get-Content -LiteralPath $dependencyMarker -Raw).Trim().ToLowerInvariant()
} else {
    ""
}
if (-not (Test-Path -LiteralPath $venvPython) -or $installedHash -ne $dependencyHash) {
    & "$FallbackRoot\install_windows_fallback.ps1" -FallbackRoot $FallbackRoot -SourceRoot $FallbackRoot | Out-Null
    if ($LASTEXITCODE -ne 0) {
        throw "Failed to install Windows fallback environment."
    }
}
& $venvPython -m ida_hybrid_manager.server --transport stdio
exit $LASTEXITCODE
