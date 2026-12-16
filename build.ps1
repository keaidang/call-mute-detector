param(
    [string]$Proxy = ""
)

$ErrorActionPreference = "Stop"
$Root = $PSScriptRoot
$VendorDir = Join-Path $Root "vendor\windivert"
$DllPath = Join-Path $VendorDir "WinDivert-2.2.2-A\x64\WinDivert.dll"
$ZipPath = Join-Path $VendorDir "WinDivert-2.2.2-A.zip"
$WinDivertUrl = "https://github.com/basil00/WinDivert/releases/download/v2.2.2/WinDivert-2.2.2-A.zip"

if (-not (Test-Path $DllPath)) {
    Write-Host "[1/3] Downloading WinDivert 2.2.2..." -ForegroundColor Cyan
    New-Item -ItemType Directory -Force -Path $VendorDir | Out-Null
    $curlArgs = @("-L", "--fail", "--connect-timeout", "15", "--max-time", "120", "-o", $ZipPath, $WinDivertUrl)
    if (-not [string]::IsNullOrWhiteSpace($Proxy)) {
        $curlArgs = @("--proxy", $Proxy) + $curlArgs
    }
    & curl.exe @curlArgs
    if ($LASTEXITCODE -ne 0) {
        throw "Failed to download WinDivert 2.2.2 (exit code $LASTEXITCODE). Pass -Proxy 'http://127.0.0.1:10808' if needed."
    }
    Expand-Archive -Path $ZipPath -DestinationPath $VendorDir -Force
} else {
    Write-Host "[1/3] WinDivert 2.2.2 already present." -ForegroundColor Green
}

$DistDir = Join-Path $Root "dist\QQMuteDetector"
Write-Host "[2/3] Publishing QQMuteDetector (Release) -> $DistDir ..." -ForegroundColor Cyan
& dotnet publish (Join-Path $Root "QQMuteDetector.csproj") -c Release -o $DistDir
if ($LASTEXITCODE -ne 0) {
    throw "dotnet publish failed (exit code $LASTEXITCODE)."
}

Write-Host "[3/3] Running self-test..." -ForegroundColor Cyan
& dotnet (Join-Path $DistDir "QQMuteDetector.dll") --self-test
if ($LASTEXITCODE -ne 0) {
    throw "Self-test failed (exit code $LASTEXITCODE)."
}

Write-Host "`nDone! Run as Administrator:" -ForegroundColor Green
Write-Host "  $DistDir\QQMuteDetector.exe"
