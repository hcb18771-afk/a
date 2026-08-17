<#
.SYNOPSIS
    MemReader Driver — Build, Sign, Install, Uninstall, and Status management.

.DESCRIPTION
    All-in-one deployment script for the MemReader kernel driver.
    Handles certificate creation, driver signing, service management, and cleanup.

    Run from an elevated (Administrator) PowerShell prompt.

.PARAMETER Action
    The action to perform:
      build       — Compile the driver using MSBuild (requires VS + WDK)
      sign        — Create test certificate and sign the .sys file
      install     — Register and start the driver service
      uninstall   — Stop and remove the driver service
      status      — Show current driver service state
      enable-test — Enable test signing (requires reboot)
      disable-test— Disable test signing (requires reboot)
      cleanup     — Remove certificates, driver files, and service entry
      all         — build + sign + install in one shot

.PARAMETER Configuration
    Build configuration: Release or Debug (default: Release)

.PARAMETER DriverPath
    Path to the compiled .sys file. Auto-detected from build output if omitted.

.PARAMETER CertName
    Subject name for the test certificate (default: "CN=MemReader Test Signing")

.PARAMETER ServiceName
    Windows service name (default: MemReader)

.PARAMETER InstallDir
    Directory to copy the signed driver to (default: C:\Drivers)

.EXAMPLE
    .\deploy.ps1 -Action all
    .\deploy.ps1 -Action build -Configuration Debug
    .\deploy.ps1 -Action install -DriverPath "C:\build\MemReaderDriver.sys"
    .\deploy.ps1 -Action uninstall
    .\deploy.ps1 -Action cleanup
#>

[CmdletBinding()]
param(
    [Parameter(Mandatory = $true, Position = 0)]
    [ValidateSet("build", "sign", "install", "uninstall", "status",
                 "enable-test", "disable-test", "cleanup", "all")]
    [string]$Action,

    [Parameter()]
    [ValidateSet("Release", "Debug")]
    [string]$Configuration = "Release",

    [Parameter()]
    [string]$DriverPath = "",

    [Parameter()]
    [string]$CertName = "CN=MemReader Test Signing",

    [Parameter()]
    [string]$ServiceName = "MemReader",

    [Parameter()]
    [string]$InstallDir = "C:\Drivers"
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

# =============================================================================
# Globals
# =============================================================================

$ScriptRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
$ProjectRoot = Split-Path -Parent $ScriptRoot
$SrcDir = Join-Path $ProjectRoot "src"
$SolutionFile = Join-Path $SrcDir "MemReaderDriver.sln"
$BuildOutputDir = Join-Path $SrcDir "build" $Configuration
$DefaultDriverSys = Join-Path $BuildOutputDir "MemReaderDriver.sys"
$CertStoreName = "MemReaderTestCert"
$TimestampServer = "http://timestamp.digicert.com"

# =============================================================================
# Utility functions
# =============================================================================

function Write-Step {
    param([string]$Message)
    Write-Host "`n[*] $Message" -ForegroundColor Cyan
}

function Write-Success {
    param([string]$Message)
    Write-Host "[+] $Message" -ForegroundColor Green
}

function Write-Warn {
    param([string]$Message)
    Write-Host "[!] $Message" -ForegroundColor Yellow
}

function Write-Fail {
    param([string]$Message)
    Write-Host "[-] $Message" -ForegroundColor Red
}

function Assert-Elevated {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        Write-Fail "This script must be run as Administrator."
        exit 1
    }
}

function Find-MSBuild {
    # Try vswhere first
    $vswhere = "${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer\vswhere.exe"
    if (Test-Path $vswhere) {
        $vsPath = & $vswhere -latest -property installationPath 2>$null
        if ($vsPath) {
            $msbuild = Get-ChildItem -Path $vsPath -Filter "MSBuild.exe" -Recurse |
                       Where-Object { $_.FullName -match "amd64" } |
                       Select-Object -First 1
            if ($msbuild) {
                return $msbuild.FullName
            }
            # Fallback: any MSBuild.exe in the VS path
            $msbuild = Get-ChildItem -Path $vsPath -Filter "MSBuild.exe" -Recurse |
                       Select-Object -First 1
            if ($msbuild) {
                return $msbuild.FullName
            }
        }
    }

    # Try PATH
    $inPath = Get-Command "msbuild.exe" -ErrorAction SilentlyContinue
    if ($inPath) {
        return $inPath.Source
    }

    return $null
}

function Find-SignTool {
    # Look in Windows Kits
    $kitsRoot = "${env:ProgramFiles(x86)}\Windows Kits\10\bin"
    if (Test-Path $kitsRoot) {
        $signtool = Get-ChildItem -Path $kitsRoot -Filter "signtool.exe" -Recurse |
                    Where-Object { $_.FullName -match "x64" } |
                    Sort-Object { $_.Directory.Name } -Descending |
                    Select-Object -First 1
        if ($signtool) {
            return $signtool.FullName
        }
    }

    # Try PATH
    $inPath = Get-Command "signtool.exe" -ErrorAction SilentlyContinue
    if ($inPath) {
        return $inPath.Source
    }

    return $null
}

# =============================================================================
# Actions
# =============================================================================

function Invoke-Build {
    Write-Step "Building driver ($Configuration | x64)"

    $msbuild = Find-MSBuild
    if (-not $msbuild) {
        Write-Fail "MSBuild not found. Install Visual Studio with WDK."
        exit 1
    }

    Write-Host "  MSBuild: $msbuild"

    if (-not (Test-Path $SolutionFile)) {
        Write-Fail "Solution file not found: $SolutionFile"
        exit 1
    }

    & $msbuild $SolutionFile /m /p:Configuration=$Configuration /p:Platform=x64 /verbosity:minimal

    if ($LASTEXITCODE -ne 0) {
        Write-Fail "Build failed with exit code $LASTEXITCODE"
        exit 1
    }

    if (Test-Path $DefaultDriverSys) {
        Write-Success "Build output: $DefaultDriverSys"
    } else {
        Write-Warn "Build succeeded but .sys not found at expected path."
        Write-Warn "Expected: $DefaultDriverSys"
    }
}

function Invoke-Sign {
    Write-Step "Signing driver"

    Assert-Elevated

    $signtool = Find-SignTool
    if (-not $signtool) {
        Write-Fail "signtool.exe not found. Install Windows SDK."
        exit 1
    }

    Write-Host "  signtool: $signtool"

    # Resolve driver path
    $sysFile = if ($DriverPath) { $DriverPath } else { $DefaultDriverSys }

    if (-not (Test-Path $sysFile)) {
        Write-Fail "Driver file not found: $sysFile"
        Write-Fail "Build the driver first: .\deploy.ps1 -Action build"
        exit 1
    }

    # Check for existing cert
    $existingCert = Get-ChildItem -Path "Cert:\LocalMachine\My" |
                    Where-Object { $_.Subject -eq $CertName } |
                    Select-Object -First 1

    if ($existingCert) {
        Write-Host "  Using existing certificate: $($existingCert.Thumbprint)"
        $thumbprint = $existingCert.Thumbprint
    } else {
        Write-Host "  Creating self-signed test certificate..."

        $cert = New-SelfSignedCertificate `
            -Type CodeSigningCert `
            -Subject $CertName `
            -CertStoreLocation "Cert:\LocalMachine\My" `
            -NotAfter (Get-Date).AddYears(5) `
            -KeyAlgorithm RSA `
            -KeyLength 4096 `
            -HashAlgorithm SHA256

        $thumbprint = $cert.Thumbprint
        Write-Host "  Certificate created: $thumbprint"

        # Export and import to trusted stores
        $certFile = Join-Path $env:TEMP "MemReaderTest.cer"
        Export-Certificate -Cert $cert -FilePath $certFile | Out-Null

        Import-Certificate -FilePath $certFile `
            -CertStoreLocation "Cert:\LocalMachine\TrustedPublisher" | Out-Null
        Import-Certificate -FilePath $certFile `
            -CertStoreLocation "Cert:\LocalMachine\Root" | Out-Null

        Remove-Item $certFile -Force -ErrorAction SilentlyContinue

        Write-Success "Certificate trusted in LocalMachine\TrustedPublisher and Root"
    }

    # Sign the driver
    Write-Host "  Signing: $sysFile"

    & $signtool sign `
        /v `
        /fd SHA256 `
        /sm `
        /s My `
        /sha1 $thumbprint `
        /t $TimestampServer `
        $sysFile

    if ($LASTEXITCODE -ne 0) {
        Write-Fail "Signing failed. Exit code: $LASTEXITCODE"
        exit 1
    }

    # Verify
    & $signtool verify /v /pa $sysFile 2>$null

    if ($LASTEXITCODE -ne 0) {
        Write-Warn "Signature verification returned non-zero (may be OK for test certs)"
    } else {
        Write-Success "Signature verified"
    }

    Write-Success "Driver signed successfully"
}

function Invoke-Install {
    Write-Step "Installing driver"

    Assert-Elevated

    # Resolve driver path
    $sysFile = if ($DriverPath) { $DriverPath } else { $DefaultDriverSys }

    if (-not (Test-Path $sysFile)) {
        Write-Fail "Driver file not found: $sysFile"
        exit 1
    }

    # Create install directory
    if (-not (Test-Path $InstallDir)) {
        New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null
        Write-Host "  Created: $InstallDir"
    }

    # Copy driver
    $destFile = Join-Path $InstallDir "MemReaderDriver.sys"
    Copy-Item -Path $sysFile -Destination $destFile -Force
    Write-Host "  Copied to: $destFile"

    # Check if service already exists
    $existingService = sc.exe query $ServiceName 2>$null
    if ($LASTEXITCODE -eq 0) {
        Write-Warn "Service '$ServiceName' already exists. Stopping and recreating..."
        sc.exe stop $ServiceName 2>$null | Out-Null
        Start-Sleep -Milliseconds 500
        sc.exe delete $ServiceName 2>$null | Out-Null
        Start-Sleep -Milliseconds 500
    }

    # Create service
    $binPath = $destFile
    sc.exe create $ServiceName type= kernel start= demand binPath= $binPath | Out-Null

    if ($LASTEXITCODE -ne 0) {
        Write-Fail "Failed to create service. Exit code: $LASTEXITCODE"
        exit 1
    }

    Write-Host "  Service created: $ServiceName (demand start)"

    # Start service
    sc.exe start $ServiceName

    if ($LASTEXITCODE -ne 0) {
        Write-Fail "Failed to start driver. Exit code: $LASTEXITCODE"
        Write-Warn "Ensure test signing is enabled: .\deploy.ps1 -Action enable-test"
        Write-Warn "Then reboot and try again."
        exit 1
    }

    Write-Success "Driver installed and running"
    Write-Host ""
    Write-Host "  Device path: \\.\MemReader"
    Write-Host "  Service: $ServiceName"
    Write-Host ""
    Write-Host "  Test with:"
    Write-Host "    python client\memreader.py info"
    Write-Host ""
}

function Invoke-Uninstall {
    Write-Step "Uninstalling driver"

    Assert-Elevated

    # Stop
    Write-Host "  Stopping service..."
    sc.exe stop $ServiceName 2>$null | Out-Null
    Start-Sleep -Milliseconds 500

    # Delete
    Write-Host "  Removing service..."
    sc.exe delete $ServiceName 2>$null | Out-Null

    if ($LASTEXITCODE -ne 0) {
        Write-Warn "sc.exe delete returned $LASTEXITCODE (service may not exist)"
    } else {
        Write-Success "Service removed"
    }

    # Remove driver file
    $destFile = Join-Path $InstallDir "MemReaderDriver.sys"
    if (Test-Path $destFile) {
        Remove-Item $destFile -Force
        Write-Host "  Removed: $destFile"
    }
}

function Invoke-Status {
    Write-Step "Driver status"

    $result = sc.exe query $ServiceName 2>&1

    if ($LASTEXITCODE -ne 0) {
        Write-Warn "Service '$ServiceName' is not installed."
        return
    }

    Write-Host $result

    # Also check if device is accessible
    Write-Host ""
    Write-Host "  Testing device accessibility..."

    try {
        $testResult = python (Join-Path $ProjectRoot "client" "memreader.py") info 2>&1
        if ($LASTEXITCODE -eq 0) {
            Write-Success "Device is responding"
            Write-Host $testResult
        } else {
            Write-Warn "Device query failed (driver may be loaded but not responding)"
        }
    } catch {
        Write-Warn "Could not test device (Python not available or client error)"
    }
}

function Invoke-EnableTestSigning {
    Write-Step "Enabling test signing"

    Assert-Elevated

    bcdedit.exe /set testsigning on

    if ($LASTEXITCODE -ne 0) {
        Write-Fail "bcdedit failed. Secure Boot may need to be disabled in UEFI/BIOS."
        Write-Warn "Use a dedicated test VM for kernel driver development."
        exit 1
    }

    Write-Success "Test signing enabled"
    Write-Warn "REBOOT REQUIRED for this to take effect."
    Write-Warn "A 'Test Mode' watermark will appear on the desktop."
    Write-Host ""

    $response = Read-Host "Reboot now? (y/N)"
    if ($response -eq "y" -or $response -eq "Y") {
        Restart-Computer -Force
    }
}

function Invoke-DisableTestSigning {
    Write-Step "Disabling test signing"

    Assert-Elevated

    bcdedit.exe /set testsigning off

    if ($LASTEXITCODE -ne 0) {
        Write-Fail "bcdedit failed with exit code $LASTEXITCODE"
        exit 1
    }

    Write-Success "Test signing disabled"
    Write-Warn "REBOOT REQUIRED. The driver will not load after restart."
}

function Invoke-Cleanup {
    Write-Step "Full cleanup"

    Assert-Elevated

    # Uninstall service
    Write-Host "  Stopping and removing service..."
    sc.exe stop $ServiceName 2>$null | Out-Null
    Start-Sleep -Milliseconds 300
    sc.exe delete $ServiceName 2>$null | Out-Null

    # Remove driver file
    $destFile = Join-Path $InstallDir "MemReaderDriver.sys"
    if (Test-Path $destFile) {
        Remove-Item $destFile -Force
        Write-Host "  Removed: $destFile"
    }

    # Remove certificates
    Write-Host "  Removing test certificates..."

    $stores = @(
        "Cert:\LocalMachine\My",
        "Cert:\LocalMachine\TrustedPublisher",
        "Cert:\LocalMachine\Root"
    )

    foreach ($store in $stores) {
        $certs = Get-ChildItem -Path $store |
                 Where-Object { $_.Subject -eq $CertName }

        foreach ($cert in $certs) {
            Remove-Item $cert.PSPath -Force
            Write-Host "  Removed cert from $store`: $($cert.Thumbprint)"
        }
    }

    # Clean build artifacts
    $buildDir = Join-Path $SrcDir "build"
    if (Test-Path $buildDir) {
        Remove-Item -Path $buildDir -Recurse -Force
        Write-Host "  Removed build directory: $buildDir"
    }

    Write-Success "Cleanup complete"
    Write-Host ""
    Write-Host "  To also disable test signing:"
    Write-Host "    .\deploy.ps1 -Action disable-test"
}

# =============================================================================
# Main dispatch
# =============================================================================

Write-Host ""
Write-Host "  MemReader Driver Deployment Tool" -ForegroundColor White
Write-Host "  ================================" -ForegroundColor DarkGray
Write-Host ""

switch ($Action) {
    "build"        { Invoke-Build }
    "sign"         { Invoke-Sign }
    "install"      { Invoke-Install }
    "uninstall"    { Invoke-Uninstall }
    "status"       { Invoke-Status }
    "enable-test"  { Invoke-EnableTestSigning }
    "disable-test" { Invoke-DisableTestSigning }
    "cleanup"      { Invoke-Cleanup }
    "all" {
        Invoke-Build
        Invoke-Sign
        Invoke-Install
    }
}

Write-Host ""
