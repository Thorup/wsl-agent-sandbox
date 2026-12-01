#Requires -Version 5.1
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$RepoRoot = Split-Path -Parent $PSScriptRoot
. (Join-Path $RepoRoot 'scripts\lib\Config.ps1')
. (Join-Path $RepoRoot 'scripts\lib\Image.ps1')

$script:Passed = 0
$script:Failed = 0

function Assert-True {
    param([string]$Name, [bool]$Condition)
    if ($Condition) {
        Write-Host "  [PASS] $Name"
        $script:Passed++
    } else {
        Write-Host "  [FAIL] $Name"
        $script:Failed++
    }
}

function Assert-Throws {
    param(
        [string]$Name,
        [scriptblock]$Block,
        [string]$ExpectedPattern = ''
    )
    try {
        & $Block 3>$null | Out-Null
        Write-Host "  [FAIL] $Name (expected exception, none thrown)"
        $script:Failed++
    } catch {
        $msg = $_.Exception.Message
        if ($ExpectedPattern -and $msg -notmatch $ExpectedPattern) {
            Write-Host "  [FAIL] $Name (unexpected error: $msg)"
            $script:Failed++
        } else {
            Write-Host "  [PASS] $Name"
            $script:Passed++
        }
    }
}

Write-Host "=== Running Image.ps1 Automated Tests ==="

# 1. Enable-ModernTls executes without error
Enable-ModernTls
Assert-True "Enable-ModernTls completes cleanly" $true

# 2. Get-FileSha256Hex returns known SHA-256 for empty and non-empty files
$tmpDir = Join-Path ([System.IO.Path]::GetTempPath()) ("wsl-box-img-test-" + [Guid]::NewGuid().ToString('N').Substring(0, 8))
New-Item -ItemType Directory -Path $tmpDir -Force | Out-Null
try {
    $emptyFile = Join-Path $tmpDir 'empty.bin'
    [System.IO.File]::WriteAllBytes($emptyFile, [byte[]]@())
    $emptyHash = Get-FileSha256Hex -Path $emptyFile
    Assert-True "Get-FileSha256Hex matches known empty-file SHA-256" ($emptyHash -eq 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855')

    $helloFile = Join-Path $tmpDir 'hello.txt'
    [System.IO.File]::WriteAllBytes($helloFile, [System.Text.Encoding]::ASCII.GetBytes('hello'))
    $helloHash = Get-FileSha256Hex -Path $helloFile
    Assert-True "Get-FileSha256Hex matches known 'hello' SHA-256" ($helloHash -eq '2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824')
} finally {
    if (Test-Path -LiteralPath $tmpDir) {
        Remove-Item -LiteralPath $tmpDir -Recurse -Force
    }
}

# 3. Canonical SHA256SUMS regex pattern matches .wsl and .rootfs.tar.gz for amd64 & arm64
$release = '26.04'
$amd64Pattern = "^([0-9a-fA-F]{64})\s+\*?(ubuntu-$([regex]::Escape($release))[0-9.]*-wsl-amd64\.(?:wsl|rootfs\.tar\.gz))$"
$arm64Pattern = "^([0-9a-fA-F]{64})\s+\*?(ubuntu-$([regex]::Escape($release))[0-9.]*-wsl-arm64\.(?:wsl|rootfs\.tar\.gz))$"
$sampleHash = 'a' * 64

Assert-True "SHA256SUMS pattern matches point-release .wsl amd64 entry" (("$sampleHash *ubuntu-26.04.1-wsl-amd64.wsl") -match $amd64Pattern)
Assert-True "SHA256SUMS pattern matches .rootfs.tar.gz arm64 entry" (("$sampleHash  ubuntu-26.04-wsl-arm64.rootfs.tar.gz") -match $arm64Pattern)
Assert-True "SHA256SUMS pattern rejects non-WSL server ISO entry" (-not (("$sampleHash *ubuntu-26.04.1-live-server-amd64.iso") -match $amd64Pattern))

# 4. Offline Resolve-UbuntuWslImage & Test-UbuntuSha256SumsSignature verification tests
$mockTestDir = Join-Path ([System.IO.Path]::GetTempPath()) ("wsl-box-img-e2e-" + [Guid]::NewGuid().ToString('N').Substring(0, 8))
New-Item -ItemType Directory -Path $mockTestDir -Force | Out-Null

$origHttpGetText = ${function:Invoke-HttpGetText}
$origFileDownload = ${function:Invoke-FileDownload}
$origGetGpg = ${function:Get-GpgExecutable}
$prevGpgMode = $env:WSL_BOX_TEST_GPG_MODE

try {
    $helloBytes = [System.Text.Encoding]::ASCII.GetBytes('hello')
    $helloSha = '2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824'
    $cacheRoot = Join-Path $mockTestDir 'cache'

    $script:MockHttpHandler = { param([string]$Url) throw "Unexpected URL: $Url" }
    $script:MockDownloadHandler = { param([string]$Url, [string]$Dest) throw "Unexpected download: $Url -> $Dest" }
    $script:MockGpgPath = $null

    function Invoke-HttpGetText {
        param([Parameter(Mandatory)][string]$Url)
        return (& $script:MockHttpHandler $Url)
    }
    function Invoke-FileDownload {
        param([Parameter(Mandatory)][string]$Url, [Parameter(Mandatory)][string]$DestinationPath)
        & $script:MockDownloadHandler $Url $DestinationPath
    }
    function Get-GpgExecutable {
        return $script:MockGpgPath
    }

    $autoCfg = [pscustomobject]@{
        image = [pscustomobject]@{
            release  = '26.04'
            arch     = 'amd64'
            cacheDir = $cacheRoot
            url      = ''
            sha256   = ''
        }
    }

    # 4a. Auto-discovered DistributionInfo.json missing Sha256 (empty or omitted) must fail closed
    $script:MockGpgPath = $null
    $script:MockHttpHandler = {
        param([string]$Url)
        if ($Url -like '*DistributionInfo.json') {
            return (@{
                ModernDistributions = @{
                    Ubuntu = @(
                        @{
                            Name     = 'Ubuntu-26.04'
                            Amd64Url = @{ Url = 'https://example.invalid/ubuntu-26.04.wsl'; Sha256 = '' }
                        }
                    )
                }
            } | ConvertTo-Json -Depth 6)
        }
        throw "404: $Url"
    }
    Assert-Throws "Auto-discovered DistributionInfo.json with empty Sha256 throws" {
        Resolve-UbuntuWslImage -Config $autoCfg -RepoRoot $mockTestDir
    } 'Could not auto-discover'

    $script:MockHttpHandler = {
        param([string]$Url)
        if ($Url -like '*DistributionInfo.json') {
            return (@{
                ModernDistributions = @{
                    Ubuntu = @(
                        @{
                            Name     = 'Ubuntu-26.04'
                            Amd64Url = @{ Url = 'https://example.invalid/ubuntu-26.04.wsl' }
                        }
                    )
                }
            } | ConvertTo-Json -Depth 6)
        }
        throw "404: $Url"
    }
    Assert-Throws "Auto-discovered DistributionInfo.json with omitted Sha256 property throws under StrictMode" {
        Resolve-UbuntuWslImage -Config $autoCfg -RepoRoot $mockTestDir
    } 'Could not auto-discover'

    # 4b. Download SHA256 mismatch throws and deletes corrupted file (with gpg absent warning fallback)
    $script:MockHttpHandler = {
        param([string]$Url)
        if ($Url -eq 'https://releases.ubuntu.com/26.04/SHA256SUMS') {
            return "$helloSha *ubuntu-26.04.1-wsl-amd64.wsl`n"
        }
        throw "404: $Url"
    }
    $script:MockDownloadHandler = {
        param([string]$Url, [string]$Dest)
        $null = $Url
        [System.IO.File]::WriteAllBytes($Dest, [System.Text.Encoding]::ASCII.GetBytes('corrupted'))
    }
    Assert-Throws "Auto-discovered download with SHA256 mismatch throws" {
        Resolve-UbuntuWslImage -Config $autoCfg -RepoRoot $mockTestDir
    } 'SHA256 checksum mismatch'
    $expectedCachedFile = Join-Path $cacheRoot 'ubuntu-26.04.1-wsl-amd64.wsl'
    Assert-True "Corrupted file deleted after SHA256 mismatch" (-not (Test-Path -LiteralPath $expectedCachedFile))

    # 4c. Pre-existing tampered cache is deleted & replaced cleanly, and absent gpg emits warning
    [System.IO.File]::WriteAllBytes($expectedCachedFile, [System.Text.Encoding]::ASCII.GetBytes('stale-bad-cache'))
    $script:MockDownloadHandler = {
        param([string]$Url, [string]$Dest)
        $null = $Url
        [System.IO.File]::WriteAllBytes($Dest, $helloBytes)
    }
    $out4c = @(& { Resolve-UbuntuWslImage -Config $autoCfg -RepoRoot $mockTestDir } 3>&1)
    $resolvedPath = [string](@($out4c | Where-Object { $_ -is [string] })[-1])
    $warnsNoGpg = @($out4c | Where-Object { $_ -is [System.Management.Automation.WarningRecord] } | ForEach-Object { $_.Message })
    Assert-True "Valid download after bad cache returns expected cached path" ($resolvedPath -eq $expectedCachedFile)
    Assert-True "Absent gpg emits SHA256SUMS.gpg skipped warning" (($warnsNoGpg -join ' ') -match 'gpg/gpg\.exe is unavailable')
    Assert-True "Bad cached file replacement also emitted mismatch warning" (($warnsNoGpg -join ' ') -match 'Cached file SHA256 mismatch')

    # 4d. Verified cached file skips download
    $script:MockDownloadHandler = {
        param([string]$Url, [string]$Dest)
        throw "Should not re-download verified cached image ($Url -> $Dest)"
    }
    $out4d = @(& { Resolve-UbuntuWslImage -Config $autoCfg -RepoRoot $mockTestDir } 3>&1)
    $cachedResolved = [string](@($out4d | Where-Object { $_ -is [string] })[-1])
    Assert-True "Verified cached image reuses local file without downloading" ($cachedResolved -eq $expectedCachedFile)

    # 4e. Custom image.url without image.sha256 emits clear warning rather than failing or silent skip
    $customCfg = [pscustomobject]@{
        image = [pscustomobject]@{
            release  = '26.04'
            arch     = 'amd64'
            cacheDir = $cacheRoot
            url      = 'https://example.invalid/custom-ubuntu.wsl'
            sha256   = ''
        }
    }
    $script:MockDownloadHandler = {
        param([string]$Url, [string]$Dest)
        $null = $Url
        [System.IO.File]::WriteAllBytes($Dest, $helloBytes)
    }
    $out4e = @(& { Resolve-UbuntuWslImage -Config $customCfg -RepoRoot $mockTestDir } 3>&1)
    $customResolved = [string](@($out4e | Where-Object { $_ -is [string] })[-1])
    $customWarns = @($out4e | Where-Object { $_ -is [System.Management.Automation.WarningRecord] } | ForEach-Object { $_.Message })
    Assert-True "Custom image.url without sha256 downloads file cleanly" ($customResolved -eq (Join-Path $cacheRoot 'custom-ubuntu.wsl'))
    Assert-True "Custom image.url without sha256 emits explicit warning" (($customWarns -join ' ') -match 'has no image\.sha256 pinned')

    # 4f. Test-UbuntuSha256SumsSignature verifies signature & fails closed on bad sig/fpr using mock gpg
    $isWin = ($env:OS -eq 'Windows_NT')
    if ($isWin) {
        $mockGpgPath = Join-Path $mockTestDir 'gpg.cmd'
        $mockGpgBody = @'
@echo off
setlocal enabledelayedexpansion
set "args=%*"
echo !args! | findstr /C:"--list-keys" >nul
if !errorlevel! == 0 (
    if /I "%WSL_BOX_TEST_GPG_MODE%"=="bad_fpr" (
        echo fpr:::::::::0000000000000000000000000000000000000000:
    ) else (
        echo fpr:::::::::843938DF228D22F7B3742BC0D94AA3F0EFE21092:
    )
    exit /b 0
)
echo !args! | findstr /C:"--verify" >nul
if !errorlevel! == 0 (
    echo gpg: Good signature notice on stderr 1>&2
    if /I "%WSL_BOX_TEST_GPG_MODE%"=="bad_sig" (
        echo [GNUPG:] BADSIG D94AA3F0EFE21092 Ubuntu CD Image
        exit /b 1
    )
    echo [GNUPG:] VALIDSIG 843938DF228D22F7B3742BC0D94AA3F0EFE21092 2026-08-27 1787866004 0 4 0 1 10 00 843938DF228D22F7B3742BC0D94AA3F0EFE21092
    exit /b 0
)
exit /b 0
'@
        $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
        [System.IO.File]::WriteAllText($mockGpgPath, $mockGpgBody, $utf8NoBom)
    } else {
        $mockGpgPath = Join-Path $mockTestDir 'gpg'
        $mockGpgBody = @'
#!/usr/bin/env bash
if [[ "$*" == *"--list-keys"* ]]; then
  if [[ "${WSL_BOX_TEST_GPG_MODE:-}" == "bad_fpr" ]]; then
    echo "fpr:::::::::0000000000000000000000000000000000000000:"
  else
    echo "fpr:::::::::843938DF228D22F7B3742BC0D94AA3F0EFE21092:"
  fi
  exit 0
fi
if [[ "$*" == *"--verify"* ]]; then
  echo "gpg: Good signature notice on stderr" >&2
  if [[ "${WSL_BOX_TEST_GPG_MODE:-}" == "bad_sig" ]]; then
    echo "[GNUPG:] BADSIG D94AA3F0EFE21092 Ubuntu CD Image"
    exit 1
  fi
  echo "[GNUPG:] VALIDSIG 843938DF228D22F7B3742BC0D94AA3F0EFE21092 2026-08-27 1787866004 0 4 0 1 10 00 843938DF228D22F7B3742BC0D94AA3F0EFE21092"
  exit 0
fi
exit 0
'@
        $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
        [System.IO.File]::WriteAllText($mockGpgPath, $mockGpgBody, $utf8NoBom)
        & chmod +x $mockGpgPath
    }

    $script:MockGpgPath = $mockGpgPath
    $script:MockDownloadHandler = {
        param([string]$Url, [string]$Dest)
        if ($Url -like '*SHA256SUMS.gpg') {
            [System.IO.File]::WriteAllBytes($Dest, [System.Text.Encoding]::ASCII.GetBytes('sig-bytes'))
            return
        }
        [System.IO.File]::WriteAllBytes($Dest, $helloBytes)
    }

    $env:WSL_BOX_TEST_GPG_MODE = 'ok'
    $sigOk = Test-UbuntuSha256SumsSignature -BaseUrl 'https://releases.ubuntu.com/26.04/' -SumsText "$helloSha *ubuntu-26.04.1-wsl-amd64.wsl`n"
    Assert-True "Test-UbuntuSha256SumsSignature passes on valid VALIDSIG and handles gpg stderr cleanly" ($sigOk -eq $true)

    $env:WSL_BOX_TEST_GPG_MODE = 'bad_sig'
    Assert-Throws "Test-UbuntuSha256SumsSignature throws on invalid GPG signature" {
        Test-UbuntuSha256SumsSignature -BaseUrl 'https://releases.ubuntu.com/26.04/' -SumsText "$helloSha *ubuntu-26.04.1-wsl-amd64.wsl`n"
    } 'Invalid GPG signature'

    $env:WSL_BOX_TEST_GPG_MODE = 'bad_fpr'
    Assert-Throws "Test-UbuntuSha256SumsSignature throws on fingerprint mismatch" {
        Test-UbuntuSha256SumsSignature -BaseUrl 'https://releases.ubuntu.com/26.04/' -SumsText "$helloSha *ubuntu-26.04.1-wsl-amd64.wsl`n"
    } 'fingerprint mismatch'

    # Mirror failover test: invalid signature on releases.ubuntu.com skips mirror 1 and accepts signed mirror 2
    Remove-Item -LiteralPath $expectedCachedFile -Force -ErrorAction SilentlyContinue
    $mirror1Sha = 'b' * 64
    $script:MockHttpHandler = {
        param([string]$Url)
        if ($Url -eq 'https://releases.ubuntu.com/26.04/SHA256SUMS') {
            $env:WSL_BOX_TEST_GPG_MODE = 'bad_sig'
            return "$mirror1Sha *ubuntu-26.04.1-wsl-amd64.wsl`n"
        }
        if ($Url -eq 'https://cdimages.ubuntu.com/releases/26.04/release/SHA256SUMS') {
            $env:WSL_BOX_TEST_GPG_MODE = 'ok'
            return "$helloSha *ubuntu-26.04.2-wsl-amd64.wsl`n"
        }
        throw "404: $Url"
    }
    $failoverResolved = Resolve-UbuntuWslImage -Config $autoCfg -RepoRoot $mockTestDir
    Assert-True "Invalid SHA256SUMS.gpg on mirror 1 fails over to verified mirror 2" ($failoverResolved -eq (Join-Path $cacheRoot 'ubuntu-26.04.2-wsl-amd64.wsl'))
} finally {
    ${function:Invoke-HttpGetText} = $origHttpGetText
    ${function:Invoke-FileDownload} = $origFileDownload
    ${function:Get-GpgExecutable} = $origGetGpg
    $env:WSL_BOX_TEST_GPG_MODE = $prevGpgMode
    if (Test-Path -LiteralPath $mockTestDir) {
        Remove-Item -LiteralPath $mockTestDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}

Write-Host ""
Write-Host "Results: $($script:Passed) passed, $($script:Failed) failed"
if ($script:Failed -gt 0) {
    exit 1
}
