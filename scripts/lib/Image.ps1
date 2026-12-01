#Requires -Version 5.1
Set-StrictMode -Version Latest

function Enable-ModernTls {
    try {
        [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
    } catch {
        Write-Verbose "TLS 1.2 configuration skipped: $($_.Exception.Message)"
    }
    try {
        # TLS 1.3 enum value (12288) on newer .NET runtimes
        [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor 12288
    } catch {
        Write-Verbose "TLS 1.3 configuration skipped: $($_.Exception.Message)"
    }
}

function Invoke-HttpGetText {
    param([Parameter(Mandatory)][string]$Url)
    Enable-ModernTls
    $wc = New-Object System.Net.WebClient
    $wc.Encoding = [System.Text.Encoding]::UTF8
    $wc.Headers.Add('User-Agent', 'wsl-agent-sandbox/1.0')
    try {
        return $wc.DownloadString($Url)
    } finally {
        $wc.Dispose()
    }
}

function Get-FileSha256Hex {
    param([Parameter(Mandatory)][string]$Path)
    $sha = [System.Security.Cryptography.SHA256]::Create()
    $stream = [System.IO.File]::OpenRead($Path)
    try {
        $hashBytes = $sha.ComputeHash($stream)
        return ([BitConverter]::ToString($hashBytes) -replace '-', '').ToLowerInvariant()
    } finally {
        $stream.Dispose()
        $sha.Dispose()
    }
}

function Invoke-FileDownload {
    param(
        [Parameter(Mandatory)][string]$Url,
        [Parameter(Mandatory)][string]$DestinationPath
    )
    $curlCmd = Get-Command curl.exe -ErrorAction SilentlyContinue
    if ($curlCmd) {
        & curl.exe -fSL --retry 3 --retry-delay 2 -o $DestinationPath $Url
        if ($LASTEXITCODE -ne 0) {
            throw "curl.exe failed downloading $Url (exit code $LASTEXITCODE)"
        }
        return
    }
    Enable-ModernTls
    $wc = New-Object System.Net.WebClient
    $wc.Headers.Add('User-Agent', 'wsl-agent-sandbox/1.0')
    try {
        $wc.DownloadFile($Url, $DestinationPath)
    } finally {
        $wc.Dispose()
    }
}

function Get-GpgExecutable {
    foreach ($candidate in @('gpg.exe', 'gpg')) {
        $cmd = Get-Command $candidate -ErrorAction SilentlyContinue
        if ($cmd) {
            return $cmd.Source
        }
    }
    return $null
}

function Test-UbuntuSha256SumsSignature {
    param(
        [Parameter(Mandatory)][string]$BaseUrl,
        [Parameter(Mandatory)][string]$SumsText
    )

    $gpgPath = Get-GpgExecutable
    if ([string]::IsNullOrWhiteSpace($gpgPath)) {
        Write-Warning "[image] gpg/gpg.exe is unavailable; skipping SHA256SUMS.gpg signature check for ${BaseUrl}SHA256SUMS (relying on HTTPS/TLS transport only)."
        return $true
    }

    # Official Ubuntu CD Image Automatic Signing Key (2012) <cdimage@ubuntu.com>
    $expectedFpr = '843938DF228D22F7B3742BC0D94AA3F0EFE21092'
    $ubuntuCdImageKey = @'
-----BEGIN PGP PUBLIC KEY BLOCK-----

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
'@
    $tempDir = Join-Path ([System.IO.Path]::GetTempPath()) ("wsl-box-gpg-" + [Guid]::NewGuid().ToString('N').Substring(0, 8))
    New-Item -ItemType Directory -Path $tempDir -Force | Out-Null
    try {
        $gnupgHome = Join-Path $tempDir 'gnupg'
        New-Item -ItemType Directory -Path $gnupgHome -Force | Out-Null
        $keyPath = Join-Path $tempDir 'ubuntu-cdimage.asc'
        $sumsPath = Join-Path $tempDir 'SHA256SUMS'
        $sigPath = Join-Path $tempDir 'SHA256SUMS.gpg'

        $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
        [System.IO.File]::WriteAllText($keyPath, $ubuntuCdImageKey, $utf8NoBom)
        [System.IO.File]::WriteAllText($sumsPath, $SumsText, $utf8NoBom)

        Invoke-FileDownload -Url "${BaseUrl}SHA256SUMS.gpg" -DestinationPath $sigPath

        $prevEap = $ErrorActionPreference
        $ErrorActionPreference = 'Continue'
        try {
            & $gpgPath --homedir $gnupgHome --batch --quiet --import $keyPath 2>&1 | Out-Null
            if ($LASTEXITCODE -ne 0) {
                throw "gpg failed to import pinned Ubuntu CD Image signing key (exit code $LASTEXITCODE)"
            }

            $listOutput = & $gpgPath --homedir $gnupgHome --batch --list-keys --with-colons 2>&1
            if ($LASTEXITCODE -ne 0) {
                throw "gpg failed listing imported keys (exit code $LASTEXITCODE)"
            }
            $fprs = @($listOutput | ForEach-Object {
                if ("$_" -match '^fpr:+([0-9A-Fa-f]{40}):') { $Matches[1].ToUpperInvariant() }
            })
            if ($fprs -notcontains $expectedFpr) {
                throw "Pinned Ubuntu CD Image signing key fingerprint mismatch (expected $expectedFpr)"
            }

            $verifyOutput = & $gpgPath --homedir $gnupgHome --batch --status-fd 1 --verify $sigPath $sumsPath 2>&1
            $verifyLines = @($verifyOutput | ForEach-Object { "$_" })
            if ($LASTEXITCODE -ne 0 -or -not ($verifyLines -match "VALIDSIG\s+$expectedFpr\b")) {
                throw "Invalid GPG signature for ${BaseUrl}SHA256SUMS"
            }
        } finally {
            $ErrorActionPreference = $prevEap
        }
        Write-Host "[image] Verified ${BaseUrl}SHA256SUMS PGP signature ($expectedFpr)"
        return $true
    } finally {
        if (Test-Path -LiteralPath $tempDir) {
            Remove-Item -LiteralPath $tempDir -Recurse -Force -ErrorAction SilentlyContinue
        }
    }
}

function Resolve-UbuntuWslImage {
    param(
        [Parameter(Mandatory)]$Config,
        [Parameter(Mandatory)][string]$RepoRoot
    )

    $cacheDir = Expand-BoxPath -RawPath $Config.image.cacheDir -BaseDir $RepoRoot
    if (-not (Test-Path -LiteralPath $cacheDir)) {
        New-Item -ItemType Directory -Path $cacheDir -Force | Out-Null
    }

    $release = $Config.image.release
    $arch = $Config.image.arch
    $downloadUrl = $Config.image.url
    $expectedSha = $Config.image.sha256
    $isAutoDiscovered = [string]::IsNullOrWhiteSpace($downloadUrl)

    if ($isAutoDiscovered) {
        Write-Host "[image] Discovering official Ubuntu $release LTS ($arch) WSL image..."
        $errors = New-Object System.Collections.Generic.List[string]
        $found = $false

        # 1. Try Canonical SHA256SUMS first (gets newest point release e.g. 26.04.1)
        $baseUrls = @(
            "https://releases.ubuntu.com/$release/",
            "https://cdimages.ubuntu.com/releases/$release/release/",
            "https://cdimage.ubuntu.com/releases/$release/release/"
        )
        $pattern = "^([0-9a-fA-F]{64})\s+\*?(ubuntu-$([regex]::Escape($release))[0-9.]*-wsl-$([regex]::Escape($arch))\.(?:wsl|rootfs\.tar\.gz))$"

        foreach ($base in $baseUrls) {
            try {
                $sumsUrl = "${base}SHA256SUMS"
                $sumsText = Invoke-HttpGetText -Url $sumsUrl
                $null = Test-UbuntuSha256SumsSignature -BaseUrl $base -SumsText $sumsText
                $lines = $sumsText -split "`r?`n"
                foreach ($line in $lines) {
                    if ($line.Trim() -match $pattern) {
                        $expectedSha = $Matches[1].ToLowerInvariant()
                        $fileName = $Matches[2]
                        $downloadUrl = "${base}${fileName}"
                        $found = $true
                        Write-Host "[image] Discovered via Canonical SHA256SUMS: $downloadUrl"
                        break
                    }
                }
                if ($found) { break }
                $errors.Add("${sumsUrl}: no matching ubuntu-${release}*-wsl-${arch}.wsl entry")
            } catch {
                $errors.Add("${base}SHA256SUMS: $($_.Exception.Message)")
            }
        }

        # 2. Fallback to Microsoft's official WSL DistributionInfo.json manifest
        if (-not $found) {
            $manifestUrl = "https://raw.githubusercontent.com/microsoft/WSL/master/distributions/DistributionInfo.json"
            try {
                $manifestJson = Invoke-HttpGetText -Url $manifestUrl | ConvertFrom-Json
                $targetName = "Ubuntu-$release"
                foreach ($entry in @($manifestJson.ModernDistributions.Ubuntu)) {
                    if ($entry.Name -eq $targetName) {
                        $urlObj = if ($arch -eq 'arm64') { $entry.Arm64Url } else { $entry.Amd64Url }
                        $hasUrl = $urlObj -and ($urlObj.PSObject.Properties['Url']) -and -not [string]::IsNullOrWhiteSpace([string]$urlObj.Url)
                        if ($hasUrl) {
                            $entrySha = if ($urlObj.PSObject.Properties['Sha256']) { [string]$urlObj.Sha256 } else { '' }
                            if ([string]::IsNullOrWhiteSpace($entrySha)) {
                                $errors.Add("${manifestUrl}: entry '$targetName' ($arch) missing required Sha256")
                                continue
                            }
                            $downloadUrl = [string]$urlObj.Url
                            $expectedSha = $entrySha.Trim().ToLowerInvariant()
                            $found = $true
                            Write-Host "[image] Discovered via Microsoft WSL manifest: $downloadUrl"
                            break
                        }
                    }
                }
            } catch {
                $errors.Add("${manifestUrl}: $($_.Exception.Message)")
            }
        }

        if (-not $found) {
            $detail = ($errors -join "; ")
            throw "Could not auto-discover Ubuntu $release ($arch) WSL image ($detail). Set image.url (and optionally image.sha256) in box.json."
        }
        if ([string]::IsNullOrWhiteSpace($expectedSha)) {
            throw "Refusing to use auto-discovered Ubuntu $release ($arch) image without a verified SHA256 digest."
        }
    } elseif ([string]::IsNullOrWhiteSpace($expectedSha)) {
        Write-Warning "[image] Custom image.url '$downloadUrl' has no image.sha256 pinned; SHA256 verification will be skipped."
    }

    $uri = [Uri]$downloadUrl
    $leafName = [System.IO.Path]::GetFileName($uri.AbsolutePath)
    if ([string]::IsNullOrWhiteSpace($leafName)) {
        $leafName = "ubuntu-${release}-wsl-${arch}.wsl"
    }
    $localPath = Join-Path $cacheDir $leafName

    if (Test-Path -LiteralPath $localPath -PathType Leaf) {
        if (-not [string]::IsNullOrWhiteSpace($expectedSha)) {
            $actual = Get-FileSha256Hex -Path $localPath
            if ($actual -eq $expectedSha.ToLowerInvariant()) {
                Write-Host "[image] Using verified cached image: $localPath"
                return $localPath
            }
            Write-Warning "[image] Cached file SHA256 mismatch (expected $expectedSha, got $actual). Re-downloading..."
            Remove-Item -LiteralPath $localPath -Force
        } else {
            Write-Host "[image] Using cached image (no SHA256 pinned): $localPath"
            return $localPath
        }
    }

    Write-Host "[image] Downloading $downloadUrl -> $localPath ..."
    Invoke-FileDownload -Url $downloadUrl -DestinationPath $localPath

    if (-not [string]::IsNullOrWhiteSpace($expectedSha)) {
        Write-Host "[image] Verifying SHA256 checksum..."
        $actual = Get-FileSha256Hex -Path $localPath
        if ($actual -ne $expectedSha.ToLowerInvariant()) {
            Remove-Item -LiteralPath $localPath -Force -ErrorAction SilentlyContinue
            throw "SHA256 checksum mismatch for $downloadUrl! Expected: $expectedSha, Actual: $actual"
        }
        Write-Host "[image] SHA256 verified: $actual"
    }

    return $localPath
}
