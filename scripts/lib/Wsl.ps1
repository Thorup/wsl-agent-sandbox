#Requires -Version 5.1
Set-StrictMode -Version Latest

function Get-WslDistroList {
    $prevEnc = [Console]::OutputEncoding
    try {
        # wsl.exe emits UTF-16LE when stdout is redirected
        [Console]::OutputEncoding = [System.Text.Encoding]::Unicode
        $raw = & wsl.exe --list --quiet 2>&1
    } finally {
        [Console]::OutputEncoding = $prevEnc
    }
    $names = @()
    foreach ($line in @($raw)) {
        $clean = ("$line" -replace "`0", '').Trim()
        if (-not [string]::IsNullOrWhiteSpace($clean)) {
            $names += $clean
        }
    }
    return $names
}

function Test-WslDistroExists {
    param([Parameter(Mandatory)][string]$DistroName)
    $list = Get-WslDistroList
    return ($list -contains $DistroName)
}

function Read-WslDistroPolicyJson {
    param([Parameter(Mandatory)][string]$DistroName)
    $prevEap = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $raw = & wsl.exe -d $DistroName -u root -- sh -c 'cat /etc/wsl-agent-sandbox/policy.json 2>/dev/null' 2>$null
        if ($LASTEXITCODE -ne 0) {
            return $null
        }
        return ($raw | Out-String).Trim()
    } finally {
        $ErrorActionPreference = $prevEap
    }
}

function Assert-NoCrossDistroCollision {
    param([Parameter(Mandatory)]$Config)
    $selfDistro = [string]$Config.distroName
    $selfUid = [int]$Config.agentUser.uid
    $selfPorts = Get-DeterministicProxyPorts -Uid $selfUid
    $selfPortSet = @($selfPorts.EgressPort, $selfPorts.CredentialPort)

    foreach ($d in @(Get-WslDistroList)) {
        if ([string]::IsNullOrWhiteSpace($d) -or $d -eq $selfDistro -or $d -like 'docker-desktop*') {
            continue
        }
        $rawPolicy = Read-WslDistroPolicyJson -DistroName $d
        if ([string]::IsNullOrWhiteSpace($rawPolicy)) {
            continue
        }
        $otherPolicy = $null
        try {
            $otherPolicy = $rawPolicy | ConvertFrom-Json
        } catch {
            continue
        }
        $otherAgentUser = $null
        $otherUidVal = $null
        if (-not (Read-BoxObjectProperty -Object $otherPolicy -Name 'agentUser' -Value ([ref]$otherAgentUser)) -or $null -eq $otherAgentUser -or
            -not (Read-BoxObjectProperty -Object $otherAgentUser -Name 'uid' -Value ([ref]$otherUidVal)) -or $null -eq $otherUidVal) {
            continue
        }
        $otherUid = [int]$otherUidVal
        if ($otherUid -eq $selfUid) {
            throw "Cross-distro collision detected: WSL distro '$d' already uses agentUser.uid=$otherUid (ports $($selfPorts.EgressPort)/$($selfPorts.CredentialPort)). Use '-Profile <name>' or assign a distinct agentUser.uid (23000..27948) in box.local.json."
        }
        try {
            $otherPorts = Get-DeterministicProxyPorts -Uid $otherUid
        } catch {
            continue
        }
        if ($otherPorts.EgressPort -in $selfPortSet -or $otherPorts.CredentialPort -in $selfPortSet) {
            throw "Cross-distro proxy port collision detected: WSL distro '$d' (agentUser.uid=$otherUid) uses ports $($otherPorts.EgressPort)/$($otherPorts.CredentialPort), overlapping '$selfDistro' (uid=$selfUid, ports $($selfPorts.EgressPort)/$($selfPorts.CredentialPort)). Use '-Profile <name>' or pick a distinct agentUser.uid in box.local.json."
        }
    }
}

function Invoke-WslRootBash {
    param(
        [Parameter(Mandatory)][string]$DistroName,
        [Parameter(Mandatory)][string]$Script,
        [switch]$PassThru
    )
    $lfScript = ($Script -replace "`r`n", "`n") -replace "`r", "`n"
    $b64 = [Convert]::ToBase64String([System.Text.Encoding]::UTF8.GetBytes($lfScript))
    $cmd = "echo '$b64' | base64 -d | bash -s"
    if ($PassThru) {
        $out = & wsl.exe -d $DistroName -u root -- sh -c $cmd
        if ($LASTEXITCODE -ne 0) {
            throw "WSL root bash command failed with exit code $LASTEXITCODE."
        }
        return $out
    } else {
        & wsl.exe -d $DistroName -u root -- sh -c $cmd
        if ($LASTEXITCODE -ne 0) {
            throw "WSL root bash command failed with exit code $LASTEXITCODE."
        }
    }
}

function ConvertTo-WindowsCliArg {
    param([Parameter(Mandatory)][AllowEmptyString()][string]$Value)
    if ($Value.Length -eq 0) {
        return '""'
    }
    if ($Value -notmatch '[\s"]') {
        return $Value
    }
    $escaped = [regex]::Replace($Value, '(\\*)"', '$1$1\"')
    $escaped = [regex]::Replace($escaped, '(\\+)$', '$1$1')
    return '"' + $escaped + '"'
}

function Format-WslShCommandArguments {
    param(
        [Parameter(Mandatory)][string]$DistroName,
        [Parameter(Mandatory)][string]$Script,
        [string]$User = '',
        [string[]]$ArgumentList = @()
    )
    $lfScript = ($Script -replace "`r`n", "`n") -replace "`r", "`n"
    $parts = New-Object System.Collections.Generic.List[string]
    $parts.Add('-d')
    $parts.Add((ConvertTo-WindowsCliArg -Value $DistroName))
    if (-not [string]::IsNullOrWhiteSpace($User)) {
        $parts.Add('-u')
        $parts.Add((ConvertTo-WindowsCliArg -Value $User))
    }
    $parts.Add('--exec')
    $parts.Add('sh')
    $parts.Add('-c')
    $parts.Add((ConvertTo-WindowsCliArg -Value $lfScript))
    if ($ArgumentList.Count -gt 0) {
        $parts.Add('_')
        foreach ($arg in $ArgumentList) {
            $parts.Add((ConvertTo-WindowsCliArg -Value ([string]$arg)))
        }
    }
    return ($parts -join ' ')
}

function Invoke-WslShCommand {
    <#
    .SYNOPSIS
        Executes a POSIX sh -c script inside a WSL distro via ProcessStartInfo and
        ConvertTo-WindowsCliArg so embedded double quotes and backslashes are never
        stripped by PowerShell 5.1 or PowerShell 7 Windows-mode native argument passing.
    #>
    param(
        [Parameter(Mandatory)][string]$DistroName,
        [Parameter(Mandatory)][string]$Script,
        [string]$User = '',
        [string[]]$ArgumentList = @(),
        [string]$WslExePath = 'wsl.exe'
    )
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $WslExePath
    $psi.Arguments = Format-WslShCommandArguments -DistroName $DistroName -Script $Script -User $User -ArgumentList $ArgumentList
    $psi.UseShellExecute = $false
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true

    $proc = [System.Diagnostics.Process]::Start($psi)
    try {
        $stdoutTask = $proc.StandardOutput.ReadToEndAsync()
        $stderrTask = $proc.StandardError.ReadToEndAsync()
        $proc.WaitForExit()
        $stdout = $stdoutTask.GetAwaiter().GetResult()
        $stderr = $stderrTask.GetAwaiter().GetResult()
        return [pscustomobject]@{
            ExitCode = $proc.ExitCode
            StdOut   = $stdout
            StdErr   = $stderr
        }
    } finally {
        $proc.Dispose()
    }
}

function Copy-BytesToWsl {
    param(
        [Parameter(Mandatory)][string]$DistroName,
        [Parameter(Mandatory)][byte[]]$Bytes,
        [Parameter(Mandatory)][string]$RemotePath,
        [string]$Mode = '0644'
    )
    $remoteDir = ($RemotePath -replace '/[^/]+$', '')
    if ([string]::IsNullOrEmpty($remoteDir)) { $remoteDir = '/' }

    $shCmd = 'set -e; mkdir -p "$1"; tmp="$2.tmp.$$"; trap ''rm -f "$tmp"'' EXIT; cat > "$tmp" && chown root:root "$tmp" && chmod "$3" "$tmp" && mv -f "$tmp" "$2"'
    $argDistro = ConvertTo-WindowsCliArg -Value $DistroName
    $argShCmd = ConvertTo-WindowsCliArg -Value $shCmd
    $argDir = ConvertTo-WindowsCliArg -Value $remoteDir
    $argRemote = ConvertTo-WindowsCliArg -Value $RemotePath
    $argMode = ConvertTo-WindowsCliArg -Value $Mode

    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = 'wsl.exe'
    $psi.Arguments = "-d $argDistro -u root --exec sh -c $argShCmd _ $argDir $argRemote $argMode"
    $psi.UseShellExecute = $false
    $psi.RedirectStandardInput = $true
    $psi.RedirectStandardError = $true
    $psi.RedirectStandardOutput = $true

    $proc = [System.Diagnostics.Process]::Start($psi)
    try {
        $stdoutTask = $proc.StandardOutput.ReadToEndAsync()
        $stderrTask = $proc.StandardError.ReadToEndAsync()
        if ($Bytes.Length -gt 0) {
            $proc.StandardInput.BaseStream.Write($Bytes, 0, $Bytes.Length)
            $proc.StandardInput.BaseStream.Flush()
        }
        $proc.StandardInput.Close()
        $proc.WaitForExit()
        [void]$stdoutTask.GetAwaiter().GetResult()
        $stderr = $stderrTask.GetAwaiter().GetResult()
        if ($proc.ExitCode -ne 0) {
            throw "Failed writing -> '${DistroName}:${RemotePath}' (exit $($proc.ExitCode)): $stderr"
        }
    } finally {
        $proc.Dispose()
    }
}

function Copy-FileToWsl {
    param(
        [Parameter(Mandatory)][string]$DistroName,
        [Parameter(Mandatory)][string]$LocalPath,
        [Parameter(Mandatory)][string]$RemotePath,
        [string]$Mode = '0644',
        [switch]$NormalizeLF
    )
    if (-not (Test-Path -LiteralPath $LocalPath -PathType Leaf)) {
        throw "Local file not found: $LocalPath"
    }
    if ($NormalizeLF) {
        $text = Get-Content -LiteralPath $LocalPath -Raw -Encoding UTF8
        $text = ($text -replace "`r`n", "`n") -replace "`r", "`n"
        $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
        $bytes = $utf8NoBom.GetBytes($text)
    } else {
        $bytes = [System.IO.File]::ReadAllBytes($LocalPath)
    }

    Copy-BytesToWsl -DistroName $DistroName -Bytes $bytes -RemotePath $RemotePath -Mode $Mode
}

function Copy-TextToWsl {
    param(
        [Parameter(Mandatory)][string]$DistroName,
        [Parameter(Mandatory)][string]$Content,
        [Parameter(Mandatory)][string]$RemotePath,
        [string]$Mode = '0600'
    )
    $lf = ($Content -replace "`r`n", "`n") -replace "`r", "`n"
    $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
    $bytes = $utf8NoBom.GetBytes($lf)

    Copy-BytesToWsl -DistroName $DistroName -Bytes $bytes -RemotePath $RemotePath -Mode $Mode
}

function Wait-WslSystemdReady {
    param(
        [Parameter(Mandatory)][string]$DistroName,
        [int]$TimeoutSeconds = 45,
        [switch]$SkipHardeningCheck
    )
    $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
    while ((Get-Date) -lt $deadline) {
        $state = (& wsl.exe -d $DistroName -u root -- sh -c "systemctl is-system-running 2>/dev/null || true" | Out-String).Trim()
        if ($state -eq 'running' -or $state -eq 'degraded') {
            if ($SkipHardeningCheck) {
                return $true
            }
            $harden = (& wsl.exe -d $DistroName -u root -- sh -c "systemctl is-active box-hardening.service 2>/dev/null || true" | Out-String).Trim()
            if ($harden -eq 'active') {
                return $true
            }
        }
        Start-Sleep -Seconds 1
    }
    return $false
}

function Invoke-BoundedDockerCli {
    param(
        [Parameter(Mandatory)][string]$DockerExePath,
        [Parameter(Mandatory)][string]$Arguments,
        [int]$TimeoutMs = 15000
    )
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $DockerExePath
    $psi.Arguments = $Arguments
    $psi.UseShellExecute = $false
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $proc = [System.Diagnostics.Process]::Start($psi)
    try {
        $stdoutTask = $proc.StandardOutput.ReadToEndAsync()
        $stderrTask = $proc.StandardError.ReadToEndAsync()
        if (-not $proc.WaitForExit($TimeoutMs)) {
            try { $proc.Kill() } catch { Write-Verbose "Ignoring timeout kill error: $($_.Exception.Message)" }
            return $false
        }
        [void]$stdoutTask.GetAwaiter().GetResult()
        [void]$stderrTask.GetAwaiter().GetResult()
        return ($proc.ExitCode -eq 0)
    } finally {
        $proc.Dispose()
    }
}

function Sync-DockerDesktopSocketBridge {
    <#
    .SYNOPSIS
        Bridges Docker Desktop's Linux Engine socket (/tmp/docker-desktop-root/run/docker.sock)
        into the root-only 0700 shared path /mnt/host/wsl/box-binds/dd-upstream.sock so
        docker-policy-proxy inside wsl-agent-sandbox can connect without enabling Docker Desktop
        WSL Integration on the agent distro.
    #>
    if (-not (Test-WslDistroExists -DistroName 'docker-desktop')) {
        return $false
    }

    # Check if Docker Desktop engine is running on Windows (named pipe exists)
    $pipes = @(Get-ChildItem '\\.\pipe\' -ErrorAction SilentlyContinue | Where-Object { $_.Name -eq 'docker_engine' })
    if ($pipes.Count -eq 0) {
        return $false
    }

    # Verify socket exists inside docker-desktop; if Docker Desktop is paused in Resource Saver
    # mode, wake the Linux engine cleanly using a bounded internal network create/rm call.
    $hasSock = (& wsl.exe -d docker-desktop -- sh -c '[ -S /tmp/docker-desktop-root/run/docker.sock ] && echo YES || echo NO' 2>$null | Out-String).Trim()
    if ($hasSock -ne 'YES') {
        $dockerExe = Get-Command docker.exe -ErrorAction SilentlyContinue
        if ($dockerExe) {
            Write-Host "[docker-bridge] Waking Docker Desktop Linux engine from Resource Saver mode..."
            Write-Host "[docker-bridge] Tip: Disable Docker Desktop -> Settings -> Resources -> Resource Saver to prevent idle bridge disconnects."
            try {
                [void](Invoke-BoundedDockerCli -DockerExePath $dockerExe.Source -Arguments 'network create --internal __wsl_agent_sandbox_wake' -TimeoutMs 15000)
            } finally {
                [void](Invoke-BoundedDockerCli -DockerExePath $dockerExe.Source -Arguments 'network rm __wsl_agent_sandbox_wake' -TimeoutMs 15000)
            }
            Start-Sleep -Seconds 1
        }
        $hasSock = (& wsl.exe -d docker-desktop -- sh -c '[ -S /tmp/docker-desktop-root/run/docker.sock ] && echo YES || echo NO' 2>$null | Out-String).Trim()
        if ($hasSock -ne 'YES') {
            return $false
        }
    }

    # Skip remount when dd-upstream.sock is already a single mount pointing at the live socket inode;
    # otherwise unwind any stacked/stale mounts with bounded umount -l before re-binding.
    $bindCmd = 'src=/tmp/docker-desktop-root/run/docker.sock; dst=/mnt/host/wsl/box-binds/dd-upstream.sock; mkdir -p /mnt/host/wsl/box-binds && chmod 0700 /mnt/host/wsl/box-binds; cnt=$(grep -c " $dst " /proc/self/mountinfo 2>/dev/null || true); src_id=$(stat -c "%d:%i" "$src" 2>/dev/null || true); dst_id=$(stat -c "%d:%i" "$dst" 2>/dev/null || true); if [ "$cnt" = "1" ] && [ -S "$dst" ] && [ -n "$src_id" ] && [ "$src_id" = "$dst_id" ]; then exit 0; fi; i=0; while grep -q " $dst " /proc/self/mountinfo 2>/dev/null && [ "$i" -lt 16 ]; do umount -l "$dst" 2>/dev/null || umount "$dst" 2>/dev/null || break; i=$((i + 1)); done; rm -f "$dst" 2>/dev/null || true; [ -e "$dst" ] || touch "$dst"; chmod 0600 "$dst" && mount --bind "$src" "$dst"'
    $bindRes = Invoke-WslShCommand -DistroName 'docker-desktop' -Script $bindCmd
    if ($bindRes.ExitCode -ne 0 -and -not [string]::IsNullOrWhiteSpace($bindRes.StdErr)) {
        Write-Warning "[docker-bridge] $($bindRes.StdErr.Trim())"
    }
    return ($bindRes.ExitCode -eq 0)
}

function Test-DockerDesktopDistroIntegrated {
    param(
        [Parameter(Mandatory)][string]$DistroName,
        [string[]]$SettingsPaths = @()
    )
    if ($SettingsPaths.Count -eq 0) {
        if ([string]::IsNullOrWhiteSpace($env:APPDATA)) {
            return $false
        }
        $SettingsPaths = @(
            (Join-Path $env:APPDATA 'Docker\settings-store.json'),
            (Join-Path $env:APPDATA 'Docker\settings.json')
        )
    }
    foreach ($p in $SettingsPaths) {
        if ([string]::IsNullOrWhiteSpace($p) -or -not (Test-Path -LiteralPath $p -PathType Leaf)) {
            continue
        }
        try {
            $raw = Get-Content -LiteralPath $p -Raw -Encoding UTF8 -ErrorAction Stop
            if ([string]::IsNullOrWhiteSpace($raw)) { continue }
            $obj = $raw | ConvertFrom-Json -ErrorAction Stop
            if ($null -ne $obj -and $obj.PSObject.Properties['integratedWslDistros'] -and $null -ne $obj.integratedWslDistros) {
                foreach ($entry in @($obj.integratedWslDistros)) {
                    if ($entry -is [string] -and $entry.Equals($DistroName, [System.StringComparison]::OrdinalIgnoreCase)) {
                        return $true
                    }
                }
            }
        } catch {
            Write-Verbose "Ignoring unreadable/malformed Docker Desktop settings '$p': $($_.Exception.Message)"
        }
    }
    return $false
}

function Test-DockerDesktopResourceSaverEnabled {
    <#
    .SYNOPSIS
        Returns $true when Docker Desktop settings exist and Resource Saver has not been
        explicitly disabled (Docker Desktop enables Resource Saver by default, which tears
        down the dd-upstream.sock bind mount after idle periods with zero running containers).
    #>
    param(
        [string[]]$SettingsPaths = @()
    )
    if ($SettingsPaths.Count -eq 0) {
        if ([string]::IsNullOrWhiteSpace($env:APPDATA)) {
            return $false
        }
        $SettingsPaths = @(
            (Join-Path $env:APPDATA 'Docker\settings-store.json'),
            (Join-Path $env:APPDATA 'Docker\settings.json')
        )
    }
    $foundParsedSettings = $false
    foreach ($p in $SettingsPaths) {
        if ([string]::IsNullOrWhiteSpace($p) -or -not (Test-Path -LiteralPath $p -PathType Leaf)) {
            continue
        }
        try {
            $raw = Get-Content -LiteralPath $p -Raw -Encoding UTF8 -ErrorAction Stop
            if ([string]::IsNullOrWhiteSpace($raw)) { continue }
            $obj = $raw | ConvertFrom-Json -ErrorAction Stop
            if ($null -eq $obj) { continue }
            $foundParsedSettings = $true

            foreach ($prop in $obj.PSObject.Properties) {
                $name = [string]$prop.Name
                $val = $prop.Value
                if ($name.Equals('UseResourceSaver', [System.StringComparison]::OrdinalIgnoreCase)) {
                    if ($val -is [bool]) {
                        return $val
                    }
                } elseif (
                    $name.Equals('AutoPauseTimedActivitySeconds', [System.StringComparison]::OrdinalIgnoreCase) -or
                    $name.Equals('AutoPauseTimeoutSeconds', [System.StringComparison]::OrdinalIgnoreCase)
                ) {
                    $secs = 0
                    if ([int]::TryParse([string]$val, [ref]$secs) -and $secs -le 0) {
                        return $false
                    }
                }
            }
        } catch {
            Write-Verbose "Ignoring unreadable/malformed Docker Desktop settings '$p': $($_.Exception.Message)"
        }
    }
    return $foundParsedSettings
}

function Get-GlobalWslConfigWarnings {
    param([string]$WslConfigPath = '')
    $warnings = @()
    $wslCfg = if ([string]::IsNullOrWhiteSpace($WslConfigPath)) {
        Join-Path $env:USERPROFILE '.wslconfig'
    } else {
        $WslConfigPath
    }
    if (Test-Path -LiteralPath $wslCfg -PathType Leaf) {
        $content = Get-Content -LiteralPath $wslCfg -Raw -ErrorAction SilentlyContinue
        if ($content -match '(?im)^\s*networkingMode\s*=\s*mirrored\b' -and $content -match '(?im)^\s*dnsTunneling\s*=\s*false\b') {
            $warnings += "Global '$wslCfg' sets networkingMode=mirrored with dnsTunneling=false. Multi-VPN setups work best with dnsTunneling=true; if you intentionally keep dnsTunneling=false, run '.\box.ps1 apply' so /etc/resolv.conf preserves live non-tunneling nameservers."
        }
        if ($content -match '(?im)^\s*localhostForwarding\s*=\s*false\b') {
            $warnings += "Global '$wslCfg' sets localhostForwarding=false. Browsing WSL localhost websites from Windows requires localhostForwarding=true."
        }
    }
    return $warnings
}

function Sync-HostIpsIfChanged {
    param([Parameter(Mandatory)]$Config)
    $distro = $Config.distroName
    if (-not (Test-WslDistroExists -DistroName $distro)) {
        return
    }
    $desired = ((Get-WindowsHostIPs) -join "`n") + "`n"
    $current = (& wsl.exe -d $distro -u root -- sh -c "cat /etc/wsl-agent-sandbox/host_ips.txt 2>/dev/null || true" | Out-String)
    $currentNorm = (($current -replace "`r`n", "`n") -replace "`r", "`n").TrimEnd("`n")
    $desiredNorm = $desired.TrimEnd("`n")
    if ($currentNorm -ne $desiredNorm) {
        Write-Host "[sync] Windows host IPs changed; refreshing host_ips.txt and reloading box-hardening.sh..."
        Copy-TextToWsl -DistroName $distro -Content $desired -RemotePath '/etc/wsl-agent-sandbox/host_ips.txt' -Mode '0600'
        Invoke-WslRootBash -DistroName $distro -Script 'if grep -q -- "--firewall-only" /usr/local/sbin/box-hardening.sh 2>/dev/null; then /usr/local/sbin/box-hardening.sh --firewall-only; else /usr/local/sbin/box-hardening.sh; fi && if grep -q -- "--render-env-only" /usr/local/sbin/box-apply-policy.sh 2>/dev/null; then /usr/local/sbin/box-apply-policy.sh --render-env-only; fi'
    }
}

function Get-DockerPolicyProxySourceHash {
    <#
    .SYNOPSIS
        Computes a deterministic lowercase SHA-256 hex digest of all docker-policy-proxy
        source files (go.mod, go.sum, *.go) using sorted filenames and LF-normalized UTF-8 bytes.
    #>
    param(
        [Parameter(Mandatory)][string]$AppRoot
    )
    $proxyDir = Join-Path $AppRoot 'docker-policy-proxy'
    if (-not (Test-Path -LiteralPath $proxyDir -PathType Container)) {
        throw "docker-policy-proxy directory not found: '$proxyDir'"
    }
    $files = [System.IO.FileInfo[]]@(Get-ChildItem -LiteralPath $proxyDir -File | Where-Object {
        $_.Name -eq 'go.mod' -or $_.Name -eq 'go.sum' -or $_.Extension -eq '.go'
    })
    [System.Array]::Sort($files, [System.Comparison[System.IO.FileInfo]]{
        param($a, $b)
        [string]::CompareOrdinal($a.Name, $b.Name)
    })
    if ($files.Count -eq 0) {
        throw "No docker-policy-proxy source files found in '$proxyDir'"
    }

    $sha = [System.Security.Cryptography.SHA256]::Create()
    try {
        $utf8 = New-Object System.Text.UTF8Encoding($false)
        $ms = New-Object System.IO.MemoryStream
        try {
            foreach ($f in $files) {
                $header = $utf8.GetBytes("FILE:$($f.Name)`n")
                $ms.Write($header, 0, $header.Length)
                $text = [System.IO.File]::ReadAllText($f.FullName, $utf8)
                $lfText = ($text -replace "`r`n", "`n") -replace "`r", "`n"
                $contentBytes = $utf8.GetBytes($lfText)
                $ms.Write($contentBytes, 0, $contentBytes.Length)
                $sep = $utf8.GetBytes("`n")
                $ms.Write($sep, 0, $sep.Length)
            }
            $ms.Position = 0
            $hashBytes = $sha.ComputeHash($ms)
            return ([BitConverter]::ToString($hashBytes) -replace '-', '').ToLowerInvariant()
        } finally {
            $ms.Dispose()
        }
    } finally {
        $sha.Dispose()
    }
}
