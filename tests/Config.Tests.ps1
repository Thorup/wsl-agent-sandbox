#Requires -Version 5.1
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$RepoRoot = Split-Path -Parent $PSScriptRoot
. (Join-Path $RepoRoot 'scripts\lib\Config.ps1')
. (Join-Path $RepoRoot 'scripts\lib\Terminal.ps1')
. (Join-Path $RepoRoot 'scripts\lib\Wsl.ps1')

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
    param([string]$Name, [scriptblock]$Block, [string]$ExpectedPattern = '')
    try {
        & $Block
        Write-Host "  [FAIL] $Name (expected exception, none thrown)"
        $script:Failed++
    } catch {
        if ($ExpectedPattern -and $_.Exception.Message -notmatch $ExpectedPattern) {
            Write-Host "  [FAIL] $Name (unexpected error: $($_.Exception.Message))"
            $script:Failed++
        } else {
            Write-Host "  [PASS] $Name"
            $script:Passed++
        }
    }
}

function Copy-Config {
    param($Obj)
    return ($Obj | ConvertTo-Json -Depth 10 | ConvertFrom-Json)
}

Write-Host "=== Running Config.ps1 Automated Tests ==="

$baseCfg = Read-BoxConfig -ConfigPath (Join-Path $RepoRoot 'box.json') -IgnoreLocalOverride
Assert-True "Default box.json parses and validates cleanly" ($baseCfg.distroName -eq 'wsl-agent-sandbox')
Assert-True "Default installDir matches distroName" ($baseCfg.installDir -eq '%LOCALAPPDATA%\WSL\wsl-agent-sandbox')
Assert-True "Default sharedFolders is empty (deny-all)" (@($baseCfg.sharedFolders).Count -eq 0)
Assert-True "Default agentUser UID is in high isolated range (26040)" ($baseCfg.agentUser.uid -eq 26040)
Assert-True "Default box.json disables extra install flags by default" (
    -not [bool]$baseCfg.packages.installGithubCli -and
    -not [bool]$baseCfg.packages.installAzureCli -and
    -not [bool]$baseCfg.packages.installAzureDevopsCli -and
    -not [bool]$baseCfg.packages.installJiraCli
)

# Reject root user
Assert-Throws "Rejects agentUser.name = root" {
    $c = Copy-Config $baseCfg
    $c.agentUser.name = 'root'
    Assert-BoxConfigValid -Config $c
} 'non-root'

# Reject low UID (could collide with UID 1000 in other WSL distros)
Assert-Throws "Rejects agentUser.uid = 1000 (collision with other distros)" {
    $c = Copy-Config $baseCfg
    $c.agentUser.uid = 1000
    Assert-BoxConfigValid -Config $c
} 'between 23000 and 27948'

# Reject mounting entire C:\ drive
Assert-Throws "Rejects sharing entire Windows C:\ drive root" {
    $c = Copy-Config $baseCfg
    $c.sharedFolders = @([pscustomobject]@{ name = 'croot'; windowsPath = 'C:\'; mode = 'ro'; allowDockerBind = $false })
    Assert-BoxConfigValid -Config $c
} 'drive root'

# Reject invalid shared folder name (path traversal)
Assert-Throws "Rejects path traversal in sharedFolders name" {
    $c = Copy-Config $baseCfg
    $c.sharedFolders = @([pscustomobject]@{ name = '../evil'; windowsPath = 'C:\Temp\a'; mode = 'ro'; allowDockerBind = $false })
    Assert-BoxConfigValid -Config $c
} 'Invalid sharedFolders'

# Reject invalid mode
Assert-Throws "Rejects invalid sharedFolders mode" {
    $c = Copy-Config $baseCfg
    $c.sharedFolders = @([pscustomobject]@{ name = 'docs'; windowsPath = 'C:\Temp\docs'; mode = 'rwx'; allowDockerBind = $false })
    Assert-BoxConfigValid -Config $c
} 'must be ''ro'' or ''rw'''

# Accept valid sharedFolder
$validShareCfg = Copy-Config $baseCfg
$validShareCfg.sharedFolders = @([pscustomobject]@{ name = 'docs'; windowsPath = 'C:\Users\demo\docs'; mode = 'ro'; allowDockerBind = $true })
Assert-BoxConfigValid -Config $validShareCfg
Assert-True "Accepts valid read-only sharedFolder entry" $true

# Reject invalid host port
Assert-Throws "Rejects out-of-range allowedHostPorts port" {
    $c = Copy-Config $baseCfg
    $c.network.allowedHostPorts = @([pscustomobject]@{ port = 70000; protocol = 'tcp' })
    Assert-BoxConfigValid -Config $c
} '1-65535'

# Reject invalid CIDR
Assert-Throws "Rejects invalid blockedCidrs entry" {
    $c = Copy-Config $baseCfg
    $c.network.blockedCidrs = @('999.999.999.999/24')
    Assert-BoxConfigValid -Config $c
} 'Invalid IP'

# Validate network.logDrops boolean type
$logDropsOk = Copy-Config $baseCfg
$logDropsOk.network | Add-Member -NotePropertyName 'logDrops' -NotePropertyValue $false -Force
Assert-BoxConfigValid -Config $logDropsOk
Assert-True "Accepts boolean network.logDrops = false" $true

Assert-Throws "Rejects non-boolean string network.logDrops = 'false'" {
    $c = Copy-Config $baseCfg
    $c.network | Add-Member -NotePropertyName 'logDrops' -NotePropertyValue 'false' -Force
    Assert-BoxConfigValid -Config $c
} 'must be a boolean'

# Validate egressMode and allowedDomains
$allowlistCfg = Copy-Config $baseCfg
$allowlistCfg.network | Add-Member -NotePropertyName 'egressMode' -NotePropertyValue 'allowlist'
$allowlistCfg.network | Add-Member -NotePropertyName 'allowedDomains' -NotePropertyValue @('llm-apis', 'github', 'npm', 'pypi', 'apt', 'api.github.com', '*.anthropic.com')
Assert-BoxConfigValid -Config $allowlistCfg
Assert-True "Accepts valid network.egressMode=allowlist with presets, bare hostnames, and wildcard subdomains" $true

foreach ($badDomain in @('https://api.github.com', 'api.github.com/v1', 'api.github.com:443', '*.', '*..com', '*.*.example.com', 'foo*.example.com', 'foo bar', '', '  ', '.example.com', 'example.com.', '-bad.example.com')) {
    Assert-Throws "Rejects invalid network.allowedDomains entry '$badDomain'" {
        $c = Copy-Config $baseCfg
        $c.network | Add-Member -NotePropertyName 'allowedDomains' -NotePropertyValue @($badDomain) -Force
        Assert-BoxConfigValid -Config $c
    } 'Invalid network\.allowedDomains entry'
}

Assert-Throws "Rejects invalid network.egressMode" {
    $c = Copy-Config $baseCfg
    $c.network | Add-Member -NotePropertyName 'egressMode' -NotePropertyValue 'deny-all'
    Assert-BoxConfigValid -Config $c
} 'egressMode'

# Reject unsafe docker.allowBindPrefixes
Assert-Throws "Rejects /mnt/c in docker.allowBindPrefixes" {
    $c = Copy-Config $baseCfg
    $c.docker.allowBindPrefixes = @('/home/agent', '/mnt/c')
    Assert-BoxConfigValid -Config $c
} 'Unsafe docker.allowBindPrefixes'

Assert-Throws "Rejects / in docker.allowBindPrefixes" {
    $c = Copy-Config $baseCfg
    $c.docker.allowBindPrefixes = @('/')
    Assert-BoxConfigValid -Config $c
} 'Unsafe docker.allowBindPrefixes'

foreach ($unsafePrefix in @('/etc', '/etc/wsl-agent-sandbox', '/var', '/var/run', '/var/spool', '/run/box-root', '/root', '/shared/foo', '/home/agent/../etc')) {
    Assert-Throws "Rejects $unsafePrefix in docker.allowBindPrefixes" {
        $c = Copy-Config $baseCfg
        $c.docker.allowBindPrefixes = @($unsafePrefix)
        Assert-BoxConfigValid -Config $c
    } 'Unsafe docker.allowBindPrefixes'
}

Assert-Throws "Rejects null item in docker.allowBindPrefixes" {
    $c = Copy-Config $baseCfg
    $c.docker.allowBindPrefixes = @($null)
    Assert-BoxConfigValid -Config $c
} 'Unsafe docker.allowBindPrefixes'

$customBindCfg = Copy-Config $baseCfg
$customBindCfg.docker.allowBindPrefixes = @('/home/agent/work', '/tmp/builds', '/var/tmp/builds')
Assert-BoxConfigValid -Config $customBindCfg
Assert-True "Accepts subdirectory and custom safe paths in docker.allowBindPrefixes" $true

$emptyBindCfg = Copy-Config $baseCfg
$emptyBindCfg.docker.allowBindPrefixes = @()
Assert-BoxConfigValid -Config $emptyBindCfg
Assert-True "Accepts empty array [] in docker.allowBindPrefixes" $true

# Reject shell injection in apt package names
Assert-Throws "Rejects shell metacharacters in apt package names" {
    $c = Copy-Config $baseCfg
    $c.packages.apt = @('git; rm -rf /')
    Assert-BoxConfigValid -Config $c
} 'Invalid apt package'

# Accept optional non-secret secrets.manifestPath pointer
$withSecretsPtr = Copy-Config $baseCfg
$withSecretsPtr | Add-Member -NotePropertyName 'secrets' -NotePropertyValue ([pscustomobject]@{ manifestPath = '%USERPROFILE%\.wsl-agent-sandbox\secrets.json' })
Assert-BoxConfigValid -Config $withSecretsPtr
Assert-True "Accepts optional non-secret secrets.manifestPath pointer" $true

# Reject storing actual secret values inside box.json
Assert-Throws "Rejects storing raw credential keys inside box.json secrets section" {
    $c = Copy-Config $baseCfg
    $c | Add-Member -NotePropertyName 'secrets' -NotePropertyValue ([pscustomobject]@{ github = @{ token = 'ghp_nope' } })
    Assert-BoxConfigValid -Config $c
} 'only allows non-secret pointer property'

# Deep-merge box.local.json override tests
$tmpCfgDir = Join-Path ([System.IO.Path]::GetTempPath()) ("wsl-box-cfg-test-" + [Guid]::NewGuid().ToString('N').Substring(0, 8))
New-Item -ItemType Directory -Path $tmpCfgDir -Force | Out-Null
try {
    $baseFile = Join-Path $tmpCfgDir 'box.json'
    $localFile = Join-Path $tmpCfgDir 'box.local.json'
    Copy-Item -LiteralPath (Join-Path $RepoRoot 'box.json') -Destination $baseFile

    $overrideObj = @{
        sharedFolders = @(
            @{ name = 'work'; windowsPath = 'C:\Users\demo\work'; mode = 'ro'; allowDockerBind = $true }
        )
        network = @{
            allowedHostPorts = @(
                @{ port = 8080; protocol = 'tcp'; comment = 'local test' }
            )
        }
        packages = @{
            installKubectl = $true
        }
    }
    [System.IO.File]::WriteAllText($localFile, ($overrideObj | ConvertTo-Json -Depth 10), (New-Object System.Text.UTF8Encoding($false)))

    $mergedCfg = Read-BoxConfig -ConfigPath $baseFile
    Assert-True "box.local.json overrides array (sharedFolders)" (@($mergedCfg.sharedFolders).Count -eq 1 -and $mergedCfg.sharedFolders[0].name -eq 'work')
    Assert-True "box.local.json deep-merges nested object while preserving sibling keys (network.blockHostAndLan)" ([bool]$mergedCfg.network.blockHostAndLan -and @($mergedCfg.network.allowedHostPorts).Count -eq 1 -and $mergedCfg.network.allowedHostPorts[0].port -eq 8080)
    Assert-True "box.local.json overrides nested boolean while preserving other package flags" ([bool]$mergedCfg.packages.installKubectl -and -not [bool]$mergedCfg.packages.installNodeLts)
    Assert-True "Get-BoxLocalOverridePath detects adjacent box.local.json" ((Get-BoxLocalOverridePath -ConfigPath $baseFile) -eq $localFile)

    [System.IO.File]::WriteAllText($localFile, (@{ agentUser = @{ uid = 1000 } } | ConvertTo-Json -Depth 5), (New-Object System.Text.UTF8Encoding($false)))
    Assert-Throws "Rejects invalid agentUser.uid introduced via box.local.json" {
        Read-BoxConfig -ConfigPath $baseFile | Out-Null
    } 'between 23000 and 27948'

    # Finding 1: Hashtable input to Merge-BoxConfigObject must not leak .Keys/.Values/.Count
    $htMerged = Merge-BoxConfigObject -Base $baseCfg -Override @{ packages = @{ installKubectl = $true }; customSection = @{ enabled = $true } }
    $leakedProps = @($htMerged.PSObject.Properties.Name | Where-Object { $_ -in @('Keys', 'Values', 'Count', 'IsReadOnly', 'SyncRoot') })
    Assert-True "Merge-BoxConfigObject supports Hashtable overrides without corrupting properties" ($leakedProps.Count -eq 0 -and [bool]$htMerged.packages.installKubectl -and -not [bool]$htMerged.packages.installNodeLts -and [bool]$htMerged.customSection.enabled)

    # Finding 2: Reject non-object box.local.json (array and scalar)
    [System.IO.File]::WriteAllText($localFile, '["oops"]', (New-Object System.Text.UTF8Encoding($false)))
    Assert-Throws "Rejects JSON array in box.local.json" {
        Read-BoxConfig -ConfigPath $baseFile | Out-Null
    } 'must be a JSON object'

    [System.IO.File]::WriteAllText($localFile, '"oops"', (New-Object System.Text.UTF8Encoding($false)))
    Assert-Throws "Rejects JSON scalar string in box.local.json" {
        Read-BoxConfig -ConfigPath $baseFile | Out-Null
    } 'must be a JSON object'

    # Finding 3: Explicit missing -LocalOverridePath must fail clearly
    $missingOv = Join-Path $tmpCfgDir 'missing.local.json'
    Assert-Throws "Rejects missing explicit -LocalOverridePath" {
        Read-BoxConfig -ConfigPath $baseFile -LocalOverridePath $missingOv | Out-Null
    } 'override file not found'

    # Finding 4: Custom -ConfigPath must not auto-discover adjacent box.local.json
    $customFile = Join-Path $tmpCfgDir 'custom.json'
    Copy-Item -LiteralPath (Join-Path $RepoRoot 'box.json') -Destination $customFile
    [System.IO.File]::WriteAllText($localFile, (@{ distroName = 'should-not-apply' } | ConvertTo-Json -Depth 3), (New-Object System.Text.UTF8Encoding($false)))
    Assert-True "Get-BoxLocalOverridePath ignores box.local.json for non-box.json ConfigPath" ($null -eq (Get-BoxLocalOverridePath -ConfigPath $customFile))
    $customCfg = Read-BoxConfig -ConfigPath $customFile
    Assert-True "Read-BoxConfig on custom.json does not merge adjacent box.local.json" ($customCfg.distroName -eq 'wsl-agent-sandbox')

    # -IgnoreLocalOverride skips adjacent box.local.json on box.json
    [System.IO.File]::WriteAllText($localFile, (@{ ide = @{ configureRemoteWsl = $true } } | ConvertTo-Json -Depth 4), (New-Object System.Text.UTF8Encoding($false)))
    $ignoredOvCfg = Read-BoxConfig -ConfigPath $baseFile -IgnoreLocalOverride
    Assert-True "Read-BoxConfig -IgnoreLocalOverride ignores adjacent box.local.json" (-not [bool]$ignoredOvCfg.ide.configureRemoteWsl)
} finally {
    if (Test-Path -LiteralPath $tmpCfgDir) {
        Remove-Item -LiteralPath $tmpCfgDir -Recurse -Force
    }
}

# Windows Terminal profile registration tests
$tmpWtDir = Join-Path ([System.IO.Path]::GetTempPath()) ("wsl-box-wt-test-" + [Guid]::NewGuid().ToString('N').Substring(0, 8))
New-Item -ItemType Directory -Path $tmpWtDir -Force | Out-Null
try {
    $wtSettings = Join-Path $tmpWtDir 'settings.json'
    $initialWt = @{
        defaultProfile = '{00000000-0000-0000-0000-000000000001}'
        profiles = @{
            list = @(
                @{ guid = '{00000000-0000-0000-0000-000000000001}'; name = 'PowerShell' }
            )
        }
    }
    [System.IO.File]::WriteAllText($wtSettings, ($initialWt | ConvertTo-Json -Depth 10), (New-Object System.Text.UTF8Encoding($false)))

    [void](Register-WindowsTerminalProfile -Config $baseCfg -SettingsPaths @($wtSettings))
    [void](Register-WindowsTerminalProfile -Config $baseCfg -SettingsPaths @($wtSettings))
    $afterAdd = Get-Content -LiteralPath $wtSettings -Raw | ConvertFrom-Json
    $expectedGuid = Get-DeterministicTerminalProfileGuid -DistroName $baseCfg.distroName
    $matching = @($afterAdd.profiles.list | Where-Object { $_.guid -eq $expectedGuid })
    Assert-True "Register-WindowsTerminalProfile is idempotent (no duplicate profiles)" ($matching.Count -eq 1 -and @($afterAdd.profiles.list).Count -eq 2)
    Assert-True "Register-WindowsTerminalProfile sets wsl.exe commandline" ($matching[0].commandline -eq "wsl.exe -d $($baseCfg.distroName) -u $($baseCfg.agentUser.name) --cd ~")
    Assert-True "Register-WindowsTerminalProfile creates timestamped backup" (@(Get-ChildItem -Path $tmpWtDir -Filter 'settings.json.bak-*').Count -ge 1)

    [void](Register-WindowsTerminalProfile -Config $baseCfg -SettingsPaths @($wtSettings) -Unregister)
    $afterRemove = Get-Content -LiteralPath $wtSettings -Raw | ConvertFrom-Json
    Assert-True "Register-WindowsTerminalProfile -Unregister removes managed profile cleanly" (@($afterRemove.profiles.list).Count -eq 1 -and $afterRemove.profiles.list[0].name -eq 'PowerShell')

    # Finding 3: No-op -Unregister must not create backup or rewrite settings.json
    $noopDir = Join-Path $tmpWtDir 'noop'
    New-Item -ItemType Directory -Path $noopDir -Force | Out-Null
    $noopSettings = Join-Path $noopDir 'settings.json'
    [System.IO.File]::WriteAllText($noopSettings, '{"profiles":{"list":[{"guid":"{00000000-0000-0000-0000-000000000001}","name":"PS"}]}}', (New-Object System.Text.UTF8Encoding($false)))
    $noopUpdated = @(Register-WindowsTerminalProfile -Config $baseCfg -SettingsPaths @($noopSettings) -Unregister)
    Assert-True "No-op -Unregister skips backup and rewrite when profile absent" ($noopUpdated.Count -eq 0 -and @(Get-ChildItem -Path $noopDir -Filter 'settings.json.bak-*').Count -eq 0)

    # Finding 1: JSONC comments (//, /* */), trailing commas, and URL strings
    $jsoncPath = Join-Path $tmpWtDir 'jsonc-settings.json'
    $jsoncText = @"
// Windows Terminal default JSONC header
{
  "`$schema": "https://aka.ms/terminal-profiles-schema", // keep // inside URL
  /* block comment */
  "profiles": {
    "list": [
      {
        "guid": "{00000000-0000-0000-0000-000000000001}",
        "name": "PowerShell",
        "commandline": "pwsh.exe /* literal */",
      },
    ],
  },
}
"@
    [System.IO.File]::WriteAllText($jsoncPath, $jsoncText, (New-Object System.Text.UTF8Encoding($false)))
    [void](Register-WindowsTerminalProfile -Config $baseCfg -SettingsPaths @($jsoncPath))
    $parsedJsonc = Get-Content -LiteralPath $jsoncPath -Raw | ConvertFrom-Json
    Assert-True "Parses JSONC comments, trailing commas, and preserves URL/block-like strings" ($parsedJsonc.'$schema' -eq 'https://aka.ms/terminal-profiles-schema' -and $parsedJsonc.profiles.list[0].commandline -eq 'pwsh.exe /* literal */' -and @($parsedJsonc.profiles.list).Count -eq 2)

    # Finding 4: Re-registering preserves user customizations on matching profile
    $customEntry = $parsedJsonc.profiles.list | Where-Object { $_.guid -eq $expectedGuid } | Select-Object -First 1
    $customEntry | Add-Member -NotePropertyName 'opacity' -NotePropertyValue 85 -Force
    $customEntry | Add-Member -NotePropertyName 'colorScheme' -NotePropertyValue 'One Half Dark' -Force
    $customEntry.tabColor = '#123456'
    [System.IO.File]::WriteAllText($jsoncPath, ($parsedJsonc | ConvertTo-Json -Depth 10), (New-Object System.Text.UTF8Encoding($false)))
    [void](Register-WindowsTerminalProfile -Config $baseCfg -SettingsPaths @($jsoncPath))
    $afterReReg = Get-Content -LiteralPath $jsoncPath -Raw | ConvertFrom-Json
    $reRegMatch = $afterReReg.profiles.list | Where-Object { $_.guid -eq $expectedGuid } | Select-Object -First 1
    Assert-True "Re-running register-terminal preserves opacity, colorScheme, and custom tabColor" ($reRegMatch.opacity -eq 85 -and $reRegMatch.colorScheme -eq 'One Half Dark' -and $reRegMatch.tabColor -eq '#123456')

    # Finding 5: Legacy array-shaped profiles
    $legacyPath = Join-Path $tmpWtDir 'legacy-settings.json'
    [System.IO.File]::WriteAllText($legacyPath, '{"profiles":[{"guid":"{11111111-1111-1111-1111-111111111111}","name":"Legacy"}]}', (New-Object System.Text.UTF8Encoding($false)))
    [void](Register-WindowsTerminalProfile -Config $baseCfg -SettingsPaths @($legacyPath))
    $afterLegacy = Get-Content -LiteralPath $legacyPath -Raw | ConvertFrom-Json
    Assert-True "Handles legacy array-shaped profiles cleanly" ($afterLegacy.profiles -is [System.Array] -and @($afterLegacy.profiles).Count -eq 2)

    # Finding 2: Portable unpackaged Windows Terminal settings path & empty LOCALAPPDATA guard
    $fakeLocalApp = Join-Path $tmpWtDir 'fake-localappdata'
    $portableDir = Join-Path $fakeLocalApp 'Microsoft\Windows Terminal'
    New-Item -ItemType Directory -Path $portableDir -Force | Out-Null
    $portableSettings = Join-Path $portableDir 'settings.json'
    [System.IO.File]::WriteAllText($portableSettings, '{}', (New-Object System.Text.UTF8Encoding($false)))
    $prevLocalApp = $env:LOCALAPPDATA
    try {
        $env:LOCALAPPDATA = $fakeLocalApp
        $discovered = @(Get-WindowsTerminalSettingsPaths)
        Assert-True "Discovers unpackaged/portable Windows Terminal settings.json" ($discovered -contains $portableSettings)
        $env:LOCALAPPDATA = ''
        $emptyDiscovered = @(Get-WindowsTerminalSettingsPaths)
        Assert-True "Handles empty LOCALAPPDATA safely" ($emptyDiscovered.Count -eq 0)
    } finally {
        $env:LOCALAPPDATA = $prevLocalApp
    }
} finally {
    if (Test-Path -LiteralPath $tmpWtDir) {
        Remove-Item -LiteralPath $tmpWtDir -Recurse -Force
    }
}

# Resource quota validation tests
$resOk = Copy-Config $baseCfg
$resOk | Add-Member -NotePropertyName 'resources' -NotePropertyValue ([pscustomobject]@{ memoryMax = '8G'; cpuQuota = '400%'; tasksMax = 512 })
Assert-BoxConfigValid -Config $resOk
Assert-True "Accepts valid systemd resources block" $true

Assert-Throws "Rejects invalid resources.memoryMax format" {
    $c = Copy-Config $baseCfg
    $c | Add-Member -NotePropertyName 'resources' -NotePropertyValue ([pscustomobject]@{ memoryMax = '8GB' })
    Assert-BoxConfigValid -Config $c
} 'Invalid resources\.memoryMax'

Assert-Throws "Rejects zero resources.memoryMax ('0')" {
    $c = Copy-Config $baseCfg
    $c | Add-Member -NotePropertyName 'resources' -NotePropertyValue ([pscustomobject]@{ memoryMax = '0' })
    Assert-BoxConfigValid -Config $c
} 'Invalid resources\.memoryMax'

Assert-Throws "Rejects zero resources.cpuQuota ('0%')" {
    $c = Copy-Config $baseCfg
    $c | Add-Member -NotePropertyName 'resources' -NotePropertyValue ([pscustomobject]@{ cpuQuota = '0%' })
    Assert-BoxConfigValid -Config $c
} 'Invalid resources\.cpuQuota'

Assert-Throws "Rejects unknown property in resources section" {
    $c = Copy-Config $baseCfg
    $c | Add-Member -NotePropertyName 'resources' -NotePropertyValue ([pscustomobject]@{ memoryLimit = '4G' })
    Assert-BoxConfigValid -Config $c
} 'Unknown property'

Assert-Throws "Rejects out-of-range resources.tasksMax" {
    $c = Copy-Config $baseCfg
    $c | Add-Member -NotePropertyName 'resources' -NotePropertyValue ([pscustomobject]@{ tasksMax = 5 })
    Assert-BoxConfigValid -Config $c
} 'must be between 32 and 65536'

# Named profile isolation tests (run in clean temp copy of box.json without box.local.json)
$tmpCleanProfRoot = Join-Path ([System.IO.Path]::GetTempPath()) ("wsl-box-cleanprof-test-" + [Guid]::NewGuid().ToString('N').Substring(0, 8))
try {
    New-Item -ItemType Directory -Path $tmpCleanProfRoot -Force | Out-Null
    Copy-Item -LiteralPath (Join-Path $RepoRoot 'box.json') -Destination (Join-Path $tmpCleanProfRoot 'box.json')
    $profWork = Resolve-BoxProfileConfig -RepoRoot $tmpCleanProfRoot -Profile 'work'
    $profOss = Resolve-BoxProfileConfig -RepoRoot $tmpCleanProfRoot -Profile 'untrusted'
    Assert-True "Profile 'work' derives unique distroName and isolated UID" ($profWork.distroName -eq 'wsl-agent-sandbox-work' -and $profWork.installDir -eq '%LOCALAPPDATA%\WSL\wsl-agent-sandbox-work' -and $profWork.agentUser.uid -ge 26100 -and $profWork.agentUser.uid -ne 26040)
    Assert-True "Distinct profiles allocate non-colliding UIDs" ($profWork.agentUser.uid -ne $profOss.agentUser.uid)
} finally {
    Remove-Item -LiteralPath $tmpCleanProfRoot -Recurse -Force -ErrorAction SilentlyContinue
}

$tmpProfRoot = Join-Path ([System.IO.Path]::GetTempPath()) ("wsl-box-prof-test-" + [Guid]::NewGuid().ToString('N').Substring(0, 8))
try {
    New-Item -ItemType Directory -Path (Join-Path $tmpProfRoot 'profiles') -Force | Out-Null
    Copy-Item -LiteralPath (Join-Path $RepoRoot 'box.json') -Destination (Join-Path $tmpProfRoot 'box.json')
    # Custom box.local.json changes default distroName, installDir, and base uid
    [System.IO.File]::WriteAllText((Join-Path $tmpProfRoot 'box.local.json'), '{"distroName":"custom-box","installDir":"D:\\Boxes\\custom-box","agentUser":{"uid":26050,"gid":26050}}', (New-Object System.Text.UTF8Encoding($false)))
    [System.IO.File]::WriteAllText((Join-Path $tmpProfRoot 'profiles\client-a.json'), '{"network":{"egressMode":"open"}}', (New-Object System.Text.UTF8Encoding($false)))
    # Duplicate entry in box.client-a.json plus invalid uppercase file
    [System.IO.File]::WriteAllText((Join-Path $tmpProfRoot 'box.client-a.json'), '{"network":{"egressMode":"open"}}', (New-Object System.Text.UTF8Encoding($false)))
    [System.IO.File]::WriteAllText((Join-Path $tmpProfRoot 'profiles\UppercaseInvalid.json'), '{}', (New-Object System.Text.UTF8Encoding($false)))
    # Override distroName without installDir -> must isolate installDir!
    [System.IO.File]::WriteAllText((Join-Path $tmpProfRoot 'profiles\client-b.json'), '{"distroName":"isolated-client-b"}', (New-Object System.Text.UTF8Encoding($false)))

    $managedNames = @(Get-ManagedBoxProfileNames -RepoRoot $tmpProfRoot)
    Assert-True "Get-ManagedBoxProfileNames deduplicates and skips uppercase filenames" (($managedNames -join ',') -eq 'client-a,client-b')

    $pA = Resolve-BoxProfileConfig -RepoRoot $tmpProfRoot -Profile 'client-a'
    Assert-True "Profile derives distroName, installDir, and UID even over custom box.local.json" (
        $pA.distroName -eq 'custom-box-client-a' -and
        $pA.installDir -eq 'D:\Boxes\custom-box-client-a' -and
        $pA.agentUser.uid -ne 26050 -and
        $pA.agentUser.uid -ge 26100
    )

    # Force a deterministic hash collision with client-a by setting base uid to Get-DeterministicProfileUid 'client-a'
    $detA = Get-DeterministicProfileUid -ProfileName 'client-a'
    [System.IO.File]::WriteAllText((Join-Path $tmpProfRoot 'box.local.json'), "{""distroName"":""custom-box"",""installDir"":""D:\\Boxes\\custom-box"",""agentUser"":{""uid"":$detA,""gid"":$detA}}", (New-Object System.Text.UTF8Encoding($false)))
    $pACollide = Resolve-BoxProfileConfig -RepoRoot $tmpProfRoot -Profile 'client-a'
    Assert-True "Auto-probing resolves hash/base UID collision deterministically" ($pACollide.agentUser.uid -ne $detA -and $pACollide.agentUser.uid -ge 26100)
    [System.IO.File]::WriteAllText((Join-Path $tmpProfRoot 'box.local.json'), '{"distroName":"custom-box","installDir":"D:\\Boxes\\custom-box","agentUser":{"uid":26050,"gid":26050}}', (New-Object System.Text.UTF8Encoding($false)))

    $pB = Resolve-BoxProfileConfig -RepoRoot $tmpProfRoot -Profile 'client-b'
    Assert-True "Profile overriding distroName without installDir derives isolated installDir" (
        $pB.distroName -eq 'isolated-client-b' -and
        $pB.installDir -eq 'D:\Boxes\isolated-client-b'
    )

    # Explicit UID collision must throw
    [System.IO.File]::WriteAllText((Join-Path $tmpProfRoot 'profiles\dup1.json'), '{"agentUser":{"uid":27001,"gid":27001}}', (New-Object System.Text.UTF8Encoding($false)))
    [System.IO.File]::WriteAllText((Join-Path $tmpProfRoot 'profiles\dup2.json'), '{"agentUser":{"uid":27001,"gid":27001}}', (New-Object System.Text.UTF8Encoding($false)))
    Assert-Throws "Rejects explicit profile UID collision" {
        Resolve-BoxProfileConfig -RepoRoot $tmpProfRoot -Profile 'dup2'
    } 'collides'
} finally {
    Remove-Item -LiteralPath $tmpProfRoot -Recurse -Force -ErrorAction SilentlyContinue
}

# Accept valid docker limits and allowedRegistries
$validLimitsCfg = Copy-Config $baseCfg
$validLimitsCfg.docker | Add-Member -NotePropertyName 'defaultLimits' -NotePropertyValue ([pscustomobject]@{ memoryBytes = [int64]536870912; nanoCpus = [int64]1000000000; pidsLimit = 128 }) -Force
$validLimitsCfg.docker | Add-Member -NotePropertyName 'maxLimits' -NotePropertyValue ([pscustomobject]@{ memoryBytes = [int64]1073741824; nanoCpus = [int64]2000000000; pidsLimit = 256 }) -Force
$validLimitsCfg.docker | Add-Member -NotePropertyName 'allowedRegistries' -NotePropertyValue @('docker.io', 'ghcr.io', 'localhost:5000') -Force
Assert-BoxConfigValid -Config $validLimitsCfg
Assert-True "Accepts valid docker defaultLimits, maxLimits, and allowedRegistries" $true

# Reject docker limit below schema minimum
Assert-Throws "Rejects docker.defaultLimits.memoryBytes below 4MiB schema minimum" {
    $c = Copy-Config $baseCfg
    $c.docker | Add-Member -NotePropertyName 'defaultLimits' -NotePropertyValue ([pscustomobject]@{ memoryBytes = 1024 }) -Force
    Assert-BoxConfigValid -Config $c
} 'must be >='

# Reject defaultLimits > maxLimits
Assert-Throws "Rejects docker.defaultLimits exceeding docker.maxLimits" {
    $c = Copy-Config $baseCfg
    $c.docker | Add-Member -NotePropertyName 'defaultLimits' -NotePropertyValue ([pscustomobject]@{ memoryBytes = [int64]2147483648 }) -Force
    $c.docker | Add-Member -NotePropertyName 'maxLimits' -NotePropertyValue ([pscustomobject]@{ memoryBytes = [int64]1073741824 }) -Force
    Assert-BoxConfigValid -Config $c
} 'exceeds docker.maxLimits'

# Reject malformed docker.allowedRegistries entry
Assert-Throws "Rejects invalid URL/slash in docker.allowedRegistries" {
    $c = Copy-Config $baseCfg
    $c.docker | Add-Member -NotePropertyName 'allowedRegistries' -NotePropertyValue @('https://ghcr.io/org') -Force
    Assert-BoxConfigValid -Config $c
} 'Invalid docker.allowedRegistries'

# Sync-IdeWslScriptlessStartup tests (JSONC support, preservation, idempotency)
$tmpIdeDir = Join-Path ([System.IO.Path]::GetTempPath()) ("wsl-box-ide-test-" + [Guid]::NewGuid().ToString('N').Substring(0, 8))
New-Item -ItemType Directory -Path $tmpIdeDir -Force | Out-Null
try {
    $ideSettings = Join-Path $tmpIdeDir 'settings.json'
    $jsoncMissing = @"
// user settings
{
  /* block comment */
  "editor.fontSize": 14,
  "http.proxy": "https://proxy.example.com:8080", // inline URL comment
}
"@
    [System.IO.File]::WriteAllText($ideSettings, $jsoncMissing, (New-Object System.Text.UTF8Encoding($false)))
    $updated1 = @(Sync-IdeWslScriptlessStartup -SettingsPaths @($ideSettings))
    $written1 = Get-Content -LiteralPath $ideSettings -Raw -Encoding UTF8
    $parsedIde = ConvertFrom-Jsonc -Text $written1
    Assert-True "Sync-IdeWslScriptlessStartup sets remote.WSL.experimental.scriptLessStartup=true and preserves existing settings and comments" (
        $updated1.Count -eq 1 -and
        $parsedIde.'remote.WSL.experimental.scriptLessStartup' -eq $true -and
        $parsedIde.'editor.fontSize' -eq 14 -and
        $parsedIde.'http.proxy' -eq 'https://proxy.example.com:8080' -and
        $written1.Contains('// user settings') -and
        $written1.Contains('/* block comment */') -and
        $written1.Contains('// inline URL comment')
    )
    $updated2 = @(Sync-IdeWslScriptlessStartup -SettingsPaths @($ideSettings))
    Assert-True "Sync-IdeWslScriptlessStartup is idempotent when already enabled" ($updated2.Count -eq 0)

    # Test updating an existing false value while preserving comments
    $ideSettingsFalse = Join-Path $tmpIdeDir 'settings-false.json'
    $jsoncFalse = @"
// top comment
{
  /* keep block */
  "remote.WSL.experimental.scriptLessStartup": false, // disabled by user
  "editor.tabSize": 2
}
"@
    [System.IO.File]::WriteAllText($ideSettingsFalse, $jsoncFalse, (New-Object System.Text.UTF8Encoding($false)))
    $updated3 = @(Sync-IdeWslScriptlessStartup -SettingsPaths @($ideSettingsFalse))
    $written3 = Get-Content -LiteralPath $ideSettingsFalse -Raw -Encoding UTF8
    $parsedIde3 = ConvertFrom-Jsonc -Text $written3
    Assert-True "Sync-IdeWslScriptlessStartup updates existing false value in-place and preserves comments" (
        $updated3.Count -eq 1 -and
        $parsedIde3.'remote.WSL.experimental.scriptLessStartup' -eq $true -and
        $parsedIde3.'editor.tabSize' -eq 2 -and
        $written3.Contains('// top comment') -and
        $written3.Contains('/* keep block */') -and
        $written3.Contains('// disabled by user')
    )

    # Test global Scoop config resolution (AppRoot without .git + StateRoot with box.local.json only)
    $tmpScoopApp = Join-Path $tmpIdeDir 'scoop-app'
    $tmpScoopState = Join-Path $tmpIdeDir 'scoop-state'
    New-Item -ItemType Directory -Path $tmpScoopApp -Force | Out-Null
    New-Item -ItemType Directory -Path $tmpScoopState -Force | Out-Null
    Copy-Item -LiteralPath (Join-Path $RepoRoot 'box.json') -Destination (Join-Path $tmpScoopApp 'box.json') -Force
    [System.IO.File]::WriteAllText(
        (Join-Path $tmpScoopState 'box.local.json'),
        '{"distroName": "scoop-custom-sandbox", "agentUser": {"uid": 26555, "gid": 26555}}',
        (New-Object System.Text.UTF8Encoding($false))
    )
    $scoopCfg = Resolve-BoxProfileConfig -RepoRoot $tmpScoopState -ExplicitConfigPath (Join-Path $tmpScoopApp 'box.json') -LocalOverrideSearchDir $tmpScoopState
    Assert-True "Global Scoop resolution merges StateRoot box.local.json over AppRoot box.json" (
        $scoopCfg.distroName -eq 'scoop-custom-sandbox' -and
        [int]$scoopCfg.agentUser.uid -eq 26555
    )

    Assert-True "Default box.json leaves ide.configureRemoteWsl disabled (opt-in)" (-not (Test-ShouldConfigureIdeRemoteWsl -Config $baseCfg))
    $ideOptInCfg = Copy-Config $baseCfg
    $ideOptInCfg | Add-Member -NotePropertyName 'ide' -NotePropertyValue ([pscustomobject]@{ configureRemoteWsl = $true }) -Force
    Assert-BoxConfigValid -Config $ideOptInCfg
    Assert-True "Test-ShouldConfigureIdeRemoteWsl returns true when ide.configureRemoteWsl is enabled" (Test-ShouldConfigureIdeRemoteWsl -Config $ideOptInCfg)

    Assert-Throws "Rejects non-boolean ide.configureRemoteWsl" {
        $badIdeCfg = Copy-Config $baseCfg
        $badIdeCfg | Add-Member -NotePropertyName 'ide' -NotePropertyValue ([pscustomobject]@{ configureRemoteWsl = 'yes' }) -Force
        Assert-BoxConfigValid -Config $badIdeCfg
    } 'must be a boolean'
} finally {
    if (Test-Path -LiteralPath $tmpIdeDir) {
        Remove-Item -LiteralPath $tmpIdeDir -Recurse -Force
    }
}

# Docker security advisories (host.docker.internal & BuildKit)
$defaultAdvisories = @(Get-DockerSecurityAdvisories -Config $baseCfg)
Assert-True "Default box.json emits host.docker.internal and BuildKit advisories when forceInternalNetwork is unset/false" (
    $defaultAdvisories.Count -eq 2 -and
    ($defaultAdvisories[0] -match 'host\.docker\.internal') -and
    ($defaultAdvisories[1] -match 'BuildKit')
)

$hardenedDockerCfg = Copy-Config $baseCfg
$hardenedDockerCfg.docker | Add-Member -NotePropertyName 'forceInternalNetwork' -NotePropertyValue $true -Force
$hardenedAdvisories = @(Get-DockerSecurityAdvisories -Config $hardenedDockerCfg)
Assert-True "No Docker host/BuildKit advisories when forceInternalNetwork is true" ($hardenedAdvisories.Count -eq 0)

$disabledDockerCfg = Copy-Config $baseCfg
$disabledDockerCfg.docker.enabled = $false
Assert-True "No Docker advisories when docker.enabled is false" (@(Get-DockerSecurityAdvisories -Config $disabledDockerCfg).Count -eq 0)

# Strict unknown-property rejection across all config sections
Assert-Throws "Rejects unknown property at box.json root" {
    $c = Copy-Config $baseCfg
    $c | Add-Member -NotePropertyName 'unknownRootProp' -NotePropertyValue $true -Force
    Assert-BoxConfigValid -Config $c
} 'Unknown property'

Assert-Throws "Rejects unknown property in agentUser" {
    $c = Copy-Config $baseCfg
    $c.agentUser | Add-Member -NotePropertyName 'shell' -NotePropertyValue '/bin/bash' -Force
    Assert-BoxConfigValid -Config $c
} 'Unknown property'

Assert-Throws "Rejects unknown property in image" {
    $c = Copy-Config $baseCfg
    $c.image | Add-Member -NotePropertyName 'distroTag' -NotePropertyValue 'latest' -Force
    Assert-BoxConfigValid -Config $c
} 'Unknown property'

Assert-Throws "Rejects unknown property in sharedFolders[*]" {
    $c = Copy-Config $baseCfg
    $c.sharedFolders = @([pscustomobject]@{ name = 'docs'; windowsPath = 'C:\Users\demo\docs'; mode = 'ro'; extraKey = 'x' })
    Assert-BoxConfigValid -Config $c
} 'Unknown property'

Assert-Throws "Rejects unknown property in network" {
    $c = Copy-Config $baseCfg
    $c.network | Add-Member -NotePropertyName 'allowLan' -NotePropertyValue $false -Force
    Assert-BoxConfigValid -Config $c
} 'Unknown property'

Assert-Throws "Rejects unknown property in network.allowedHostPorts[*]" {
    $c = Copy-Config $baseCfg
    $c.network.allowedHostPorts = @([pscustomobject]@{ port = 8080; protocol = 'tcp'; note = 'typo' })
    Assert-BoxConfigValid -Config $c
} 'Unknown property'

Assert-Throws "Rejects unknown property in docker" {
    $c = Copy-Config $baseCfg
    $c.docker | Add-Member -NotePropertyName 'allowPrivileged' -NotePropertyValue $true -Force
    Assert-BoxConfigValid -Config $c
} 'Unknown property'

Assert-Throws "Rejects unknown property in packages" {
    $c = Copy-Config $baseCfg
    $c.packages | Add-Member -NotePropertyName 'installDocker' -NotePropertyValue $true -Force
    Assert-BoxConfigValid -Config $c
} 'Unknown property'

# Package install* boolean type validation & dotnetChannels validation
Assert-Throws "Rejects non-boolean string packages.installDockerCli = 'false'" {
    $c = Copy-Config $baseCfg
    $c.packages.installDockerCli = 'false'
    Assert-BoxConfigValid -Config $c
} 'must be a boolean'

Assert-Throws "Rejects 1-element array @(`$true) on packages.installDockerCli" {
    $c = Copy-Config $baseCfg
    $c.packages.installDockerCli = @($true)
    Assert-BoxConfigValid -Config $c
} 'must be a boolean'

Assert-Throws "Rejects JSON [true] on packages.installDockerCli" {
    $raw = Get-Content -LiteralPath (Join-Path $RepoRoot 'box.json') -Raw -Encoding UTF8
    $c = $raw | ConvertFrom-Json
    $c.packages.installDockerCli = @($true)
    $c = ($c | ConvertTo-Json -Depth 10 | ConvertFrom-Json)
    Assert-BoxConfigValid -Config $c
} 'must be a boolean'

# Case-sensitive property matching (parity with box.schema.json)
Assert-Throws "Rejects wrong-case root property DistroName" {
    $c = Copy-Config $baseCfg
    $c | Add-Member -NotePropertyName 'DistroName' -NotePropertyValue 'dupe' -Force
    Assert-BoxConfigValid -Config $c
} 'Unknown property'

Assert-Throws "Rejects wrong-case docker.defaultLimits property MemoryBytes" {
    $c = Copy-Config $baseCfg
    $c.docker | Add-Member -NotePropertyName 'defaultLimits' -NotePropertyValue ([pscustomobject]@{ MemoryBytes = 4194304 }) -Force
    Assert-BoxConfigValid -Config $c
} 'Unknown property'

Assert-Throws "Rejects wrong-case secrets property ManifestPath" {
    $c = Copy-Config $baseCfg
    $c | Add-Member -NotePropertyName 'secrets' -NotePropertyValue ([pscustomobject]@{ ManifestPath = 'C:\secrets.json' }) -Force
    Assert-BoxConfigValid -Config $c
} 'only allows non-secret pointer property'

# Non-packages boolean field validation (string 'false' and 1-element array @($true))
Assert-Throws "Rejects string 'false' on network.blockHostAndLan" {
    $c = Copy-Config $baseCfg
    $c.network.blockHostAndLan = 'false'
    Assert-BoxConfigValid -Config $c
} 'network\.blockHostAndLan must be a boolean'

Assert-Throws "Rejects 1-element array @(`$true) on network.blockHostAndLan" {
    $c = Copy-Config $baseCfg
    $c.network.blockHostAndLan = @($true)
    Assert-BoxConfigValid -Config $c
} 'network\.blockHostAndLan must be a boolean'

Assert-Throws "Rejects string 'false' on docker.enabled" {
    $c = Copy-Config $baseCfg
    $c.docker.enabled = 'false'
    Assert-BoxConfigValid -Config $c
} 'docker\.enabled must be a boolean'

Assert-Throws "Rejects 1-element array @(`$true) on docker.enabled" {
    $c = Copy-Config $baseCfg
    $c.docker.enabled = @($true)
    Assert-BoxConfigValid -Config $c
} 'docker\.enabled must be a boolean'

Assert-Throws "Rejects string 'false' on sharedFolders[0].allowDockerBind" {
    $c = Copy-Config $baseCfg
    $c.sharedFolders = @([pscustomobject]@{ name = 'docs'; windowsPath = 'C:\Users\demo\docs'; mode = 'ro'; allowDockerBind = 'false' })
    Assert-BoxConfigValid -Config $c
} 'allowDockerBind must be a boolean'

Assert-Throws "Rejects string 'false' on docker.forceInternalNetwork" {
    $c = Copy-Config $baseCfg
    $c.docker | Add-Member -NotePropertyName 'forceInternalNetwork' -NotePropertyValue 'false' -Force
    Assert-BoxConfigValid -Config $c
} 'docker\.forceInternalNetwork must be a boolean'

$dotnetOkCfg = Copy-Config $baseCfg
$dotnetOkCfg.packages | Add-Member -NotePropertyName 'dotnetChannels' -NotePropertyValue @('8.0', '9.0') -Force
Assert-BoxConfigValid -Config $dotnetOkCfg
Assert-True "Accepts valid packages.dotnetChannels array ['8.0', '9.0']" $true

$dotnetSingleJsonCfg = Copy-Config $baseCfg
$dotnetSingleJsonCfg.packages | Add-Member -NotePropertyName 'dotnetChannels' -NotePropertyValue ([string[]]@('8.0')) -Force
$dotnetSingleJsonCfg = ($dotnetSingleJsonCfg | ConvertTo-Json -Depth 10 | ConvertFrom-Json)
Assert-BoxConfigValid -Config $dotnetSingleJsonCfg
Assert-True "Accepts single-element JSON packages.dotnetChannels array ['8.0']" $true

$dotnetEmptyCfg = Copy-Config $baseCfg
$dotnetEmptyCfg.packages | Add-Member -NotePropertyName 'dotnetChannels' -NotePropertyValue @() -Force
Assert-BoxConfigValid -Config $dotnetEmptyCfg
Assert-True "Accepts empty packages.dotnetChannels array []" $true

Assert-Throws "Rejects scalar string packages.dotnetChannels = '8.0'" {
    $c = Copy-Config $baseCfg
    $c.packages | Add-Member -NotePropertyName 'dotnetChannels' -NotePropertyValue '8.0' -Force
    Assert-BoxConfigValid -Config $c
} 'must be an array'

Assert-Throws "Rejects dictionary packages.dotnetChannels" {
    $c = Copy-Config $baseCfg
    $c.packages | Add-Member -NotePropertyName 'dotnetChannels' -NotePropertyValue @{ channel = '8.0' } -Force
    Assert-BoxConfigValid -Config $c
} 'must be an array'

Assert-Throws "Rejects invalid major-only packages.dotnetChannels entry '8'" {
    $c = Copy-Config $baseCfg
    $c.packages | Add-Member -NotePropertyName 'dotnetChannels' -NotePropertyValue ([string[]]@('8')) -Force
    Assert-BoxConfigValid -Config $c
} 'Invalid packages\.dotnetChannels'

Assert-Throws "Rejects non-numeric packages.dotnetChannels entry 'LTS'" {
    $c = Copy-Config $baseCfg
    $c.packages | Add-Member -NotePropertyName 'dotnetChannels' -NotePropertyValue ([string[]]@('LTS')) -Force
    Assert-BoxConfigValid -Config $c
} 'Invalid packages\.dotnetChannels'

Assert-Throws "Rejects numeric float packages.dotnetChannels entry 8.0" {
    $c = Copy-Config $baseCfg
    $c.packages | Add-Member -NotePropertyName 'dotnetChannels' -NotePropertyValue ([double[]]@(8.0)) -Force
    Assert-BoxConfigValid -Config $c
} 'Invalid packages\.dotnetChannels'

Assert-Throws "Rejects duplicate packages.dotnetChannels entries" {
    $c = Copy-Config $baseCfg
    $c.packages | Add-Member -NotePropertyName 'dotnetChannels' -NotePropertyValue @('8.0', '8.0') -Force
    Assert-BoxConfigValid -Config $c
} 'Duplicate packages\.dotnetChannels'

# Validate box.example.json (PowerShell-level validation catches disallowed /shared prefixes in docker.allowBindPrefixes)
$exampleCfg = Read-BoxConfig -ConfigPath (Join-Path $RepoRoot 'box.example.json') -IgnoreLocalOverride
Assert-True "box.example.json parses and validates cleanly" ($null -ne $exampleCfg -and $exampleCfg.distroName -eq 'wsl-agent-sandbox')

# Validate all examples/presets/*.local.json merged over box.json
$presetFiles = @(Get-ChildItem -Path (Join-Path $RepoRoot 'examples\presets') -Filter '*.local.json' -File | Sort-Object Name)
Assert-True "Discovers at least one preset under examples/presets/*.local.json" ($presetFiles.Count -gt 0)
foreach ($presetFile in $presetFiles) {
    $mergedPreset = Read-BoxConfig -ConfigPath (Join-Path $RepoRoot 'box.json') -LocalOverridePath $presetFile.FullName -IgnoreLocalOverride
    Assert-True "Preset $($presetFile.Name) merges over box.json and validates cleanly" ($null -ne $mergedPreset -and $mergedPreset.distroName -eq 'wsl-agent-sandbox')
}

# Validate direct [hashtable] (IDictionary) inputs to Assert-BoxConfigValid (no PSObject.Properties bypass or 1-element unrolling)
function Get-ValidHashtableConfig {
    return @{
        distroName    = 'wsl-agent-sandbox'
        installDir    = '%LOCALAPPDATA%\WSL\wsl-agent-sandbox'
        agentUser     = @{ name = 'agent'; uid = 26040; gid = 26040 }
        image         = @{ release = '26.04'; arch = 'amd64'; cacheDir = '%LOCALAPPDATA%\WSL\cache' }
        sharedFolders = @()
        network       = @{
            blockHostAndLan  = $true
            allowedHostPorts = @()
            blockedCidrs     = @('10.0.0.0/8')
            logDrops         = $true
            egressMode       = 'allowlist'
            allowedDomains   = @('api.github.com')
        }
        docker        = @{
            enabled               = $true
            allowBindPrefixes     = @('/home/agent')
            allowBuildKit         = $true
            allowCapAdd           = @()
            allowedPublishedPorts = @(8080)
            forceInternalNetwork  = $false
            defaultLimits         = @{ memoryBytes = [int64]536870912; nanoCpus = [int64]1000000000; pidsLimit = 128 }
            maxLimits             = @{ memoryBytes = [int64]1073741824; nanoCpus = [int64]2000000000; pidsLimit = 256 }
            allowedRegistries     = @('ghcr.io')
        }
        packages      = @{
            apt                      = @('jq')
            installDockerCli         = $true
            dotnetChannels           = @('8.0')
            configureVsCodeRemoteWsl = $false
        }
        secrets       = @{ manifestPath = '%USERPROFILE%\.wsl-agent-sandbox\secrets.json' }
        resources     = @{ memoryMax = '8G'; cpuQuota = '400%'; tasksMax = 512 }
        ide           = @{ configureRemoteWsl = $true }
    }
}

$validHashtableCfg = Get-ValidHashtableConfig
Assert-BoxConfigValid -Config $validHashtableCfg
Assert-True "Accepts valid full [hashtable] config with 1-element arrays" $true
Assert-True "Get-DockerSecurityAdvisories handles [hashtable] config" (@(Get-DockerSecurityAdvisories -Config $validHashtableCfg).Count -eq 1)

Assert-Throws "Rejects [hashtable] network.egressMode = 'bogus'" {
    $h = Get-ValidHashtableConfig
    $h.network.egressMode = 'bogus'
    Assert-BoxConfigValid -Config $h
} 'egressMode'

Assert-Throws "Rejects [hashtable] network.allowedDomains whitespace entry" {
    $h = Get-ValidHashtableConfig
    $h.network.allowedDomains = @('bad domain')
    Assert-BoxConfigValid -Config $h
} 'allowedDomains'

Assert-Throws "Rejects [hashtable] docker.allowedPublishedPorts out of range" {
    $h = Get-ValidHashtableConfig
    $h.docker.allowedPublishedPorts = @(70000)
    Assert-BoxConfigValid -Config $h
} 'allowedPublishedPorts'

Assert-Throws "Rejects [hashtable] docker.defaultLimits.MemoryBytes wrong case" {
    $h = Get-ValidHashtableConfig
    $h.docker.defaultLimits = @{ MemoryBytes = [int64]4194304 }
    Assert-BoxConfigValid -Config $h
} 'Unknown property'

Assert-Throws "Rejects [hashtable] docker.defaultLimits.memoryBytes below minimum" {
    $h = Get-ValidHashtableConfig
    $h.docker.defaultLimits = @{ memoryBytes = 100 }
    Assert-BoxConfigValid -Config $h
} 'must be >='

Assert-Throws "Rejects [hashtable] docker.defaultLimits exceeding maxLimits" {
    $h = Get-ValidHashtableConfig
    $h.docker.defaultLimits = @{ memoryBytes = [int64]16777216 }
    $h.docker.maxLimits = @{ memoryBytes = [int64]8388608 }
    Assert-BoxConfigValid -Config $h
} 'exceeds docker\.maxLimits'

Assert-Throws "Rejects [hashtable] docker.allowedRegistries URL" {
    $h = Get-ValidHashtableConfig
    $h.docker.allowedRegistries = @('https://evil.com/x')
    Assert-BoxConfigValid -Config $h
} 'Invalid docker\.allowedRegistries'

Assert-Throws "Rejects [hashtable] secrets.ManifestPath wrong case" {
    $h = Get-ValidHashtableConfig
    $h.secrets = @{ ManifestPath = 'C:\secrets.json' }
    Assert-BoxConfigValid -Config $h
} 'only allows non-secret pointer property'

Assert-Throws "Rejects [hashtable] secrets.rawToken unknown key" {
    $h = Get-ValidHashtableConfig
    $h.secrets = @{ rawToken = 'abc' }
    Assert-BoxConfigValid -Config $h
} 'only allows non-secret pointer property'

Assert-Throws "Rejects [hashtable] resources.MemoryMax wrong case" {
    $h = Get-ValidHashtableConfig
    $h.resources = @{ MemoryMax = '8G' }
    Assert-BoxConfigValid -Config $h
} 'Unknown property'

Assert-Throws "Rejects [hashtable] resources.memoryMax invalid format" {
    $h = Get-ValidHashtableConfig
    $h.resources = @{ memoryMax = 'bad' }
    Assert-BoxConfigValid -Config $h
} 'Invalid resources\.memoryMax'

Assert-Throws "Rejects [hashtable] resources.cpuQuota invalid format" {
    $h = Get-ValidHashtableConfig
    $h.resources = @{ cpuQuota = 'bad' }
    Assert-BoxConfigValid -Config $h
} 'Invalid resources\.cpuQuota'

Assert-Throws "Rejects [hashtable] resources.tasksMax out of range" {
    $h = Get-ValidHashtableConfig
    $h.resources = @{ tasksMax = 5 }
    Assert-BoxConfigValid -Config $h
} 'between 32 and 65536'

Assert-Throws "Rejects [hashtable] ide.ConfigureRemoteWsl wrong case" {
    $h = Get-ValidHashtableConfig
    $h.ide = @{ ConfigureRemoteWsl = $true }
    Assert-BoxConfigValid -Config $h
} 'Unknown property'

Assert-Throws "Rejects [hashtable] ide.configureRemoteWsl non-boolean" {
    $h = Get-ValidHashtableConfig
    $h.ide = @{ configureRemoteWsl = 'false' }
    Assert-BoxConfigValid -Config $h
} 'ide\.configureRemoteWsl must be a boolean'

Assert-Throws "Rejects [hashtable] packages.installDockerCli 1-element array @(`$true)" {
    $h = Get-ValidHashtableConfig
    $h.packages.installDockerCli = @($true)
    Assert-BoxConfigValid -Config $h
} 'packages\.installDockerCli must be a boolean'

# Deterministic per-UID proxy port allocation
$defaultPorts = Get-DeterministicProxyPorts -Uid 26040
Assert-True "Default UID 26040 resolves proxy ports 3128/3129" ($defaultPorts.EgressPort -eq 3128 -and $defaultPorts.CredentialPort -eq 3129)

$seenProxyPorts = @{}
$seenProxyPorts[3128] = $true
$seenProxyPorts[3129] = $true
$allProfilePortsUnique = $true
$allProfilePortsBelowEphemeral = $true
foreach ($u in 26100..26998) {
    $pp = Get-DeterministicProxyPorts -Uid $u
    if ($pp.EgressPort -ge 32768 -or $pp.CredentialPort -ge 32768 -or $pp.EgressPort -lt 1024) {
        $allProfilePortsBelowEphemeral = $false
        break
    }
    if ($seenProxyPorts.ContainsKey($pp.EgressPort) -or $seenProxyPorts.ContainsKey($pp.CredentialPort) -or $pp.EgressPort -eq $pp.CredentialPort) {
        $allProfilePortsUnique = $false
        break
    }
    $seenProxyPorts[$pp.EgressPort] = $true
    $seenProxyPorts[$pp.CredentialPort] = $true
}
Assert-True "All profile UIDs 26100..26998 resolve unique non-colliding proxy ports" $allProfilePortsUnique
Assert-True "All profile UIDs 26100..26998 resolve proxy ports < 32768" $allProfilePortsBelowEphemeral

$seenAllPorts = @{}
$allSupportedPortsValid = $true
$allSupportedPortsUnique = $true
$commonDevPorts = @(3000, 3306, 5432, 6379, 8080, 9200, 11434, 15672, 16686, 18080, 19092, 26257, 27017, 28015, 30000)
$devPortsUnblocked = $true
foreach ($u in 23000..27948) {
    $pp = Get-DeterministicProxyPorts -Uid $u
    if ($pp.EgressPort -lt 1024 -or $pp.CredentialPort -ge 32768 -or $pp.CredentialPort -ne ($pp.EgressPort + 1)) {
        $allSupportedPortsValid = $false
        break
    }
    if ($seenAllPorts.ContainsKey($pp.EgressPort) -or $seenAllPorts.ContainsKey($pp.CredentialPort)) {
        $allSupportedPortsUnique = $false
        break
    }
    if ($pp.EgressPort -in $commonDevPorts -or $pp.CredentialPort -in $commonDevPorts) {
        $devPortsUnblocked = $false
        break
    }
    $seenAllPorts[$pp.EgressPort] = $true
    $seenAllPorts[$pp.CredentialPort] = $true
}
Assert-True "All supported UIDs 23000..27948 resolve valid ports in 1024..32767" $allSupportedPortsValid
Assert-True "All supported UIDs 23000..27948 map 1:1 with zero port collisions" $allSupportedPortsUnique
Assert-True "Reserved proxy port ranges leave common localhost DB/broker/NodePort ports unblocked" $devPortsUnblocked

foreach ($badUid in @(1000, 15001, 22999, 27949)) {
    Assert-Throws "Get-DeterministicProxyPorts rejects out-of-range UID $badUid" {
        Get-DeterministicProxyPorts -Uid $badUid
    } 'between 23000 and 27948'
}

# Offline Assert-NoCrossDistroCollision checks
$origGetDistros = ${function:Get-WslDistroList}
$origReadDistroPolicy = ${function:Read-WslDistroPolicyJson}
try {
    $script:MockDistroList = @('Ubuntu', 'docker-desktop', 'docker-desktop-data', 'wsl-agent-sandbox', 'other-sandbox')
    $script:MockDistroPolicies = @{}
    function Get-WslDistroList { return $script:MockDistroList }
    function Read-WslDistroPolicyJson {
        param([Parameter(Mandatory)][string]$DistroName)
        if ($script:MockDistroPolicies.ContainsKey($DistroName)) {
            return $script:MockDistroPolicies[$DistroName]
        }
        return $null
    }

    $selfCfg = Copy-Config $baseCfg

    # Same UID in another sandbox distro throws actionable conflict naming distro, UID, ports, and -Profile hint
    $script:MockDistroPolicies = @{
        'docker-desktop'    = '{"agentUser":{"uid":26040}}'
        'wsl-agent-sandbox' = '{"agentUser":{"uid":26040}}'
        'other-sandbox'     = '{"agentUser":{"uid":26040}}'
    }
    Assert-Throws "Assert-NoCrossDistroCollision rejects duplicate agentUser.uid across other distros" {
        Assert-NoCrossDistroCollision -Config $selfCfg
    } 'other-sandbox.*26040.*3128/3129.*-Profile'

    # Distinct UID in another sandbox distro (and docker-desktop/self skipped) passes
    $script:MockDistroPolicies['other-sandbox'] = '{"agentUser":{"uid":26150}}'
    Assert-NoCrossDistroCollision -Config $selfCfg
    Assert-True "Assert-NoCrossDistroCollision permits distinct UIDs and ignores self/docker-desktop" $true
} finally {
    ${function:Get-WslDistroList} = $origGetDistros
    ${function:Read-WslDistroPolicyJson} = $origReadDistroPolicy
}

# Register-WindowsTerminalProfile with -BoxScriptPath and -ProfileName
$tmpBoxWtDir = Join-Path ([System.IO.Path]::GetTempPath()) ("wsl-box-wt-box-" + [Guid]::NewGuid().ToString('N').Substring(0, 8))
New-Item -ItemType Directory -Path $tmpBoxWtDir -Force | Out-Null
try {
    $boxWtSettings = Join-Path $tmpBoxWtDir 'settings.json'
    [System.IO.File]::WriteAllText($boxWtSettings, '{"profiles":{"list":[]}}', (New-Object System.Text.UTF8Encoding($false)))
    $boxPs1Path = Join-Path $RepoRoot 'box.ps1'
    [void](Register-WindowsTerminalProfile -Config $baseCfg -SettingsPaths @($boxWtSettings) -BoxScriptPath $boxPs1Path -ProfileName 'dev')
    $parsedBoxWt = Get-Content -LiteralPath $boxWtSettings -Raw | ConvertFrom-Json
    $expectedBoxCmd = "powershell.exe -NoProfile -ExecutionPolicy Bypass -File `"$boxPs1Path`" shell -Profile `"dev`""
    Assert-True "Register-WindowsTerminalProfile with -BoxScriptPath invokes box.ps1 shell" ($parsedBoxWt.profiles.list[0].commandline -eq $expectedBoxCmd)
} finally {
    if (Test-Path -LiteralPath $tmpBoxWtDir) {
        Remove-Item -LiteralPath $tmpBoxWtDir -Recurse -Force
    }
}

# Get-DockerPolicyProxySourceHash tests
$proxyHash1 = Get-DockerPolicyProxySourceHash -AppRoot $RepoRoot
$proxyHash2 = Get-DockerPolicyProxySourceHash -AppRoot $RepoRoot
Assert-True "Get-DockerPolicyProxySourceHash returns deterministic 64-char lowercase hex SHA-256" ($proxyHash1 -match '^[0-9a-f]{64}$' -and $proxyHash1 -eq $proxyHash2)

$tmpProxyAppRoot = Join-Path ([System.IO.Path]::GetTempPath()) ("wsl-box-proxy-hash-" + [Guid]::NewGuid().ToString('N').Substring(0, 8))
$tmpProxyDir = Join-Path $tmpProxyAppRoot 'docker-policy-proxy'
New-Item -ItemType Directory -Path $tmpProxyDir -Force | Out-Null
try {
    Copy-Item -Path (Join-Path $RepoRoot 'docker-policy-proxy\*') -Destination $tmpProxyDir -Force
    $copiedHash = Get-DockerPolicyProxySourceHash -AppRoot $tmpProxyAppRoot
    Assert-True "Get-DockerPolicyProxySourceHash matches across identical copies" ($copiedHash -eq $proxyHash1)

    $mainGoCopy = Join-Path $tmpProxyDir 'main.go'
    $mainContent = [System.IO.File]::ReadAllText($mainGoCopy, (New-Object System.Text.UTF8Encoding($false)))
    [System.IO.File]::WriteAllText($mainGoCopy, ($mainContent -replace "`r?`n", "`r`n"), (New-Object System.Text.UTF8Encoding($false)))
    $crlfHash = Get-DockerPolicyProxySourceHash -AppRoot $tmpProxyAppRoot
    Assert-True "Get-DockerPolicyProxySourceHash normalizes CRLF to LF" ($crlfHash -eq $proxyHash1)

    [System.IO.File]::AppendAllText($mainGoCopy, "`n// hash-change-marker`n", (New-Object System.Text.UTF8Encoding($false)))
    $modifiedHash = Get-DockerPolicyProxySourceHash -AppRoot $tmpProxyAppRoot
    Assert-True "Get-DockerPolicyProxySourceHash changes when a .go file changes" ($modifiedHash -ne $proxyHash1)
} finally {
    if (Test-Path -LiteralPath $tmpProxyAppRoot) {
        Remove-Item -LiteralPath $tmpProxyAppRoot -Recurse -Force
    }
}

# Invoke-Destroy $LASTEXITCODE guard tests
$boxTokens = $null
$boxParseErrors = $null
$boxAst = [System.Management.Automation.Language.Parser]::ParseFile((Join-Path $RepoRoot 'box.ps1'), [ref]$boxTokens, [ref]$boxParseErrors)
Assert-True "box.ps1 parses with zero syntax errors" ($boxParseErrors.Count -eq 0)

$destroyFnAst = $boxAst.Find({
    param($node)
    $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq 'Invoke-Destroy'
}, $false)
Assert-True "Found Invoke-Destroy function AST in box.ps1" ($null -ne $destroyFnAst)

$tmpDestroyDir = Join-Path ([System.IO.Path]::GetTempPath()) ("wsl-box-destroy-" + [Guid]::NewGuid().ToString('N').Substring(0, 8))
New-Item -ItemType Directory -Path $tmpDestroyDir -Force | Out-Null
try {
    $destroyCfg = [PSCustomObject]@{
        distroName = 'test-destroy-distro'
        installDir = $tmpDestroyDir
        agentUser  = [PSCustomObject]@{ name = 'agent'; uid = 26040; gid = 26040 }
    }
    $harnessScript = @"
Set-StrictMode -Version Latest
`$ErrorActionPreference = 'Stop'
`$StateRoot = '$($RepoRoot -replace "'", "''")'
function Expand-BoxPath { param([string]`$RawPath, [string]`$BaseDir) return `$RawPath }
function Test-WslDistroExists { param([string]`$DistroName) return `$true }
function Invoke-WslRootBash { param([string]`$DistroName, [string]`$Script) }
`$script:mockWslExitCode = 1
function wsl.exe { `$global:LASTEXITCODE = `$script:mockWslExitCode }
$($destroyFnAst.Extent.Text)
"@
    $invokeDestroyFail = {
        param($cfgToTest, $harness)
        $sb = [scriptblock]::Create($harness + "`nInvoke-Destroy -Config `$args[0] -Force")
        & $sb $cfgToTest
    }
    Assert-Throws "Invoke-Destroy aborts before deleting installDir when wsl --unregister fails" {
        & $invokeDestroyFail $destroyCfg $harnessScript
    } 'failed with exit code 1'
    Assert-True "installDir preserved after failed wsl --unregister" (Test-Path -LiteralPath $tmpDestroyDir)

    $harnessSuccess = $harnessScript -replace '\$script:mockWslExitCode = 1', '$script:mockWslExitCode = 0'
    & ([scriptblock]::Create($harnessSuccess + "`nInvoke-Destroy -Config `$args[0] -Force")) $destroyCfg
    Assert-True "installDir removed after successful wsl --unregister" (-not (Test-Path -LiteralPath $tmpDestroyDir))
} finally {
    if (Test-Path -LiteralPath $tmpDestroyDir) {
        Remove-Item -LiteralPath $tmpDestroyDir -Recurse -Force
    }
}

# 'shell' command readiness checks (Test-WslDistroExists + Wait-WslSystemdReady)
$switchAst = $boxAst.Find({
    param($node)
    $node -is [System.Management.Automation.Language.SwitchStatementAst]
}, $false)
Assert-True "Found command switch AST in box.ps1" ($null -ne $switchAst)
$shellClause = $switchAst.Clauses | Where-Object { $_.Item1.Value -eq 'shell' } | Select-Object -First 1
Assert-True "Found 'shell' switch clause in box.ps1" ($null -ne $shellClause)

$shellBodyText = $shellClause.Item2.Extent.Text
$runShellHarness = {
    param([bool]$DistroExists, [bool]$SystemdReady, [string]$ProfName)
    $calls = New-Object System.Collections.Generic.List[string]
    $harness = @"
Set-StrictMode -Version Latest
`$ErrorActionPreference = 'Stop'
`$ProfileName = '$($ProfName -replace "'", "''")'
`$cfg = [PSCustomObject]@{
    distroName = 'test-shell-distro'
    agentUser  = [PSCustomObject]@{ name = 'agent' }
    docker     = [PSCustomObject]@{ enabled = `$true }
}
function Test-WslDistroExists { param([string]`$DistroName) `$script:calls.Add("exists:`$DistroName"); return `$$DistroExists }
function Sync-DockerDesktopSocketBridge { `$script:calls.Add('docker-bridge') }
function Wait-WslSystemdReady { param([string]`$DistroName, [int]`$TimeoutSeconds) `$script:calls.Add("systemd:`${DistroName}:`$TimeoutSeconds"); return `$$SystemdReady }
function Sync-HostIpsIfChanged { param(`$Config) `$script:calls.Add("hostips:`$(`$Config.distroName)") }
function wsl.exe { `$script:calls.Add("wsl:" + (`$args -join ' ')) }
& $shellBodyText
"@
    $script:calls = $calls
    & ([scriptblock]::Create($harness))
    return @($calls)
}

Assert-Throws "box.ps1 shell fails with init/up hint when distro does not exist" {
    [void](& $runShellHarness $false $true 'work')
} "Run '\.\\box\.ps1 init -Profile work' \(or '\.\\box\.ps1 up -Profile work'\) first"

Assert-Throws "box.ps1 shell fails when systemd hardening fails to become ready" {
    [void](& $runShellHarness $true $false '')
} 'failed to start systemd hardening'

$shellCallOrder = & $runShellHarness $true $true ''
Assert-True "box.ps1 shell checks distro, bridges docker, waits 45s for systemd, syncs host IPs, then launches wsl" (
    ($shellCallOrder -join '|') -eq 'exists:test-shell-distro|docker-bridge|systemd:test-shell-distro:45|hostips:test-shell-distro|wsl:-d test-shell-distro -u agent --cd ~'
)

# Malformed profile isolation tests (Get-ResolvedProfileUidMap, Resolve-BoxProfileConfig, box.ps1 list)
$tmpBadProfileRoot = Join-Path ([System.IO.Path]::GetTempPath()) ("wsl-box-badprof-" + [Guid]::NewGuid().ToString('N').Substring(0, 8))
$tmpProfilesDir = Join-Path $tmpBadProfileRoot 'profiles'
New-Item -ItemType Directory -Path $tmpProfilesDir -Force | Out-Null
try {
    Copy-Item -LiteralPath (Join-Path $RepoRoot 'box.json') -Destination (Join-Path $tmpBadProfileRoot 'box.json') -Force
    [System.IO.File]::WriteAllText((Join-Path $tmpProfilesDir 'good.json'), '{"network":{"egressMode":"open"}}', (New-Object System.Text.UTF8Encoding($false)))
    [System.IO.File]::WriteAllText((Join-Path $tmpProfilesDir 'broken.json'), '{ invalid json', (New-Object System.Text.UTF8Encoding($false)))
    [System.IO.File]::WriteAllText((Join-Path $tmpProfilesDir 'array.json'), '[1, 2, 3]', (New-Object System.Text.UTF8Encoding($false)))

    $goodWarnings = New-Object System.Collections.Generic.List[string]
    $goodResolved = $null
    foreach ($item in (Resolve-BoxProfileConfig -RepoRoot $tmpBadProfileRoot -ProfileName 'good' 3>&1)) {
        if ($item -is [System.Management.Automation.WarningRecord]) {
            $goodWarnings.Add($item.Message)
        } else {
            $goodResolved = $item
        }
    }
    Assert-True "Resolve-BoxProfileConfig -ProfileName 'good' succeeds despite malformed sibling profiles" ($null -ne $goodResolved -and $goodResolved.distroName -eq 'wsl-agent-sandbox-good')
    Assert-True "Emits warnings for skipped broken/array sibling profiles" ($goodWarnings.Count -ge 2)

    Assert-Throws "Resolve-BoxProfileConfig -ProfileName 'broken' fails with contextual path error" {
        [void](Resolve-BoxProfileConfig -RepoRoot $tmpBadProfileRoot -ProfileName 'broken')
    } 'broken\.json'

    Assert-Throws "Resolve-BoxProfileConfig -ProfileName 'array' fails with contextual path error" {
        [void](Resolve-BoxProfileConfig -RepoRoot $tmpBadProfileRoot -ProfileName 'array')
    } 'array\.json.*must contain a JSON object'

    $configTokens = $null
    $configParseErrors = $null
    $configAst = [System.Management.Automation.Language.Parser]::ParseFile((Join-Path $RepoRoot 'scripts\lib\Config.ps1'), [ref]$configTokens, [ref]$configParseErrors)
    Assert-True "Config.ps1 parses cleanly" ($configParseErrors.Count -eq 0)
    $resolveFnAst = $configAst.Find({
        param($node)
        $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq 'Resolve-BoxProfileConfig'
    }, $false)
    $readCalls = @($resolveFnAst.FindAll({
        param($node)
        $node -is [System.Management.Automation.Language.CommandAst] -and $node.GetCommandName() -eq 'Read-BoxConfig'
    }, $true))
    Assert-True "Resolve-BoxProfileConfig calls Read-BoxConfig only once (no double-parse)" ($readCalls.Count -eq 1)

    $partialDockerCfg = Get-ValidHashtableConfig
    $partialDockerCfg.docker.Remove('allowBindPrefixes')
    Assert-Throws "Assert-BoxConfigValid rejects [hashtable] omitting required docker.allowBindPrefixes cleanly (no StrictMode PropertyNotFound)" {
        Assert-BoxConfigValid -Config $partialDockerCfg
    } "Missing required property 'docker\.allowBindPrefixes'"

    # Reject every box.schema.json required property when missing (hashtable + parsed JSON)
    $missingRequiredCases = @(
        @{ Label = 'sharedFolders'; Mutate = { param($h) $h.Remove('sharedFolders') } },
        @{ Label = 'agentUser.uid'; Mutate = { param($h) $h.agentUser.Remove('uid') } },
        @{ Label = 'agentUser.gid'; Mutate = { param($h) $h.agentUser.Remove('gid') } },
        @{ Label = 'image.release'; Mutate = { param($h) $h.image.Remove('release') } },
        @{ Label = 'image.cacheDir'; Mutate = { param($h) $h.image.Remove('cacheDir') } },
        @{ Label = 'network.blockHostAndLan'; Mutate = { param($h) $h.network.Remove('blockHostAndLan') } },
        @{ Label = 'network.allowedHostPorts'; Mutate = { param($h) $h.network.Remove('allowedHostPorts') } },
        @{ Label = 'network.blockedCidrs'; Mutate = { param($h) $h.network.Remove('blockedCidrs') } },
        @{ Label = 'docker.enabled'; Mutate = { param($h) $h.docker.Remove('enabled') } },
        @{ Label = 'docker.allowBindPrefixes'; Mutate = { param($h) $h.docker.Remove('allowBindPrefixes') } },
        @{ Label = 'docker.allowBuildKit'; Mutate = { param($h) $h.docker.Remove('allowBuildKit') } },
        @{ Label = 'docker.allowCapAdd'; Mutate = { param($h) $h.docker.Remove('allowCapAdd') } },
        @{ Label = 'packages.apt'; Mutate = { param($h) $h.packages.Remove('apt') } }
    )
    foreach ($case in $missingRequiredCases) {
        Assert-Throws "Rejects missing required property $($case.Label)" {
            $h = Get-ValidHashtableConfig
            & $case.Mutate $h
            Assert-BoxConfigValid -Config $h
        } ("Missing required property '" + [regex]::Escape($case.Label) + "'")
    }

    # Valid config with empty arrays [] for every required array field passes
    $emptyArraysCfg = Get-ValidHashtableConfig
    $emptyArraysCfg.sharedFolders = @()
    $emptyArraysCfg.network.allowedHostPorts = @()
    $emptyArraysCfg.network.blockedCidrs = @()
    $emptyArraysCfg.docker.allowBindPrefixes = @()
    $emptyArraysCfg.docker.allowCapAdd = @()
    $emptyArraysCfg.packages.apt = @()
    $emptyArraysJson = $emptyArraysCfg | ConvertTo-Json -Depth 10 | ConvertFrom-Json
    Assert-BoxConfigValid -Config $emptyArraysJson
    Assert-True "Accepts valid JSON config with empty arrays [] for all required array fields" $true

    $listIfAst = $boxAst.Find({
        param($node)
        $node -is [System.Management.Automation.Language.IfStatementAst] -and
        $node.Clauses[0].Item1.Extent.Text -match "\`$Command\s*-eq\s*'list'"
    }, $false)
    Assert-True "Found 'list' command AST block in box.ps1" ($null -ne $listIfAst)
    $listThenText = ($listIfAst.Clauses[0].Item2.Extent.Text -replace '\bexit\s+0\b', 'return')
    $listLines = & ([scriptblock]::Create(@"
Set-StrictMode -Version Latest
`$ErrorActionPreference = 'Stop'
`$StateRoot = '$($tmpBadProfileRoot -replace "'", "''")'
`$ConfigPath = Join-Path `$StateRoot 'box.json'
`$Command = 'list'
function Get-WslDistroList { return @() }
function Write-Host { param([Parameter(ValueFromRemainingArguments)]`$Rest) [string]`$Rest }
& $listThenText 3>`$null
"@))
    $listJoined = ($listLines -join "`n")
    Assert-True "box.ps1 list outputs default and good profiles even when broken profiles exist" ($listJoined -match 'default\s+distro=wsl-agent-sandbox' -and $listJoined -match 'good\s+distro=wsl-agent-sandbox-good')
    Assert-True "box.ps1 list prints [ERROR] diagnostic row for broken profile" ($listJoined -match 'broken\s+\[ERROR\]')
} finally {
    if (Test-Path -LiteralPath $tmpBadProfileRoot) {
        Remove-Item -LiteralPath $tmpBadProfileRoot -Recurse -Force
    }
}

# Invoke-Snapshot seeded secrets warning & -Golden guard tests
$goldenFnAst = $boxAst.Find({
    param($node)
    $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq 'Get-GoldenSnapshotPath'
}, $false)
$snapshotFnAst = $boxAst.Find({
    param($node)
    $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq 'Invoke-Snapshot'
}, $false)
Assert-True "Found Get-GoldenSnapshotPath and Invoke-Snapshot ASTs in box.ps1" ($null -ne $goldenFnAst -and $null -ne $snapshotFnAst)

$tmpSnapRoot = Join-Path ([System.IO.Path]::GetTempPath()) ("wsl-box-snap-" + [Guid]::NewGuid().ToString('N').Substring(0, 8))
New-Item -ItemType Directory -Path $tmpSnapRoot -Force | Out-Null
try {
    $snapCfg = [PSCustomObject]@{
        distroName = 'test-snap-distro'
        agentUser  = [PSCustomObject]@{ name = 'agent' }
        image      = [PSCustomObject]@{ cacheDir = $tmpSnapRoot }
    }
    $runSnapHarness = {
        param([string[]]$SecretProbeLines, [bool]$GoldenFlag, [bool]$ForceFlag, [bool]$InteractiveFlag, [string]$PromptReply)
        $script:snapExported = $false
        $script:snapProbeScript = ''
        $probeArrayExpr = if ($SecretProbeLines.Count -gt 0) {
            "@(" + (($SecretProbeLines | ForEach-Object { "'" + ($_ -replace "'", "''") + "'" }) -join ', ') + ")"
        } else {
            "@()"
        }
        $harness = @"
Set-StrictMode -Version Latest
`$ErrorActionPreference = 'Stop'
`$StateRoot = '$($tmpSnapRoot -replace "'", "''")'
function Expand-BoxPath { param([string]`$RawPath, [string]`$BaseDir) return `$RawPath }
function Test-WslDistroExists { param([string]`$DistroName) return `$true }
function Test-BoxInteractiveInput { return `$$InteractiveFlag }
function Read-Host { param([string]`$Prompt) return '$($PromptReply -replace "'", "''")' }
function Invoke-WslRootBash {
    param([string]`$DistroName, [string]`$Script, [switch]`$PassThru)
    `$script:snapProbeScript = `$Script
    return $probeArrayExpr
}
function wsl.exe {
    if (`$args.Count -ge 3 -and `$args[0] -eq '--export') {
        `$script:snapExported = `$true
        [System.IO.File]::WriteAllText(`$args[2], 'tar', (New-Object System.Text.UTF8Encoding(`$false)))
    }
    `$global:LASTEXITCODE = 0
}
$($goldenFnAst.Extent.Text)
$($snapshotFnAst.Extent.Text)
Invoke-Snapshot -Config `$args[0] -Golden:`$$GoldenFlag -Force:`$$ForceFlag
"@
        $warnings = New-Object System.Collections.Generic.List[string]
        foreach ($rec in (& ([scriptblock]::Create($harness)) $snapCfg 3>&1)) {
            if ($rec -is [System.Management.Automation.WarningRecord]) {
                $warnings.Add($rec.Message)
            }
        }
        return [pscustomobject]@{
            Warnings   = @($warnings)
            Exported   = $script:snapExported
            ProbeText  = $script:snapProbeScript
        }
    }

    # 1. Clean distro exports -Golden non-interactively with zero warnings
    $cleanRes = & $runSnapHarness @() $true $false $false ''
    Assert-True "Clean distro exports -Golden with zero warnings" ($cleanRes.Exported -and $cleanRes.Warnings.Count -eq 0)
    foreach ($expectedProbePath in @(
        '/etc/wsl-agent-sandbox/credential-proxy.json',
        '/etc/wsl-agent-sandbox/ssh-agent-keys.json',
        '/etc/wsl-agent-sandbox/seeded-services.json',
        '/home/$agentName/.config/wsl-agent-sandbox/seeded-services.json',
        '/home/$agentName/.config/wsl-agent-sandbox/secrets.env'
    )) {
        $needle = $expectedProbePath -replace '\$agentName', 'agent'
        Assert-True "Snapshot probe checks $needle" ($cleanRes.ProbeText.Contains($needle))
    }

    # 2. Non-golden snapshot with seeded secrets warns and exports
    $nonGoldenRes = & $runSnapHarness @('/etc/wsl-agent-sandbox/credential-proxy.json') $false $false $false ''
    Assert-True "Non-golden snapshot warns about seeded secrets and recommends clear-secrets" (
        $nonGoldenRes.Exported -and
        $nonGoldenRes.Warnings.Count -eq 1 -and
        $nonGoldenRes.Warnings[0] -match 'clear-secrets'
    )

    # 3. Golden snapshot with seeded secrets in non-interactive mode fails without -Force
    Assert-Throws "Golden snapshot with seeded secrets refuses non-interactive export without -Force" {
        [void](& $runSnapHarness @('/home/agent/.config/wsl-agent-sandbox/secrets.env') $true $false $false '' 3>$null)
    } 'clear-secrets.*-Force'

    # 4. Golden snapshot with seeded secrets in interactive mode aborts when reply != YES
    $abortRes = & $runSnapHarness @('/etc/wsl-agent-sandbox/ssh-agent-keys.json') $true $false $true 'no'
    Assert-True "Golden snapshot aborts without exporting when interactive confirmation is declined" (-not $abortRes.Exported -and $abortRes.Warnings.Count -eq 1)

    # 5. Golden snapshot with -Force warns and exports
    $forcedRes = & $runSnapHarness @('/etc/wsl-agent-sandbox/seeded-services.json') $true $true $false ''
    Assert-True "Golden snapshot with -Force warns and exports" ($forcedRes.Exported -and $forcedRes.Warnings.Count -eq 1)
} finally {
    if (Test-Path -LiteralPath $tmpSnapRoot) {
        Remove-Item -LiteralPath $tmpSnapRoot -Recurse -Force
    }
}

# 'reset' command -SaveGolden flag forwarding tests
$resetClause = $switchAst.Clauses | Where-Object { $_.Item1.Value -eq 'reset' } | Select-Object -First 1
Assert-True "Found 'reset' switch clause in box.ps1" ($null -ne $resetClause)
$resetBodyText = $resetClause.Item2.Extent.Text
$runResetHarness = {
    param([bool]$FullFlag, [bool]$SaveGoldenFlag)
    $script:resetSavedGolden = $null
    $harness = @"
Set-StrictMode -Version Latest
`$ErrorActionPreference = 'Stop'
`$Full = `$$FullFlag
`$SaveGolden = `$$SaveGoldenFlag
`$Force = `$true
`$cfg = [PSCustomObject]@{ distroName = 'test-reset-distro' }
function Get-GoldenSnapshotPath { param(`$Config) return 'C:\nonexistent\test-reset-distro-golden.tar' }
function Test-WslDistroExists { param([string]`$DistroName) return `$false }
function Invoke-Destroy { param(`$Config, [switch]`$Force) }
function Invoke-Restore { param(`$Config, [string]`$SnapshotPath, [switch]`$Force) }
function Invoke-Init { param(`$Config, [switch]`$SaveGolden) `$script:resetSavedGolden = [bool]`$SaveGolden }
& $resetBodyText
"@
    & ([scriptblock]::Create($harness))
    return $script:resetSavedGolden
}
Assert-True "box.ps1 reset -Full without -SaveGolden passes SaveGolden=$false" ((& $runResetHarness $true $false) -eq $false)
Assert-True "box.ps1 reset -Full -SaveGolden passes SaveGolden=$true" ((& $runResetHarness $true $true) -eq $true)

# agentContext config validation tests
$repoBoxJson = Get-Content -LiteralPath (Join-Path $RepoRoot 'box.json') -Raw | ConvertFrom-Json
Assert-True "box.json defaults agentContext.instructionSyncMode to 'none'" ($repoBoxJson.agentContext.instructionSyncMode -eq 'none' -and $repoBoxJson.agentContext.includePostureHints -eq $true)

$repoBoxExample = Get-Content -LiteralPath (Join-Path $RepoRoot 'box.example.json') -Raw | ConvertFrom-Json
Assert-True "box.example.json sets agentContext.instructionSyncMode to 'skill-only'" ($repoBoxExample.agentContext.instructionSyncMode -eq 'skill-only' -and $repoBoxExample.agentContext.includePostureHints -eq $true)

foreach ($validMode in @('none', 'skill-only', 'pointer', 'summary')) {
    $cloneAc = ($baseCfg | ConvertTo-Json -Depth 15 | ConvertFrom-Json)
    $cloneAc | Add-Member -NotePropertyName 'agentContext' -NotePropertyValue ([PSCustomObject]@{
        instructionSyncMode = $validMode
        includePostureHints = $false
    }) -Force
    Assert-BoxConfigValid -Config $cloneAc
    Assert-True "Assert-BoxConfigValid accepts agentContext.instructionSyncMode='$validMode'" ($true)
}

Assert-Throws "Rejects invalid agentContext.instructionSyncMode" {
    $badAc = ($baseCfg | ConvertTo-Json -Depth 15 | ConvertFrom-Json)
    $badAc | Add-Member -NotePropertyName 'agentContext' -NotePropertyValue ([PSCustomObject]@{
        instructionSyncMode = 'invalid-mode'
    }) -Force
    Assert-BoxConfigValid -Config $badAc
} 'agentContext\.instructionSyncMode'

Assert-Throws "Rejects non-boolean agentContext.includePostureHints" {
    $badHints = ($baseCfg | ConvertTo-Json -Depth 15 | ConvertFrom-Json)
    $badHints | Add-Member -NotePropertyName 'agentContext' -NotePropertyValue ([PSCustomObject]@{
        instructionSyncMode = 'none'
        includePostureHints = 'yes'
    }) -Force
    Assert-BoxConfigValid -Config $badHints
} 'agentContext\.includePostureHints'

Assert-Throws "Rejects unknown property under agentContext" {
    $badExtra = ($baseCfg | ConvertTo-Json -Depth 15 | ConvertFrom-Json)
    $badExtra | Add-Member -NotePropertyName 'agentContext' -NotePropertyValue ([PSCustomObject]@{
        instructionSyncMode = 'none'
        unknownField        = $true
    }) -Force
    Assert-BoxConfigValid -Config $badExtra
} 'agentContext'

# Global .wslconfig warning tests (localhostForwarding=false & mirrored + dnsTunneling=false)
$tmpWslCfgRoot = Join-Path ([System.IO.Path]::GetTempPath()) ("wsl-box-wslcfg-" + [Guid]::NewGuid().ToString('N').Substring(0, 8))
New-Item -ItemType Directory -Path $tmpWslCfgRoot -Force | Out-Null
try {
    $cfgLocalhostFalse = Join-Path $tmpWslCfgRoot 'localhost-false.ini'
    Set-Content -LiteralPath $cfgLocalhostFalse -Value "[wsl2]`nlocalhostForwarding=false`n" -Encoding UTF8
    $w1 = @(Get-GlobalWslConfigWarnings -WslConfigPath $cfgLocalhostFalse)
    Assert-True "Get-GlobalWslConfigWarnings warns on localhostForwarding=false" ($w1.Count -eq 1 -and $w1[0] -match 'localhostForwarding=false')

    $cfgMirroredNoTunnel = Join-Path $tmpWslCfgRoot 'mirrored-notunnel.ini'
    Set-Content -LiteralPath $cfgMirroredNoTunnel -Value "[wsl2]`nnetworkingMode=mirrored`ndnsTunneling=false`n" -Encoding UTF8
    $w2 = @(Get-GlobalWslConfigWarnings -WslConfigPath $cfgMirroredNoTunnel)
    Assert-True "Get-GlobalWslConfigWarnings warns on mirrored + dnsTunneling=false" ($w2.Count -eq 1 -and $w2[0] -match 'dnsTunneling=false')

    $cfgMirroredOk = Join-Path $tmpWslCfgRoot 'mirrored-ok.ini'
    Set-Content -LiteralPath $cfgMirroredOk -Value "[wsl2]`nnetworkingMode=mirrored`ndnsTunneling=true`nlocalhostForwarding=true`n" -Encoding UTF8
    $w3 = @(Get-GlobalWslConfigWarnings -WslConfigPath $cfgMirroredOk)
    Assert-True "Get-GlobalWslConfigWarnings emits zero warnings for mirrored + dnsTunneling=true" ($w3.Count -eq 0)
} finally {
    if (Test-Path -LiteralPath $tmpWslCfgRoot) {
        Remove-Item -LiteralPath $tmpWslCfgRoot -Recurse -Force
    }
}

# Sync-DockerDesktopSocketBridge idempotency & bounded wake checks (#277)
$wslLibAst = [System.Management.Automation.Language.Parser]::ParseFile((Join-Path $RepoRoot 'scripts\lib\Wsl.ps1'), [ref]$null, [ref]$null)
$syncBridgeAst = $wslLibAst.Find({
    param($n)
    $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Sync-DockerDesktopSocketBridge'
}, $true)
Assert-True "Found Sync-DockerDesktopSocketBridge AST in Wsl.ps1" ($null -ne $syncBridgeAst)
$syncBridgeText = $syncBridgeAst.Extent.Text
Assert-True "Sync-DockerDesktopSocketBridge checks /proc/self/mountinfo and stat -c for idempotency" ($syncBridgeText -match '/proc/self/mountinfo' -and $syncBridgeText -match 'stat -c')
Assert-True "Sync-DockerDesktopSocketBridge unwinds stacked mounts with umount -l" ($syncBridgeText -match 'umount -l')
Assert-True "Sync-DockerDesktopSocketBridge uses --internal wake network with bounded CLI" ($syncBridgeText -match 'network create --internal __wsl_agent_sandbox_wake' -and $syncBridgeText -match 'Invoke-BoundedDockerCli')

# Test-DockerDesktopDistroIntegrated tests (#279)
$tmpDdRoot = Join-Path ([System.IO.Path]::GetTempPath()) ("wsl-box-dd-" + [Guid]::NewGuid().ToString('N').Substring(0, 8))
New-Item -ItemType Directory -Path $tmpDdRoot -Force | Out-Null
try {
    $ddStore = Join-Path $tmpDdRoot 'settings-store.json'
    Set-Content -LiteralPath $ddStore -Value '{"integratedWslDistros":["Ubuntu","WSL-Agent-Sandbox"]}' -Encoding UTF8
    Assert-True "Test-DockerDesktopDistroIntegrated detects sandbox case-insensitively" (Test-DockerDesktopDistroIntegrated -DistroName 'wsl-agent-sandbox' -SettingsPaths @($ddStore))

    $ddOtherOnly = Join-Path $tmpDdRoot 'other-only.json'
    Set-Content -LiteralPath $ddOtherOnly -Value '{"integratedWslDistros":["Ubuntu","Debian"]}' -Encoding UTF8
    Assert-True "Test-DockerDesktopDistroIntegrated ignores sibling distros" (-not (Test-DockerDesktopDistroIntegrated -DistroName 'wsl-agent-sandbox' -SettingsPaths @($ddOtherOnly)))

    $ddBroken = Join-Path $tmpDdRoot 'broken.json'
    Set-Content -LiteralPath $ddBroken -Value '{not valid json' -Encoding UTF8
    $ddMissing = Join-Path $tmpDdRoot 'missing.json'
    Assert-True "Test-DockerDesktopDistroIntegrated handles missing and malformed JSON safely" (-not (Test-DockerDesktopDistroIntegrated -DistroName 'wsl-agent-sandbox' -SettingsPaths @($ddMissing, $ddBroken)))
} finally {
    if (Test-Path -LiteralPath $tmpDdRoot) {
        Remove-Item -LiteralPath $tmpDdRoot -Recurse -Force
    }
}

Write-Host ""
Write-Host "=== Config.Tests.ps1 Summary: PASS=$script:Passed FAIL=$script:Failed ==="
if ($script:Failed -gt 0) {
    exit 1
}
exit 0
