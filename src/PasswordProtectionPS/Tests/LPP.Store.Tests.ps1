BeforeAll {
    Import-Module LithnetPasswordProtection -ErrorAction Stop
}

Describe 'Open-Store' {
    Context 'with explicit path' {
        It 'returns the correct StorePath' {
            $result = Open-Store -Path 'C:\Password-Protection\store' -ErrorAction Stop
            $result.StorePath | Should -Be 'C:\Password-Protection\store'
        }
    }

    Context 'with registry default' {
        It 'opens the store without a path argument' {
            $result = Open-Store -ErrorAction Stop
            $result.StorePath | Should -Not -BeNullOrEmpty
        }

        It 'returns a valid store path' {
            $result = Open-Store -ErrorAction Stop
            Test-Path $result.StorePath | Should -BeTrue
        }
    }

    Context 'native password filter store path handling' {
        BeforeAll {
            $script:settingsKey = 'HKLM:\Software\Lithnet\PasswordFilter'
            $script:savedSettingsStore = (Get-ItemProperty -Path $script:settingsKey -Name 'Store' -ErrorAction Stop).Store
            $script:n4TestRoot = Join-Path $env:TEMP ("lpp-n4-e2e-" + [guid]::NewGuid().ToString('N'))
            New-Item -ItemType Directory -Path $script:n4TestRoot -Force | Out-Null

            # Runs a script in a fresh Windows PowerShell process, so the filter library is loaded and the store is opened anew.
            # The script can call Test-Probe <password>, which returns the filter result for a password set operation.
            # Returns the lines the script wrote. Throws with the child's output if the child process reports an error.
            function Invoke-IsolatedFilterScript {
                param([Parameter(Mandatory)][string]$Body)

                $moduleBase = (Get-Module LithnetPasswordProtection).ModuleBase
                $psd1Path = Join-Path $moduleBase 'LithnetPasswordProtection.psd1'
                # FilterInterface is defined in the library the module depends on, which is not loaded until a cmdlet needs it
                $libraryPath = Join-Path $moduleBase 'Lithnet.ActiveDirectory.PasswordProtection.dll'
                $psExe = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
                $encoded = [Convert]::ToBase64String([System.Text.Encoding]::Unicode.GetBytes(@"
`$ErrorActionPreference = 'Stop'
try {
    Import-Module '$psd1Path'
    Add-Type -Path '$libraryPath'
    function Test-Probe([string]`$password) {
        [Lithnet.ActiveDirectory.PasswordProtection.FilterInterface]::TestPassword('probeuser', 'Probe User', `$password, `$true).ToString()
    }
$Body
    exit 0
}
catch {
    Write-Output ('probe-error=' + (`$_ | Out-String).Trim())
    exit 1
}
"@))
                $out = @(& $psExe -NoLogo -NoProfile -NonInteractive -EncodedCommand $encoded 2>&1 | ForEach-Object { "$_" })
                $exitCode = $LASTEXITCODE
                if ($exitCode -ne 0) {
                    throw "The isolated filter process failed with exit code $exitCode. Output: $($out -join [Environment]::NewLine)"
                }

                return $out
            }

            function Invoke-IsolatedFilterProbe {
                param([Parameter(Mandatory)][string]$Password)

                $out = Invoke-IsolatedFilterScript -Body "Write-Output ('probe-result=' + (Test-Probe '$Password'))"
                $resultLine = $out | Where-Object { $_ -match '^probe-result=\w+$' } | Select-Object -Last 1
                if (-not $resultLine) {
                    throw "The isolated filter process returned no result. Output: $($out -join [Environment]::NewLine)"
                }

                return $resultLine.Substring('probe-result='.Length)
            }

            # Reads the step=result lines an isolated filter script wrote into a table keyed by step
            function ConvertFrom-FilterScriptOutput {
                param([string[]]$Output)

                $results = @{}
                foreach ($line in $Output) {
                    if ($line -match '^(?<step>[a-z-]+)=(?<result>\w+)$') {
                        $results[$Matches.step] = $Matches.result
                    }
                }

                return $results
            }
        }

        AfterEach {
            Set-ItemProperty -Path $script:settingsKey -Name 'Store' -Value $script:savedSettingsStore -Type String
            Open-Store -Path $script:savedSettingsStore -ErrorAction SilentlyContinue | Out-Null
        }

        AfterAll {
            Set-ItemProperty -Path $script:settingsKey -Name 'Store' -Value $script:savedSettingsStore -Type String
            Open-Store -Path $script:savedSettingsStore -ErrorAction SilentlyContinue | Out-Null
            Remove-Item -Path $script:n4TestRoot -Recurse -Force -ErrorAction SilentlyContinue
        }

        It 'reads a populated store when the Store value has a trailing backslash or forward slashes' {
            $validStore = Join-Path $script:n4TestRoot 'valid-store'
            New-Item -ItemType Directory -Path $validStore -Force | Out-Null
            Open-Store -Path $validStore -ErrorAction Stop | Out-Null
            Add-CompromisedPassword -Value 'ValidStoreProbeSecret!2026' -ErrorAction Stop

            foreach ($storeValue in @(($validStore + '\'), $validStore.Replace('\', '/'))) {
                Set-ItemProperty -Path $script:settingsKey -Name 'Store' -Value $storeValue -Type String
                (Invoke-IsolatedFilterProbe -Password 'ValidStoreProbeSecret!2026') | Should -Be 'Compromised' -Because "the Store value is $storeValue"
            }
        }

        It 'treats an accessible store folder with missing or empty range folders as a valid empty store' {
            $probeStart = (Get-Date).AddSeconds(-1)

            # 1. No range folders
            $emptyStore = Join-Path $script:n4TestRoot 'empty-store-folder'
            New-Item -ItemType Directory -Path $emptyStore -Force | Out-Null
            Set-ItemProperty -Path $script:settingsKey -Name 'Store' -Value $emptyStore -Type String
            (Invoke-IsolatedFilterProbe -Password 'CleanProbeCandidate!2026') | Should -Be 'Approved'

            # 2. Only the compromised password range folder, with no range files
            New-Item -ItemType Directory -Path (Join-Path $emptyStore 'v3\p') -Force | Out-Null
            (Invoke-IsolatedFilterProbe -Password 'CleanProbeCandidate!2026') | Should -Be 'Approved'

            # 3. Both range folders, with no range files
            New-Item -ItemType Directory -Path (Join-Path $emptyStore 'v3\w') -Force | Out-Null
            (Invoke-IsolatedFilterProbe -Password 'CleanProbeCandidate!2026') | Should -Be 'Approved'

            # 4. A store folder that does not exist yet is created when its parent folder exists
            $newStore = Join-Path $script:n4TestRoot 'new-store-folder'
            Set-ItemProperty -Path $script:settingsKey -Name 'Store' -Value $newStore -Type String
            (Invoke-IsolatedFilterProbe -Password 'CleanProbeCandidate!2026') | Should -Be 'Approved'
            Test-Path $newStore -PathType Container | Should -BeTrue

            Get-WinEvent -FilterHashtable @{
                LogName      = 'Application'
                ProviderName = 'LithnetPasswordProtection'
                Id           = 9
                StartTime    = $probeStart
            } -ErrorAction SilentlyContinue | Should -BeNullOrEmpty
        }

        It 'fails closed and logs Event ID 9 on relative, unreachable, and missing store paths' {
            # 1. Relative Store path
            $probeStart = (Get-Date).AddSeconds(-1)
            Set-ItemProperty -Path $script:settingsKey -Name 'Store' -Value 'relative-unrooted-store' -Type String
            (Invoke-IsolatedFilterProbe -Password 'CleanProbeCandidate!2026') | Should -Be 'FilterError'
            Test-Path (Join-Path $env:SystemRoot 'System32\relative-unrooted-store') | Should -BeFalse
            Test-Path (Join-Path (Get-Location).ProviderPath 'relative-unrooted-store') | Should -BeFalse

            # 2. Store folder whose parent folder does not exist
            $missingParent = Join-Path $script:n4TestRoot 'missing-parent\store'
            Set-ItemProperty -Path $script:settingsKey -Name 'Store' -Value $missingParent -Type String
            (Invoke-IsolatedFilterProbe -Password 'CleanProbeCandidate!2026') | Should -Be 'FilterError'
            Test-Path (Split-Path $missingParent) | Should -BeFalse

            # 3. Missing Store registry value
            Remove-ItemProperty -Path $script:settingsKey -Name 'Store' -ErrorAction Stop
            (Invoke-IsolatedFilterProbe -Password 'CleanProbeCandidate!2026') | Should -Be 'FilterError'

            $storeErrors = Get-WinEvent -FilterHashtable @{
                LogName      = 'Application'
                ProviderName = 'LithnetPasswordProtection'
                Id           = 9
                StartTime    = $probeStart
            } -ErrorAction SilentlyContinue
            $storeErrors.Count | Should -BeGreaterOrEqual 3
        }

        It 'rejects password operations with FilterError while the store folder is unavailable after startup and resumes when it is restored' {
            $runtimeStore = Join-Path $script:n4TestRoot 'runtime-store'
            New-Item -ItemType Directory -Path $runtimeStore -Force | Out-Null
            Open-Store -Path $runtimeStore -ErrorAction Stop | Out-Null
            Add-CompromisedPassword -Value 'RuntimeStoreProbeSecret!2026' -ErrorAction Stop

            $passwordFolder = Join-Path $runtimeStore 'v3\p'
            $offlineStore = Join-Path $script:n4TestRoot 'runtime-store-offline'

            $probeStart = (Get-Date).AddSeconds(-1)
            Set-ItemProperty -Path $script:settingsKey -Name 'Store' -Value $runtimeStore -Type String

            # A single process keeps the filter loaded, so the store is opened once and then loses its folders
            $out = Invoke-IsolatedFilterScript -Body @"
    Write-Output ('before-listed=' + (Test-Probe 'RuntimeStoreProbeSecret!2026'))
    Write-Output ('before-clean=' + (Test-Probe 'RuntimeCleanCandidate!2026'))
    Rename-Item -LiteralPath '$passwordFolder' -NewName 'p-moved'
    try {
        Write-Output ('norange-listed=' + (Test-Probe 'RuntimeStoreProbeSecret!2026'))
    }
    finally {
        Rename-Item -LiteralPath '$passwordFolder-moved' -NewName 'p'
    }
    Rename-Item -LiteralPath '$runtimeStore' -NewName 'runtime-store-offline'
    try {
        Write-Output ('offline-listed=' + (Test-Probe 'RuntimeStoreProbeSecret!2026'))
        Write-Output ('offline-clean=' + (Test-Probe 'RuntimeCleanCandidate!2026'))
    }
    finally {
        Rename-Item -LiteralPath '$offlineStore' -NewName 'runtime-store'
    }
    Write-Output ('after-listed=' + (Test-Probe 'RuntimeStoreProbeSecret!2026'))
    Write-Output ('after-clean=' + (Test-Probe 'RuntimeCleanCandidate!2026'))
"@
            $results = @{}
            foreach ($line in $out) {
                if ($line -match '^(?<step>[a-z-]+)=(?<result>\w+)$') {
                    $results[$Matches.step] = $Matches.result
                }
            }

            $results['before-listed'] | Should -Be 'Compromised'
            $results['before-clean'] | Should -Be 'Approved'
            # A missing range folder in a store folder that is still there is an empty store
            $results['norange-listed'] | Should -Be 'Approved'
            $results['offline-listed'] | Should -Be 'FilterError'
            $results['offline-clean'] | Should -Be 'FilterError'
            $results['after-listed'] | Should -Be 'Compromised'
            $results['after-clean'] | Should -Be 'Approved'

            Test-Path $passwordFolder | Should -BeTrue
            Test-Path $offlineStore | Should -BeFalse

            $storeErrors = Get-WinEvent -FilterHashtable @{
                LogName      = 'Application'
                ProviderName = 'LithnetPasswordProtection'
                Id           = 9
                StartTime    = $probeStart
            } -ErrorAction SilentlyContinue

            $matchingErrors = $storeErrors | Where-Object { $_.Message -match [regex]::Escape($runtimeStore) }
            $matchingErrors | Should -Not -BeNullOrEmpty

            # The event names the store folder only; a range file name would reveal part of the password hash
            $matchingErrors | Where-Object { $_.Message -match '\.db' } | Should -BeNullOrEmpty
        }

        It 'keeps answering while a module read has the range file open and the file is replaced' {
            $liveStore = Join-Path $script:n4TestRoot 'live-read-store'
            New-Item -ItemType Directory -Path $liveStore -Force | Out-Null
            Open-Store -Path $liveStore -ErrorAction Stop | Out-Null
            Add-CompromisedPassword -Value 'LiveReadProbeSecret!2026' -ErrorAction Stop

            $rangeFile = @(Get-ChildItem -LiteralPath (Join-Path $liveStore 'v3\p') -Filter '*.db')
            $rangeFile.Count | Should -Be 1
            $range = $rangeFile[0].BaseName

            $probeStart = (Get-Date).AddSeconds(-1)
            Set-ItemProperty -Path $script:settingsKey -Name 'Store' -Value $liveStore -Type String

            # A single process holds a module read open on the range file, probes the filter, and replaces the file
            $out = Invoke-IsolatedFilterScript -Body @"
    `$storeType = [Lithnet.ActiveDirectory.PasswordProtection.StoreType]::Password
    `$store = New-Object Lithnet.ActiveDirectory.PasswordProtection.V3Store '$liveStore'

    # A second record for the range file that holds the listed password, so adding it replaces that file
    `$sameRangeHash = New-Object byte[] 16
    `$sameRangeHash[0] = [Convert]::ToByte('$($range.Substring(0, 2))', 16)
    `$sameRangeHash[1] = [Convert]::ToByte('$($range.Substring(2, 2))', 16)
    `$sameRangeHash[15] = 1

    Write-Output ('before-listed=' + (Test-Probe 'LiveReadProbeSecret!2026'))

    # The range file stays open in the module from the first record until the loop ends
    `$records = 0
    foreach (`$record in `$store.GetHashes(`$storeType)) {
        `$records++

        if (`$records -eq 1) {
            Write-Output ('reading-listed=' + (Test-Probe 'LiveReadProbeSecret!2026'))
            Write-Output ('reading-clean=' + (Test-Probe 'LiveReadCleanCandidate!2026'))
            `$store.AddToStore(`$sameRangeHash, `$storeType)
            Write-Output ('replaced-listed=' + (Test-Probe 'LiveReadProbeSecret!2026'))
            Write-Output ('replaced-clean=' + (Test-Probe 'LiveReadCleanCandidate!2026'))
        }
    }

    Write-Output ('reader-records=' + `$records)

    Write-Output ('after-listed=' + (Test-Probe 'LiveReadProbeSecret!2026'))
    Write-Output ('after-clean=' + (Test-Probe 'LiveReadCleanCandidate!2026'))
    Write-Output ('after-records=' + `$store.GetHashes('$range', `$storeType).Count)
"@
            $results = ConvertFrom-FilterScriptOutput -Output $out

            $results['before-listed'] | Should -Be 'Compromised'
            $results['reading-listed'] | Should -Be 'Compromised'
            $results['reading-clean'] | Should -Be 'Approved'
            $results['replaced-listed'] | Should -Be 'Compromised'
            $results['replaced-clean'] | Should -Be 'Approved'
            # The read that was open across the replacement finishes the file it opened
            $results['reader-records'] | Should -Be '1'
            $results['after-listed'] | Should -Be 'Compromised'
            $results['after-clean'] | Should -Be 'Approved'
            $results['after-records'] | Should -Be '2'

            $storeErrors = Get-WinEvent -FilterHashtable @{
                LogName      = 'Application'
                ProviderName = 'LithnetPasswordProtection'
                Id           = 9
                StartTime    = $probeStart
            } -ErrorAction SilentlyContinue

            # The preceding case logs store errors for its own store moments before this one starts
            $storeErrors | Where-Object { $_.Message -match [regex]::Escape($liveStore) } | Should -BeNullOrEmpty
        }

        It 'enforces the committed entries after a batch is interrupted and after it is retried' {
            $recoveryStore = Join-Path $script:n4TestRoot 'recovery-store'
            New-Item -ItemType Directory -Path $recoveryStore -Force | Out-Null
            Open-Store -Path $recoveryStore -ErrorAction Stop | Out-Null
            Add-CompromisedPassword -Value 'RecoveryCommittedSecret!2026' -ErrorAction Stop

            $passwordFolder = Join-Path $recoveryStore 'v3\p'
            Set-ItemProperty -Path $script:settingsKey -Name 'Store' -Value $recoveryStore -Type String

            # A single session has a batch fail part-way, then runs the same batch again
            $out = Invoke-IsolatedFilterScript -Body @"
    Open-Store -Path '$recoveryStore' | Out-Null

    # The pipeline fails after the entry has been staged, so the batch never completes
    try {
        & { 'RecoveryRetrySecret!2026'; throw 'The batch was interrupted' } | Add-CompromisedPassword
        Write-Output 'batch-interrupted=False'
    }
    catch {
        Write-Output 'batch-interrupted=True'
    }

    Write-Output ('interrupted-staging=' + @(Get-ChildItem -LiteralPath '$passwordFolder' -Filter '*.db.bin').Count)
    Write-Output ('interrupted-committed=' + (Test-Probe 'RecoveryCommittedSecret!2026'))
    Write-Output ('interrupted-aborted=' + (Test-Probe 'RecoveryRetrySecret!2026'))
    Write-Output ('interrupted-clean=' + (Test-Probe 'RecoveryCleanCandidate!2026'))

    'RecoveryRetrySecret!2026' | Add-CompromisedPassword

    Write-Output ('retried-staging=' + @(Get-ChildItem -LiteralPath '$passwordFolder' -Filter '*.db.bin').Count)
    Write-Output ('retried-committed=' + (Test-Probe 'RecoveryCommittedSecret!2026'))
    Write-Output ('retried-aborted=' + (Test-Probe 'RecoveryRetrySecret!2026'))
    Write-Output ('retried-clean=' + (Test-Probe 'RecoveryCleanCandidate!2026'))
"@
            $results = ConvertFrom-FilterScriptOutput -Output $out

            $results['batch-interrupted'] | Should -Be 'True'
            $results['interrupted-staging'] | Should -Be '0'
            $results['interrupted-committed'] | Should -Be 'Compromised'
            # The interrupted batch committed nothing
            $results['interrupted-aborted'] | Should -Be 'Approved'
            $results['interrupted-clean'] | Should -Be 'Approved'
            $results['retried-staging'] | Should -Be '0'
            $results['retried-committed'] | Should -Be 'Compromised'
            $results['retried-aborted'] | Should -Be 'Compromised'
            $results['retried-clean'] | Should -Be 'Approved'
        }
    }
}
