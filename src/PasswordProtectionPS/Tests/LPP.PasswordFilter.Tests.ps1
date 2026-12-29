BeforeAll {
    Import-Module LithnetPasswordProtection -ErrorAction Stop
    Import-Module ActiveDirectory -ErrorAction Stop
    Open-Store -Path 'C:\Password-Protection\store' -ErrorAction Stop
    Import-CompromisedPasswords -Filename (Join-Path $PSScriptRoot 'TestData\test-passwords.txt') -ErrorAction Stop
    Import-BannedWords -Filename (Join-Path $PSScriptRoot 'TestData\test-banned-words.txt') -ErrorAction Stop

    $script:testUser1 = 'TestUser1'
    $script:domainDns = (Get-ADDomain).DNSRoot
    $script:bootTime = (Get-CimInstance Win32_OperatingSystem).LastBootUpTime
}

Describe 'LSASS password filter' {
    Context 'filter registration' {
        It 'is listed in LSA Notification Packages' {
            $packages = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' -ErrorAction Stop).'Notification Packages'
            $packages | Should -Contain 'lithnetpwdf'
        }

        It 'is reported as registered by Get-PasswordFilterConfig' {
            $config = Get-PasswordFilterConfig -ErrorAction Stop
            $config.IsFilterRegistered | Should -BeTrue
        }
    }

    Context 'filter DLL' {
        It 'has lithnetpwdf.dll in System32' {
            $dllPath = Join-Path $env:SystemRoot 'System32\lithnetpwdf.dll'
            Test-Path $dllPath | Should -BeTrue
        }

        It 'logged initialization event since boot' -Skip:($env:LPP_DEVMODE -eq 'true') {
            $initEvent = Get-WinEvent -FilterHashtable @{
                ProviderName = 'LithnetPasswordProtection'
                Id           = 3
                StartTime    = $script:bootTime
            } -MaxEvents 1 -ErrorAction SilentlyContinue

            $initEvent | Should -Not -BeNullOrEmpty -Because 'LSASS should have loaded lithnetpwdf.dll and logged MSG_AGENT_INITIALIZED (event ID 3)'
        }
    }

    Context 'password change enforcement' -Skip:($env:LPP_DEVMODE -eq 'true') {
        It 'rejects a compromised password' {
            $cleanPassword = ConvertTo-SecureString 'Tmp$etup!Pwd4Test' -AsPlainText -Force
            Set-ADAccountPassword -Identity $script:testUser1 -Reset -NewPassword $cleanPassword -Server $script:domainDns -ErrorAction Stop

            $compromisedPassword = ConvertTo-SecureString 'KnownPassword123!' -AsPlainText -Force
            {
                Set-ADAccountPassword -Identity $script:testUser1 -Reset -NewPassword $compromisedPassword -Server $script:domainDns -ErrorAction Stop
            } | Should -Throw
        }

        It 'rejects a banned-word-based password' {
            $bannedPassword = ConvertTo-SecureString 'lithnet123!' -AsPlainText -Force
            {
                Set-ADAccountPassword -Identity $script:testUser1 -Reset -NewPassword $bannedPassword -Server $script:domainDns -ErrorAction Stop
            } | Should -Throw
        }

        It 'accepts a clean complex password' {
            $cleanPassword = ConvertTo-SecureString 'V@lid8edCle@nPwd!2026' -AsPlainText -Force
            {
                Set-ADAccountPassword -Identity $script:testUser1 -Reset -NewPassword $cleanPassword -Server $script:domainDns -ErrorAction Stop
            } | Should -Not -Throw
        }
    }

    Context 'event log' {
        It 'has no LPP errors in the Application log since boot' {
            $errors = Get-WinEvent -FilterHashtable @{
                LogName   = 'Application'
                Level     = 2
                StartTime = $script:bootTime
            } -ErrorAction SilentlyContinue | Where-Object { $_.ProviderName -match 'lithnet|passwordprotection|lithnetpwdf' }

            $errors | Should -BeNullOrEmpty
        }

        It 'has no LPP errors in the System log since boot' {
            $errors = Get-WinEvent -FilterHashtable @{
                LogName   = 'System'
                Level     = 2
                StartTime = $script:bootTime
            } -ErrorAction SilentlyContinue | Where-Object { $_.ProviderName -match 'lithnet|passwordprotection|lithnetpwdf' }

            $errors | Should -BeNullOrEmpty
        }
    }

    Context 'policy failure containment' {
        BeforeAll {
            $script:rootPolicyPath = 'HKLM:\Software\Policies\Lithnet\PasswordFilter'
            $script:defaultPolicyPath = 'HKLM:\Software\Policies\Lithnet\PasswordFilter\default'

            function script:Clear-PolicyFailureTestSettings {
                foreach ($name in @('RegexApprove', 'RegexReject', 'ValidatePasswordDoesntContainAccountName')) {
                    Remove-ItemProperty -Path $script:defaultPolicyPath -Name $name -ErrorAction SilentlyContinue
                }

                foreach ($name in @('AllowPasswordSetOnError', 'AllowPasswordChangeOnError')) {
                    Remove-ItemProperty -Path $script:rootPolicyPath -Name $name -ErrorAction SilentlyContinue
                }
            }

            function script:Get-NtlmRangePrefix {
                param([Parameter(Mandatory = $true)][string]$Value)

                $md4 = [Microsoft.Protocols.TestTools.StackSdk.Security.Cryptographic.MD4CryptoServiceProvider]::new()
                try {
                    $bytes = [System.Text.Encoding]::Unicode.GetBytes($Value)
                    $hash = $md4.ComputeHash($bytes)
                    return ('{0:X2}{1:X2}' -f $hash[0], $hash[1])
                }
                finally {
                    $md4.Dispose()
                }
            }
        }

        BeforeEach {
            Clear-PolicyFailureTestSettings
        }

        AfterEach {
            Clear-PolicyFailureTestSettings
        }

        AfterAll {
            Clear-PolicyFailureTestSettings
        }

        It 'continues evaluating compromised, banned-word, and account-name checks when RegexApprove is invalid' {
            Set-ItemProperty -Path $script:defaultPolicyPath -Name 'RegexApprove' -Value '^(abc' -Type String
            Set-ItemProperty -Path $script:defaultPolicyPath -Name 'ValidatePasswordDoesntContainAccountName' -Value 1 -Type DWord

            $compromised = Get-PasswordFilterResult -Password 'KnownPassword123!' -Username 'testuser' -Fullname 'Test User' -IsSetOperation $true -ErrorAction Stop
            $compromised.ToString() | Should -Be 'Compromised'

            $bannedWord = Get-PasswordFilterResult -Password 'lithnet123!' -Username 'testuser' -Fullname 'Test User' -IsSetOperation $true -ErrorAction Stop
            $bannedWord.ToString() | Should -Be 'BannedNormalizedWord'

            $accountMatch = Get-PasswordFilterResult -Password 'Mytestuser99!' -Username 'testuser' -Fullname 'Test User' -IsSetOperation $true -ErrorAction Stop
            $accountMatch.ToString() | Should -Be 'ContainsAccountName'
        }

        It 'fails closed with FilterError and logs an actionable check-specific Application error event when RegexApprove is invalid' {
            $checkStart = (Get-Date).AddSeconds(-1)
            Set-ItemProperty -Path $script:rootPolicyPath -Name 'AllowPasswordSetOnError' -Value 1 -Type DWord
            Set-ItemProperty -Path $script:rootPolicyPath -Name 'AllowPasswordChangeOnError' -Value 1 -Type DWord
            Set-ItemProperty -Path $script:defaultPolicyPath -Name 'RegexApprove' -Value '^(abc' -Type String

            $result = Get-PasswordFilterResult -Password 'ABCxyz!@#789qwerty' -Username 'PolicyDiagUser' -Fullname 'Policy Diag User' -IsSetOperation $true -ErrorAction Stop
            $result.ToString() | Should -Be 'FilterError'

            $diagEvents = @(Get-WinEvent -FilterHashtable @{
                LogName      = 'Application'
                ProviderName = 'LithnetPasswordProtection'
                Level        = 2
                StartTime    = $checkStart
            } -ErrorAction SilentlyContinue | Where-Object {
                $_.Message -match 'RegexApprove' -and $_.Message -match 'PolicyDiagUser' -and $_.Message -match 'failed closed'
            })

            $diagEvents.Count | Should -BeGreaterThan 0
        }

        It 'fails closed on an unsupported .NET lookbehind in RegexReject while still enforcing store checks' {
            Set-ItemProperty -Path $script:defaultPolicyPath -Name 'RegexReject' -Value '(?<=a)b' -Type String

            $compromised = Get-PasswordFilterResult -Password 'KnownPassword123!' -Username 'testuser' -Fullname 'Test User' -IsSetOperation $false -ErrorAction Stop
            $compromised.ToString() | Should -Be 'Compromised'

            $clean = Get-PasswordFilterResult -Password 'ABCxyz!@#789qwerty' -Username 'testuser' -Fullname 'Test User' -IsSetOperation $false -ErrorAction Stop
            $clean.ToString() | Should -Be 'FilterError'
        }

        It 'fails closed on a corrupted password-store range file while still enforcing banned-word checks' {
            $bannedCandidate = 'lithnet998877#'
            $cleanCandidate = 'CleanUniqueProbe998877#'
            $storePasswordDir = 'C:\Password-Protection\store\v3\p'

            $corruptBannedRange = Join-Path $storePasswordDir ("{0}.db" -f (Get-NtlmRangePrefix -Value $bannedCandidate))
            $corruptCleanRange = Join-Path $storePasswordDir ("{0}.db" -f (Get-NtlmRangePrefix -Value $cleanCandidate))

            (Test-Path -LiteralPath $corruptBannedRange) | Should -BeFalse
            (Test-Path -LiteralPath $corruptCleanRange) | Should -BeFalse

            $createdFiles = New-Object System.Collections.Generic.List[string]
            try {
                [byte[]]$corruptBytes = @(0x5A) * 13
                [System.IO.File]::WriteAllBytes($corruptBannedRange, $corruptBytes)
                $createdFiles.Add($corruptBannedRange)
                [System.IO.File]::WriteAllBytes($corruptCleanRange, $corruptBytes)
                $createdFiles.Add($corruptCleanRange)

                $checkStart = (Get-Date).AddSeconds(-1)

                $bannedResult = Get-PasswordFilterResult -Password $bannedCandidate -Username 'StoreDiagUser' -Fullname 'Store Diag User' -IsSetOperation $true -ErrorAction Stop
                $bannedResult.ToString() | Should -Be 'BannedNormalizedWord'

                $cleanResult = Get-PasswordFilterResult -Password $cleanCandidate -Username 'StoreDiagUser' -Fullname 'Store Diag User' -IsSetOperation $true -ErrorAction Stop
                $cleanResult.ToString() | Should -Be 'FilterError'

                $storeEvents = @(Get-WinEvent -FilterHashtable @{
                    LogName      = 'Application'
                    ProviderName = 'LithnetPasswordProtection'
                    Level        = 2
                    StartTime    = $checkStart
                } -ErrorAction SilentlyContinue | Where-Object {
                    $_.Message -match 'BannedPasswordStore' -and $_.Message -match 'StoreDiagUser' -and $_.Message -match 'failed closed'
                })

                $storeEvents.Count | Should -BeGreaterThan 0
            }
            finally {
                foreach ($file in $createdFiles) {
                    if (Test-Path -LiteralPath $file) {
                        Remove-Item -LiteralPath $file -Force -ErrorAction SilentlyContinue
                    }
                }
            }
        }

        It 'rejects live AD password resets fail-closed under invalid policy even with AllowPasswordSetOnError enabled' -Skip:($env:LPP_DEVMODE -eq 'true') {
            $resetStart = (Get-Date).AddSeconds(-1)
            Set-ItemProperty -Path $script:rootPolicyPath -Name 'AllowPasswordSetOnError' -Value 1 -Type DWord
            Set-ItemProperty -Path $script:defaultPolicyPath -Name 'RegexApprove' -Value '^(abc' -Type String

            try {
                $freshCandidate = ConvertTo-SecureString 'S1gnedF@ilCl0sedProbe!2026' -AsPlainText -Force
                {
                    Set-ADAccountPassword -Identity $script:testUser1 -Reset -NewPassword $freshCandidate -Server $script:domainDns -ErrorAction Stop
                } | Should -Throw

                $errorEvents = @(Get-WinEvent -FilterHashtable @{
                    LogName      = 'Application'
                    ProviderName = 'LithnetPasswordProtection'
                    Level        = 2
                    StartTime    = $resetStart
                } -ErrorAction SilentlyContinue | Where-Object {
                    $_.Message -match 'RegexApprove' -and $_.Message -match ([regex]::Escape($script:testUser1)) -and $_.Message -match 'failed closed'
                })

                $errorEvents.Count | Should -BeGreaterThan 0

                $rejectionEvents = @(Get-WinEvent -FilterHashtable @{
                    LogName      = 'Application'
                    ProviderName = 'LithnetPasswordProtection'
                    Id           = 8193
                    StartTime    = $resetStart
                } -ErrorAction SilentlyContinue)

                $rejectionEvents.Count | Should -BeGreaterThan 0
            }
            finally {
                Clear-PolicyFailureTestSettings
            }

            $recoveryPassword = ConvertTo-SecureString 'R3cov3redCle@nPwd!2026' -AsPlainText -Force
            {
                Set-ADAccountPassword -Identity $script:testUser1 -Reset -NewPassword $recoveryPassword -Server $script:domainDns -ErrorAction Stop
            } | Should -Not -Throw
        }
    }
}
