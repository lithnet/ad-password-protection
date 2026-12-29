BeforeAll {
    Import-Module LithnetPasswordProtection -ErrorAction Stop

    $script:defaultStorePath = 'C:\Password-Protection\store'
    $script:testRoot = Join-Path $env:TEMP ("lpp-path-resolution-" + [guid]::NewGuid().ToString('N'))
    $script:psLocation = Join-Path $script:testRoot 'ps-location'
    $script:processDirectory = Join-Path $script:testRoot 'process-directory'
    $script:relativeStore = Join-Path $script:psLocation 'store'

    New-Item -ItemType Directory -Path $script:relativeStore -Force | Out-Null
    New-Item -ItemType Directory -Path $script:processDirectory -Force | Out-Null

    # The same relative file name exists in both directories with different content.
    Set-Content -Path (Join-Path $script:psLocation 'words.txt') -Value 'tangerinepathprobe'
    Set-Content -Path (Join-Path $script:processDirectory 'words.txt') -Value 'decoypathprobe'

    $script:originalLocation = Get-Location
    $script:originalProcessDirectory = [Environment]::CurrentDirectory
    $script:originalStorePath = (Get-PasswordFilterConfig -ErrorAction Stop).StorePath

    # PowerShell does not keep the process working directory in step with Set-Location.
    [Environment]::CurrentDirectory = $script:processDirectory
    Set-Location -LiteralPath $script:psLocation
}

AfterAll {
    Set-Location -LiteralPath $script:originalLocation.ProviderPath
    [Environment]::CurrentDirectory = $script:originalProcessDirectory

    if ($script:originalStorePath) {
        Set-PasswordFilterConfig -StorePath $script:originalStorePath -ErrorAction SilentlyContinue | Out-Null
    }

    try { Open-Store -Path $script:defaultStorePath -ErrorAction Stop | Out-Null } catch { Write-Warning "Could not reopen the default store: $_" }
    Remove-Item -LiteralPath $script:testRoot -Recurse -Force -ErrorAction SilentlyContinue
}

Describe 'Path parameters resolve against the PowerShell location' {
    Context 'Set-PasswordFilterConfig -StorePath' {
        It 'saves a relative path as the fully qualified path' {
            $result = Set-PasswordFilterConfig -StorePath '.\store' -ErrorAction Stop
            $result.StorePath | Should -Be $script:relativeStore
            (Get-ItemProperty -Path 'HKLM:\SOFTWARE\Lithnet\PasswordFilter' -Name Store -ErrorAction Stop).Store | Should -Be $script:relativeStore
        }

        It 'reports the fully qualified path when a relative directory does not exist' {
            { Set-PasswordFilterConfig -StorePath '.\missing-store' -ErrorAction Stop } |
                Should -Throw -ExpectedMessage "*$(Join-Path $script:psLocation 'missing-store')*"
        }

        It 'rejects a path that is not a file system location' {
            { Set-PasswordFilterConfig -StorePath 'HKLM:\SOFTWARE' -ErrorAction Stop } | Should -Throw -ErrorId 'InvalidPath,*'
        }

        It 'leaves the saved path unchanged after a rejected value' {
            (Get-PasswordFilterConfig -ErrorAction Stop).StorePath | Should -Be $script:relativeStore
        }

        It 'keeps a fully qualified path unchanged' {
            $result = Set-PasswordFilterConfig -StorePath $script:originalStorePath -ErrorAction Stop
            $result.StorePath | Should -Be $script:originalStorePath
        }
    }

    Context 'Open-Store -Path' {
        It 'opens a relative path from the PowerShell location' {
            (Open-Store -Path '.\store' -ErrorAction Stop).StorePath | Should -Be $script:relativeStore
        }

        It 'does not create a store under the process working directory' {
            Test-Path -LiteralPath (Join-Path $script:processDirectory 'store') | Should -BeFalse
        }

        It 'rejects a path that is not a file system location' {
            { Open-Store -Path 'HKLM:\SOFTWARE' -ErrorAction Stop } | Should -Throw -ErrorId 'InvalidPath,*'
        }
    }

    Context 'Import-BannedWords -Filename' {
        BeforeAll {
            Open-Store -Path $script:relativeStore -ErrorAction Stop | Out-Null
            Import-BannedWords -Filename '.\words.txt' -ErrorAction Stop
        }

        It 'imports the file from the PowerShell location' {
            Test-IsBannedWord -Value 'tangerinepathprobe' -ErrorAction Stop | Should -BeTrue
        }

        It 'does not import the same-named file from the process working directory' {
            Test-IsBannedWord -Value 'decoypathprobe' -ErrorAction Stop | Should -BeFalse
        }

        It 'rejects a file name that is not a file system location' {
            { Import-BannedWords -Filename 'HKLM:\SOFTWARE' -ErrorAction Stop } | Should -Throw -ErrorId 'InvalidPath,*'
        }
    }
}
