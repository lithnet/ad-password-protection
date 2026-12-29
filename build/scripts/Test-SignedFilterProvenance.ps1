<#
.SYNOPSIS
    Verifies the Microsoft-signed password filter returned for this build, then stages it for packaging.

.DESCRIPTION
    The signed filter comes back from the Microsoft LSA signing portal through a manual upload, so nothing
    about the upload is trusted. The filter is staged for packaging only when all of the following hold:

    - The uploaded artifact is a single ZIP file that contains a single file named lithnetpwdf.dll.
    - The DLL has the same Authenticode image hash as the DLL in the CAB this build submitted for signing.
      The image hash covers the whole image except its signatures, so it proves Microsoft signed this
      build's filter and not a filter from another build or product.
    - Every signature on the DLL is valid.
    - The second signature, which the portal adds behind the Lithnet signature, chains to the pinned
      Microsoft root and carries the Windows Software Extension Verification usage that LSA protection
      requires. signtool matches the root by name, so no other trusted root may carry that name.
    - The destination folder is empty, so nothing else can be packaged in place of the verified DLL.

    Any failure throws. Run under Windows PowerShell: Get-AppLockerFileInformation returns an empty hash
    when it is loaded into PowerShell 7 through the compatibility session.
#>
#Requires -Version 5.1
#Requires -PSEdition Desktop

param(
    [Parameter(Mandatory)]
    [string]$SignedArtifactPath,

    [Parameter(Mandatory)]
    [string]$SubmittedCabPath,

    [Parameter(Mandatory)]
    [string]$DestinationPath,

    [string]$SignToolPath,

    # Microsoft Root Certificate Authority 2011
    [string]$MicrosoftRootThumbprint = '8F43288AD272F3103B6FB1428485EA3014C0BCFE',

    [string]$LsaSigningUsage = '1.3.6.1.4.1.311.10.3.26'
)

$ErrorActionPreference = 'Stop'
$filterName = 'lithnetpwdf.dll'

function Get-ImageHash([string]$Path)
{
    $hash = (Get-AppLockerFileInformation -Path $Path).Hash

    if (-not $hash -or $hash.HashType -ne 'SHA256' -or [string]::IsNullOrWhiteSpace($hash.HashDataString))
    {
        throw "Could not compute the Authenticode image hash of $Path"
    }

    return $hash.HashDataString
}

function Invoke-SignTool([string[]]$Arguments, [string]$FailureMessage)
{
    & $SignToolPath @Arguments | Write-Host

    if ($LASTEXITCODE -ne 0)
    {
        throw "$FailureMessage (signtool exit code $LASTEXITCODE)"
    }
}

if (-not $SignToolPath)
{
    $SignToolPath = Get-ChildItem "${env:ProgramFiles(x86)}\Windows Kits\10\bin\*\x64\signtool.exe" |
        Sort-Object { [version]$_.Directory.Parent.Name } -Descending |
        Select-Object -First 1 -ExpandProperty FullName
}

if (-not $SignToolPath -or -not (Test-Path $SignToolPath -PathType Leaf))
{
    throw 'signtool.exe was not found'
}

$trustedRoots = @(Get-ChildItem Cert:\LocalMachine\Root, Cert:\CurrentUser\Root)
$microsoftRoot = $trustedRoots | Where-Object Thumbprint -eq $MicrosoftRootThumbprint | Select-Object -First 1

if (-not $microsoftRoot)
{
    throw "The Microsoft root certificate $MicrosoftRootThumbprint is not trusted on this computer"
}

$microsoftRootName = $microsoftRoot.GetNameInfo('SimpleName', $false)

# signtool matches the root name as a case-insensitive substring of the subject
if ($trustedRoots | Where-Object { $_.Thumbprint -ne $MicrosoftRootThumbprint -and $_.Subject.IndexOf($microsoftRootName, [StringComparison]::OrdinalIgnoreCase) -ge 0 })
{
    throw "Another trusted root certificate has a subject that contains $microsoftRootName"
}

if (Test-Path $DestinationPath)
{
    if (Get-ChildItem $DestinationPath -Force)
    {
        throw "The destination folder $DestinationPath is not empty"
    }
}
else
{
    New-Item -ItemType Directory -Path $DestinationPath | Out-Null
}

$uploaded = @(Get-ChildItem $SignedArtifactPath -Recurse -Force -File)

if ($uploaded.Count -ne 1 -or $uploaded[0].Extension -ne '.zip')
{
    throw "Expected the signed filter artifact to hold one ZIP file, but found: $($uploaded.Name -join ', ')"
}

$workPath = Join-Path ([IO.Path]::GetTempPath()) "lpp-signed-filter-$([guid]::NewGuid().ToString('N'))"
$signedPath = Join-Path $workPath 'signed'
$submittedDll = Join-Path $workPath "submitted-$filterName"
New-Item -ItemType Directory -Path $signedPath | Out-Null

try
{
    Expand-Archive -Path $uploaded[0].FullName -DestinationPath $signedPath
    $extracted = @(Get-ChildItem $signedPath -Recurse -Force -File)

    if ($extracted.Count -ne 1 -or $extracted[0].Name -ne $filterName)
    {
        throw "Expected $($uploaded[0].Name) to hold only $filterName, but found: $($extracted.Name -join ', ')"
    }

    $signedDll = $extracted[0].FullName

    & expand.exe $SubmittedCabPath $submittedDll | Out-Null

    if ($LASTEXITCODE -ne 0 -or -not (Test-Path $submittedDll -PathType Leaf))
    {
        throw "Could not extract the submitted filter from $SubmittedCabPath"
    }

    $submittedHash = Get-ImageHash $submittedDll
    $signedHash = Get-ImageHash $signedDll
    Write-Host "Submitted filter image hash: $submittedHash"
    Write-Host "Signed filter image hash:    $signedHash"

    if ($signedHash -ne $submittedHash)
    {
        throw 'The signed filter is not the filter this build submitted for signing'
    }

    Invoke-SignTool @('verify', '/pa', '/all', '/v', $signedDll) 'The signed filter has a signature that is not valid'
    Invoke-SignTool @('verify', '/pa', '/ds', '1', '/r', $microsoftRootName, '/u', $LsaSigningUsage, $signedDll) 'The signed filter does not carry the Microsoft LSA signature'

    Copy-Item $signedDll (Join-Path $DestinationPath $filterName)

    if ((Get-FileHash (Join-Path $DestinationPath $filterName) -Algorithm SHA256).Hash -ne (Get-FileHash $signedDll -Algorithm SHA256).Hash)
    {
        throw 'The staged filter does not match the verified filter'
    }

    Write-Host "Staged the verified filter (SHA256 $((Get-FileHash $signedDll -Algorithm SHA256).Hash)) in $DestinationPath"
}
finally
{
    Remove-Item $workPath -Recurse -Force -ErrorAction SilentlyContinue
}
