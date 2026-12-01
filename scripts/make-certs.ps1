<#
.SYNOPSIS
  gh_proxy local root CA and leaf certificate manager.

.DESCRIPTION
  Creates (or removes) the local root CA and the CN=github.com leaf
  certificate used by gh_proxy for local TLS interception. The leaf SAN list
  covers github.com plus the optional GitHub asset domains.

  Modes:
    Install    Create CA + leaf, export CA (cer/pem), optionally trust the CA.
    Status     Print current state as KEY=VALUE lines.
    Uninstall  Remove our CA (My + Root) and leaf (My), delete state files.

  Scope Machine writes to LocalMachine stores (requires administrator).
  Scope User writes to CurrentUser stores (no elevation, for tests).

  -SkipTrust never imports the CA into the Root store. This is intended for
  automated tests; without trust browsers will reject the intercepted certs.

  All output is ASCII KEY=VALUE lines. On failure "ERROR=..." is printed and
  the exit code is 1.

.EXAMPLE
  powershell -NoProfile -ExecutionPolicy Bypass -File scripts/make-certs.ps1
      -Mode Install -Scope Machine

.EXAMPLE
  powershell -NoProfile -ExecutionPolicy Bypass -File scripts/make-certs.ps1
      -Mode Install -Scope User -SkipTrust -StateDir tests/tmp/certs -Force
#>
[CmdletBinding()]
param(
    [ValidateSet('Install', 'Uninstall', 'Status')]
    [string]$Mode = 'Install',

    [ValidateSet('Machine', 'User')]
    [string]$Scope = 'Machine',

    [string]$StateDir = "$env:ProgramData\gh_proxy",

    [switch]$Force,

    [switch]$SkipTrust,

    [int]$LeafDays = 397,

    [int]$CaYears = 10
)

$ErrorActionPreference = 'Stop'

# --- constants -------------------------------------------------------------
$CaSubject = 'CN=gh_proxy Local Root CA (github.com)'
$LeafSubject = 'CN=github.com'
$LeafDnsNames = @(
    'github.com',
    'www.github.com',
    'github.githubassets.com',
    'avatars.githubusercontent.com',
    'camo.githubusercontent.com'
)
$LeafDnsNamesText = $LeafDnsNames -join ','
$StateFileName = 'cert_state.txt'
$CaCerName = 'gh_proxy_ca.cer'
$CaPemName = 'gh_proxy_ca.pem'
$StateKeys = @(
    'SCOPE', 'CA_SUBJECT', 'CA_THUMBPRINT', 'LEAF_SUBJECT', 'LEAF_THUMBPRINT',
    'LEAF_NOT_AFTER', 'LEAF_DNS_NAMES', 'CA_PEM', 'CA_CER', 'CA_CREATED', 'TRUSTED'
)

# --- small helpers ---------------------------------------------------------

function Test-IsAdministrator {
    $identity = [System.Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object System.Security.Principal.WindowsPrincipal($identity)
    return $principal.IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Read-StateFile {
    $values = @{}
    if (Test-Path -LiteralPath $StateFile) {
        foreach ($line in [System.IO.File]::ReadAllLines($StateFile)) {
            $text = $line.Trim()
            if ($text.Length -eq 0) { continue }
            if ($text.StartsWith('#')) { continue }
            $index = $text.IndexOf('=')
            if ($index -le 0) { continue }
            $key = $text.Substring(0, $index).Trim()
            $value = $text.Substring($index + 1).Trim()
            $values[$key] = $value
        }
    }
    return $values
}

function Get-Value {
    param([hashtable]$Values, [string]$Key)
    if ($null -eq $Values) { return '' }
    if (-not $Values.ContainsKey($Key)) { return '' }
    return [string]$Values[$Key]
}

function Publish-State {
    param([hashtable]$Values)
    $lines = New-Object System.Collections.Generic.List[string]
    foreach ($key in $StateKeys) {
        if ($Values.ContainsKey($key)) {
            $lines.Add([string]$key + '=' + [string]$Values[$key])
        }
    }
    $newLine = [Environment]::NewLine
    $text = ($lines -join $newLine) + $newLine
    if (Test-Path -LiteralPath $StateDir) {
        [System.IO.File]::WriteAllText($StateFile, $text, [System.Text.Encoding]::ASCII)
    }
    foreach ($line in $lines) { Write-Output $line }
}

function Write-CaPemFile {
    param($Cert, [string]$Path)
    $base64 = [Convert]::ToBase64String($Cert.RawData)
    $builder = New-Object System.Text.StringBuilder
    [void]$builder.AppendLine('-----BEGIN CERTIFICATE-----')
    $index = 0
    while ($index -lt $base64.Length) {
        $count = [Math]::Min(64, $base64.Length - $index)
        [void]$builder.AppendLine($base64.Substring($index, $count))
        $index += 64
    }
    [void]$builder.AppendLine('-----END CERTIFICATE-----')
    [System.IO.File]::WriteAllText($Path, $builder.ToString(), [System.Text.Encoding]::ASCII)
}

function Get-StoreCerts {
    param([string]$StorePath)
    return @(Get-ChildItem -Path $StorePath -ErrorAction SilentlyContinue)
}

function Get-ExistingLeaf {
    param([hashtable]$State)
    $certs = @(Get-StoreCerts -StorePath $MyStorePath | Where-Object {
        $_.Subject -eq $LeafSubject -and
        $_.Issuer -like '*gh_proxy Local Root CA*' -and
        $_.HasPrivateKey -and
        $_.NotAfter -gt (Get-Date)
    })
    if ($certs.Count -eq 0) { return $null }
    $stateThumb = Get-Value -Values $State -Key 'LEAF_THUMBPRINT'
    if ($stateThumb.Length -gt 0) {
        foreach ($cert in $certs) {
            if ($cert.Thumbprint -eq $stateThumb) { return $cert }
        }
    }
    return $certs[0]
}

function Find-CaCert {
    param([hashtable]$State)
    $thumb = Get-Value -Values $State -Key 'CA_THUMBPRINT'
    if ($thumb.Length -gt 0) {
        foreach ($storePath in @($MyStorePath, $RootStorePath)) {
            foreach ($cert in (Get-StoreCerts -StorePath $storePath)) {
                if ($cert.Thumbprint -eq $thumb) { return $cert }
            }
        }
    }
    foreach ($storePath in @($MyStorePath, $RootStorePath)) {
        foreach ($cert in (Get-StoreCerts -StorePath $storePath)) {
            if ($cert.Subject -eq $CaSubject) { return $cert }
        }
    }
    return $null
}

function Test-CaInRoot {
    param([hashtable]$State)
    $thumb = Get-Value -Values $State -Key 'CA_THUMBPRINT'
    foreach ($cert in (Get-StoreCerts -StorePath $RootStorePath)) {
        if ($thumb.Length -gt 0 -and $cert.Thumbprint -eq $thumb) { return $true }
        if ($cert.Subject -eq $CaSubject) { return $true }
    }
    return $false
}

function Remove-CertThumb {
    param([string]$StorePath, [string]$Thumbprint)
    if ([string]::IsNullOrWhiteSpace($Thumbprint)) { return }
    $path = $StorePath + '\' + $Thumbprint
    if (-not (Test-Path -LiteralPath $path)) { return }
    try {
        Remove-Item -LiteralPath $path -Force -ErrorAction Stop
    } catch {
        Write-Output ('WARN=cannot remove certificate ' + $path + ': ' + $_.Exception.Message)
    }
}

function Remove-StateFile {
    param([string]$Path)
    if (-not (Test-Path -LiteralPath $Path)) { return }
    try {
        Remove-Item -LiteralPath $Path -Force -ErrorAction Stop
    } catch {
        Write-Output ('WARN=cannot remove file ' + $Path + ': ' + $_.Exception.Message)
    }
}

function Remove-OurCertificates {
    param([hashtable]$State)
    $leafThumbs = New-Object System.Collections.Generic.List[string]
    $caThumbs = New-Object System.Collections.Generic.List[string]

    # Thumbprints recorded in the state file first.
    $leafStateThumb = Get-Value -Values $State -Key 'LEAF_THUMBPRINT'
    if ($leafStateThumb.Length -gt 0) { $leafThumbs.Add($leafStateThumb) }
    $caStateThumb = Get-Value -Values $State -Key 'CA_THUMBPRINT'
    if ($caStateThumb.Length -gt 0) { $caThumbs.Add($caStateThumb) }

    # Subject/issuer fallback, restricted to certificates we created.
    foreach ($cert in (Get-StoreCerts -StorePath $MyStorePath)) {
        if ($cert.Subject -eq $LeafSubject -and $cert.Issuer -like '*gh_proxy Local Root CA*') {
            $leafThumbs.Add($cert.Thumbprint)
        }
        if ($cert.Subject -eq $CaSubject) {
            $caThumbs.Add($cert.Thumbprint)
        }
    }
    foreach ($cert in (Get-StoreCerts -StorePath $RootStorePath)) {
        if ($cert.Subject -eq $CaSubject) {
            $caThumbs.Add($cert.Thumbprint)
        }
    }

    foreach ($thumb in $leafThumbs) {
        Remove-CertThumb -StorePath $MyStorePath -Thumbprint $thumb
    }
    foreach ($thumb in $caThumbs) {
        Remove-CertThumb -StorePath $RootStorePath -Thumbprint $thumb
        Remove-CertThumb -StorePath $MyStorePath -Thumbprint $thumb
    }

    foreach ($file in @($CaCerPath, $CaPemPath, $StateFile)) {
        Remove-StateFile -Path $file
    }
}

function Write-RefreshedState {
    param([hashtable]$State, $Leaf, $Ca, [bool]$Trusted)
    $values = @{}
    $values['SCOPE'] = $Scope
    $values['CA_SUBJECT'] = $CaSubject

    $caThumb = Get-Value -Values $State -Key 'CA_THUMBPRINT'
    if ($caThumb.Length -eq 0 -and $null -ne $Ca) { $caThumb = $Ca.Thumbprint }
    $values['CA_THUMBPRINT'] = $caThumb
    $values['LEAF_SUBJECT'] = $LeafSubject
    $values['LEAF_THUMBPRINT'] = $Leaf.Thumbprint
    $values['LEAF_NOT_AFTER'] = $Leaf.NotAfter.ToUniversalTime().ToString('o')
    $values['LEAF_DNS_NAMES'] = $LeafDnsNamesText
    $values['CA_PEM'] = $CaPemPath
    $values['CA_CER'] = $CaCerPath
    $created = Get-Value -Values $State -Key 'CA_CREATED'
    $values['CA_CREATED'] = $created
    if ($Trusted) { $values['TRUSTED'] = '1' } else { $values['TRUSTED'] = '0' }
    Publish-State -Values $values
}

# --- modes -----------------------------------------------------------------

function Invoke-Install {
    if (-not (Test-Path -LiteralPath $StateDir)) {
        New-Item -ItemType Directory -Force -Path $StateDir | Out-Null
    }

    $state = Read-StateFile
    $existingLeaf = Get-ExistingLeaf -State $state
    $stateExists = Test-Path -LiteralPath $StateFile
    $dnsNamesOk = ((Get-Value -Values $state -Key 'LEAF_DNS_NAMES') -eq $LeafDnsNamesText)

    if (($null -ne $existingLeaf) -and $stateExists -and $dnsNamesOk -and (-not $Force)) {
        $trusted = Test-CaInRoot -State $state
        $caCert = Find-CaCert -State $state
        if (-not $trusted -and -not $SkipTrust) {
            if ($null -ne $caCert) {
                if (-not (Test-Path -LiteralPath $CaCerPath)) {
                    Export-Certificate -Cert $caCert -FilePath $CaCerPath -Type CERT | Out-Null
                }
            }
            if (Test-Path -LiteralPath $CaCerPath) {
                Import-Certificate -FilePath $CaCerPath -CertStoreLocation $RootStorePath | Out-Null
                $trusted = Test-CaInRoot -State $state
            }
        }
        if ($trusted -or $SkipTrust) {
            # Make sure the exported CA files are still present when possible.
            if ($null -ne $caCert) {
                if (-not (Test-Path -LiteralPath $CaCerPath)) {
                    Export-Certificate -Cert $caCert -FilePath $CaCerPath -Type CERT | Out-Null
                }
                if (-not (Test-Path -LiteralPath $CaPemPath)) {
                    Write-CaPemFile -Cert $caCert -Path $CaPemPath
                }
            }
            Write-RefreshedState -State $state -Leaf $existingLeaf -Ca $caCert -Trusted $trusted
            Write-Output 'REUSED=1'
            return
        }
    }

    Remove-OurCertificates -State $state
    Write-Output 'STATUS=creating'

    $now = Get-Date
    $caParams = @{
        Type = 'Custom'
        Subject = $CaSubject
        KeyUsage = @('CertSign', 'CRLSign', 'DigitalSignature')
        KeyLength = 3072
        HashAlgorithm = 'SHA256'
        KeyExportPolicy = 'NonExportable'
        NotAfter = $now.AddYears($CaYears)
        TextExtension = @('2.5.29.19={critical}{text}ca=1&pathlength=0')
        CertStoreLocation = $MyStorePath
    }
    $ca = New-SelfSignedCertificate @caParams
    if ($null -eq $ca) { throw 'Failed to create the local root CA certificate.' }

    $leafParams = @{
        Type = 'Custom'
        Subject = $LeafSubject
        DnsName = $LeafDnsNames
        Signer = $ca
        KeyUsage = @('DigitalSignature', 'KeyEncipherment')
        KeyLength = 2048
        HashAlgorithm = 'SHA256'
        KeyExportPolicy = 'NonExportable'
        NotAfter = $now.AddDays($LeafDays)
        TextExtension = @('2.5.29.19={critical}{text}ca=0', '2.5.29.37={text}1.3.6.1.5.5.7.3.1')
        CertStoreLocation = $MyStorePath
    }
    $leaf = New-SelfSignedCertificate @leafParams
    if ($null -eq $leaf) { throw 'Failed to create the CN=github.com leaf certificate.' }

    Export-Certificate -Cert $ca -FilePath $CaCerPath -Type CERT | Out-Null
    Write-CaPemFile -Cert $ca -Path $CaPemPath

    $trusted = $false
    if (-not $SkipTrust) {
        if (-not (Test-CaInRoot -State @{ CA_THUMBPRINT = $ca.Thumbprint })) {
            Import-Certificate -FilePath $CaCerPath -CertStoreLocation $RootStorePath | Out-Null
        }
        $trusted = Test-CaInRoot -State @{ CA_THUMBPRINT = $ca.Thumbprint }
    }

    # The CA private key is only needed while signing; drop it from My.
    Remove-Item -LiteralPath ($MyStorePath + '\' + $ca.Thumbprint) -Force -ErrorAction SilentlyContinue

    $values = @{}
    $values['SCOPE'] = $Scope
    $values['CA_SUBJECT'] = $CaSubject
    $values['CA_THUMBPRINT'] = $ca.Thumbprint
    $values['LEAF_SUBJECT'] = $LeafSubject
    $values['LEAF_THUMBPRINT'] = $leaf.Thumbprint
    $values['LEAF_NOT_AFTER'] = $leaf.NotAfter.ToUniversalTime().ToString('o')
    $values['LEAF_DNS_NAMES'] = $LeafDnsNamesText
    $values['CA_PEM'] = $CaPemPath
    $values['CA_CER'] = $CaCerPath
    $values['CA_CREATED'] = $now.ToString('o')
    if ($trusted) { $values['TRUSTED'] = '1' } else { $values['TRUSTED'] = '0' }
    Publish-State -Values $values
    Write-Output 'INSTALLED=1'
}

function Invoke-Status {
    $state = Read-StateFile
    $stateExists = Test-Path -LiteralPath $StateFile
    $leaf = Get-ExistingLeaf -State $state
    $ca = Find-CaCert -State $state
    $trusted = Test-CaInRoot -State $state

    $caThumb = Get-Value -Values $state -Key 'CA_THUMBPRINT'
    if ($caThumb.Length -eq 0 -and $null -ne $ca) { $caThumb = $ca.Thumbprint }
    $leafThumb = Get-Value -Values $state -Key 'LEAF_THUMBPRINT'
    if ($leafThumb.Length -eq 0 -and $null -ne $leaf) { $leafThumb = $leaf.Thumbprint }

    Write-Output ('SCOPE=' + $Scope)
    Write-Output ('STATE_FILE=' + $StateFile)
    if ($stateExists) { Write-Output 'STATE_EXISTS=1' } else { Write-Output 'STATE_EXISTS=0' }
    Write-Output ('CA_SUBJECT=' + $CaSubject)
    Write-Output ('CA_THUMBPRINT=' + $caThumb)
    if ($null -ne $ca) { Write-Output 'CA_PRESENT=1' } else { Write-Output 'CA_PRESENT=0' }
    if ($null -ne $leaf) { Write-Output 'LEAF_PRESENT=1' } else { Write-Output 'LEAF_PRESENT=0' }
    if ($null -ne $leaf) {
        Write-Output ('LEAF_NOT_AFTER=' + $leaf.NotAfter.ToUniversalTime().ToString('o'))
    } else {
        Write-Output ('LEAF_NOT_AFTER=' + (Get-Value -Values $state -Key 'LEAF_NOT_AFTER'))
    }
    Write-Output ('LEAF_DNS_NAMES=' + (Get-Value -Values $state -Key 'LEAF_DNS_NAMES'))
    if ($trusted) { Write-Output 'CA_IN_ROOT=1' } else { Write-Output 'CA_IN_ROOT=0' }
    if ($trusted) { Write-Output 'TRUSTED=1' } else { Write-Output 'TRUSTED=0' }
}

function Invoke-Uninstall {
    $state = Read-StateFile
    Remove-OurCertificates -State $state
    $remainingLeaf = Get-ExistingLeaf -State $state
    $remainingCa = Find-CaCert -State $state
    $stateRemains = Test-Path -LiteralPath $StateFile
    if (($null -ne $remainingLeaf) -or ($null -ne $remainingCa) -or $stateRemains) {
        throw 'Failed to remove all gh_proxy certificates or state files; a certificate may be in use by another process.'
    }
    Write-Output 'STATE=removed'
    Remove-Item -LiteralPath $StateDir -Force -ErrorAction SilentlyContinue
}

# --- main ------------------------------------------------------------------

try {
    if (-not [System.IO.Path]::IsPathRooted($StateDir)) {
        $StateDir = [System.IO.Path]::Combine((Get-Location).Path, $StateDir)
    }
    $StateDir = [System.IO.Path]::GetFullPath($StateDir)
    $StateFile = [System.IO.Path]::Combine($StateDir, $StateFileName)
    $CaCerPath = [System.IO.Path]::Combine($StateDir, $CaCerName)
    $CaPemPath = [System.IO.Path]::Combine($StateDir, $CaPemName)
    if ($Scope -eq 'Machine') { $StoreScope = 'LocalMachine' } else { $StoreScope = 'CurrentUser' }
    $MyStorePath = 'Cert:\' + $StoreScope + '\My'
    $RootStorePath = 'Cert:\' + $StoreScope + '\Root'

    if ($Scope -eq 'Machine' -and -not (Test-IsAdministrator)) {
        throw 'Scope Machine requires administrator privileges. Run PowerShell as Administrator or use -Scope User.'
    }

    switch ($Mode) {
        'Install'   { Invoke-Install }
        'Status'    { Invoke-Status }
        'Uninstall' { Invoke-Uninstall }
    }
    exit 0
} catch {
    Write-Output ('ERROR=' + $_.Exception.Message)
    $failingLine = $_.InvocationInfo.ScriptLineNumber
    $failingText = $_.InvocationInfo.Line
    if ($null -ne $failingText) { $failingText = $failingText.Trim() }
    Write-Output ('ERROR_AT=' + $failingLine + ':' + $failingText)
    exit 1
}
