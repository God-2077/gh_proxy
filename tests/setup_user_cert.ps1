# Creates a test-only CN=github.com leaf certificate in Cert:\CurrentUser\My so
# that gh_proxy.exe --cert-store user can serve TLS MITM without admin rights.
#
#   powershell -NoProfile -ExecutionPolicy Bypass -File tests/setup_user_cert.ps1
#   powershell -NoProfile -ExecutionPolicy Bypass -File tests/setup_user_cert.ps1 -Cleanup
#
# Only test material is touched: a self-signed CN=github.com cert in the current
# user's personal store. The machine store, the Root store and hosts are not
# modified.

param(
  [switch]$Cleanup
)

$ErrorActionPreference = 'Stop'
$subject = 'CN=github.com'

function Get-TestCertificates {
  Get-ChildItem -Path Cert:\CurrentUser\My | Where-Object {
    ($_.Subject -eq $subject) -and ($_.Issuer -eq $subject)
  }
}

if ($Cleanup) {
  $certificates = @(Get-TestCertificates)
  foreach ($certificate in $certificates) {
    $storePath = 'Cert:\CurrentUser\My\' + $certificate.Thumbprint
    Remove-Item -Path $storePath -Force -ErrorAction SilentlyContinue
    Write-Output ('removed ' + $certificate.Thumbprint)
  }
  if ($certificates.Count -eq 0) {
    Write-Output 'cleanup: no CN=github.com test certificate found'
  } else {
    Write-Output ('cleanup: removed ' + $certificates.Count + ' test certificate(s)')
  }
  exit 0
}

$existing = @(Get-TestCertificates)
if ($existing.Count -gt 0) {
  Write-Output ('existing CN=github.com test certificate: ' + $existing[0].Thumbprint)
  Write-Output ('thumbprint: ' + $existing[0].Thumbprint)
  exit 0
}

$dnsNames = @(
  'github.com',
  'www.github.com',
  'github.githubassets.com',
  'avatars.githubusercontent.com',
  'camo.githubusercontent.com'
)
$certificate = New-SelfSignedCertificate -DnsName $dnsNames -Subject 'CN=github.com' -CertStoreLocation 'Cert:\CurrentUser\My' -KeyAlgorithm RSA -KeyLength 2048 -KeyExportPolicy Exportable -KeyUsage DigitalSignature,KeyEncipherment -TextExtension @('2.5.29.37={text}1.3.6.1.5.5.7.3.1') -NotAfter (Get-Date).AddYears(1)
Write-Output 'created CN=github.com test certificate (CurrentUser\My, not trusted as a root)'
Write-Output ('thumbprint: ' + $certificate.Thumbprint)
