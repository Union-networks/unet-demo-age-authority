# Windows owner workstation only. Never run from a deployment or CI.
[CmdletBinding()]
param([switch]$CopyForVercel)
$ErrorActionPreference = 'Stop'
if ($env:OS -ne 'Windows_NT') { throw 'Run locally in the original Windows account.' }
Add-Type -AssemblyName System.Security
$file = Join-Path $env:LOCALAPPDATA 'U-net-Demo-Age-Authority-Issuer-v1\issuer.dpapi'
$clear = [Security.Cryptography.ProtectedData]::Unprotect(
  [IO.File]::ReadAllBytes($file), $null, [Security.Cryptography.DataProtectionScope]::CurrentUser
)
try {
  $bundle = [Text.Encoding]::UTF8.GetString($clear) | ConvertFrom-Json
  if ($bundle.issuerId -cne 'issuer:demo-age-authority' -or
      $bundle.ledgerKeyId -cne 'demo-age-authority#ledger-1' -or
      $bundle.ledgerAddress -cnotmatch '^0x[a-fA-F0-9]{40}$' -or
      $bundle.credentialPublicKeyHash -cnotmatch '^[1-9][0-9]{0,76}$') {
    throw 'Issuer identity mismatch. Nothing copied.'
  }
  Write-Host "Issuer: $($bundle.issuerId)"
  Write-Host "Ledger key ID: $($bundle.ledgerKeyId)"
  Write-Host "Ledger signer: $($bundle.ledgerAddress)"
  Write-Host "Credential key ID: $($bundle.credentialKeyId)"
  Write-Host "Credential public key hash: $($bundle.credentialPublicKeyHash)"
  if (!$CopyForVercel) { return }
  $fields = @('ID','KEY_ID','PRIVATE_KEY_PEM','PUBLIC_KEY_PEM','CREDENTIAL_KEY_ID',
    'CREDENTIAL_PRIVATE_KEY_PEM','CREDENTIAL_PUBLIC_KEY_PEM','CREDENTIAL_PUBLIC_KEY_HASH',
    'LEDGER_KEY_ID','LEDGER_PRIVATE_KEY','LEDGER_ADDRESS','LEDGER_KEY_EPOCH')
  $lines = @($bundle.env -split "\r?\n")
  if ($lines.Count -ne $fields.Count) { throw 'Unexpected issuer fields.' }
  for ($i=0; $i -lt $fields.Count; $i++) {
    if (!$lines[$i].StartsWith("UNET_ISSUER_$($fields[$i])=")) { throw 'Unexpected issuer field.' }
  }
  Write-Host 'Only for the Demo Age Authority Vercel project. Disable clipboard history and sync first.'
  $confirm = Read-Host 'Verify the registered signer above. Type COPY AGE ISSUER to copy private fields temporarily'
  if ($confirm -cne 'COPY AGE ISSUER') { throw 'Cancelled.' }
  try {
    Set-Clipboard -Value $bundle.env
    Write-Host 'Paste only into the Vercel environment variable importer now. Clipboard clears in 45 seconds.'
    Start-Sleep -Seconds 45
  } finally {
    if ((Get-Clipboard -Raw).TrimEnd() -ceq $bundle.env.TrimEnd()) { Set-Clipboard -Value '' }
  }
} finally {
  [Array]::Clear($clear,0,$clear.Length)
  Remove-Variable bundle,lines -ErrorAction SilentlyContinue
}
