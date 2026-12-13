param([Parameter(Mandatory)][string]$Directory)
$ErrorActionPreference='Stop'
$blocked = @('01C2D721191AF688223D291F59F054D50CA3EE31')
function Test-WindowsImage([IO.FileInfo]$Image) {
  $bytes = [IO.File]::ReadAllBytes($Image.FullName)
  if ($bytes.Length -gt 1 -and [Text.Encoding]::Unicode.GetString($bytes,1,$bytes.Length-1).Contains('DEV TRUST')) {
    throw "Development marker found in $($Image.Name)"
  }
  foreach ($encoding in [Text.Encoding]::ASCII,[Text.Encoding]::Unicode) {
    if ($encoding.GetString($bytes).Contains('DEV TRUST')) {throw "Development marker found in $($Image.Name)"}
  }
  if ($Image.Extension -eq '.so') {return}
  if ($Image.Name -ceq 'AvenRoute.exe') {
    if ($bytes.Length -lt 64 -or [BitConverter]::ToUInt16($bytes, 0) -ne 0x5a4d) {
      throw 'Invalid DOS header'
    }
    $offset = [BitConverter]::ToInt32($bytes, 60)
    if ($offset -lt 64 -or $offset -gt ($bytes.Length - 26) -or
        [BitConverter]::ToUInt32($bytes, $offset) -ne 0x4550 -or
        [BitConverter]::ToUInt16($bytes, ($offset+4)) -ne 0x8664 -or
        [BitConverter]::ToUInt16($bytes, ($offset+24)) -ne 0x20b) {
      throw 'Expected an x64 PE32+ Windows kernel'
    }
  }
  if ($Image.Name -ieq 'wintun.dll' -and
      (Get-FileHash -LiteralPath $Image.FullName -Algorithm SHA256).Hash -ne
      'e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce') {
    throw 'Wintun SHA-256 mismatch'
  }
  $sig=Get-AuthenticodeSignature -LiteralPath $Image.FullName
  $cert=$sig.SignerCertificate
  if ($cert -and ($cert.Thumbprint -in $blocked -or $cert.Subject -eq $cert.Issuer -or $cert.Subject -match 'Local Verification|Test Certificate')) {
    throw "Test certificate rejected on $($Image.Name)"
  }
  if ($Image.Name -ceq 'AvenRoute.exe' -and $sig.Status -eq 'NotSigned' -and !$cert) {
    Write-Warning 'AvenRoute.exe is unsigned. Verify its archive against the published SHA-256.'
    return
  }
  if ($sig.Status -ne 'Valid') {throw "Invalid Windows signature on $($Image.Name): $($sig.Status)"}
}
function Test-ReleaseTree([string]$Root,[int]$Depth) {
  if ($Depth -gt 3) { throw 'Nested release package limit exceeded' }
  foreach ($item in Get-ChildItem -LiteralPath $Root -Recurse -File) {
    if ($item.Extension -ieq '.zip') {
      $dest = Join-Path ([IO.Path]::GetTempPath()) ([guid]::NewGuid().ToString())
      Expand-Archive -LiteralPath $item.FullName -DestinationPath $dest
      Test-ReleaseTree $dest ($Depth+1)
    } elseif ($item.Extension -in '.exe','.dll','.so') {
      if ($item.Name -ieq 'AvenRoute.exe' -and $item.Name -cne 'AvenRoute.exe') {throw 'Wrong kernel case'}
      Test-WindowsImage $item
    }
  }
}
Test-ReleaseTree (Resolve-Path $Directory).Path 0
Write-Output 'PASS: Windows release policy'
