param([Parameter(Mandatory)][string]$Executable)
$ErrorActionPreference = 'Stop'
$verify = Join-Path $PSScriptRoot '../scripts/verify-windows-assets.ps1'
$folder = Join-Path ([IO.Path]::GetTempPath()) ([guid]::NewGuid().ToString())
New-Item -ItemType Directory -Path $folder | Out-Null
function Assert-Refused([byte[]]$Data, [string]$Name, [string]$Reason) {
  $path = Join-Path $folder $Name
  [IO.File]::WriteAllBytes($path, $Data)
  try {
    & $verify -Directory $folder
  } catch {
    if ($_.Exception.Message.Contains($Reason)) {
      Write-Output "PASS rejected $Reason"
      return
    }
    throw
  } finally {
    Remove-Item -LiteralPath $path -Force
  }
  throw "Unexpected acceptance of $Reason"
}
try {
  $bytes = [IO.File]::ReadAllBytes((Resolve-Path -LiteralPath $Executable).Path)
  $offset = [BitConverter]::ToInt32($bytes, 60)
  $bytes[$offset + 4] = 0
  Assert-Refused $bytes 'AvenRoute.exe' 'Expected an x64'
  Assert-Refused ([byte[]](1,2,3)) 'AvenRoute.exe' 'Invalid DOS header'
  Assert-Refused ([Text.Encoding]::ASCII.GetBytes('DEV TRUST')) 'AvenRoute.exe' 'Development marker'
  Assert-Refused ([byte[]](1,2,3)) 'wintun.dll' 'Wintun SHA-256 mismatch'
  Assert-Refused ([byte[]](1,2,3)) 'avenroute.exe' 'Wrong kernel case'
} finally {
  Remove-Item -LiteralPath $folder
}
