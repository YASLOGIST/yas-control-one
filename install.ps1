# YAS Control One portable installer for Windows PowerShell.
# Requires Python 3.9+ through py -3 or python. No Administrator rights.
$ErrorActionPreference = 'Stop'
# Freeze both archive and digest to the same immutable Git commit.
$rev = $env:YASCTL_RELEASE_COMMIT
if ([string]::IsNullOrWhiteSpace($rev)) {
  $rev = (Invoke-RestMethod -Uri 'https://api.github.com/repos/YASLOGIST/yas-control-one/commits/main').sha
}
if ($rev -notmatch '^[0-9a-f]{40}$') { throw 'Invalid release commit SHA.' }
$base = "https://raw.githubusercontent.com/YASLOGIST/yas-control-one/$rev"
$root = Join-Path $env:LOCALAPPDATA 'YASControlOne'
$bin = Join-Path $root 'bin'
$shim = Join-Path $bin 'yasctl.cmd'
if ((Test-Path $shim) -and ($env:YASCTL_OVERWRITE -ne '1')) {
  throw 'Existing yasctl detected; set YASCTL_OVERWRITE=1 only if replacing it intentionally.'
}
$python = $null
$pythonArgs = @()
if (Get-Command py -ErrorAction SilentlyContinue) {
  $python = 'py'
  $pythonArgs = @('-3')
} elseif (Get-Command python -ErrorAction SilentlyContinue) {
  $python = 'python'
} else {
  throw 'Python 3.9+ required. Install Python, then retry.'
}
New-Item -ItemType Directory -Path $root,$bin -Force | Out-Null
$target = Join-Path $root 'yasctl.pyz'
$temp = Join-Path $root ('download-' + [Guid]::NewGuid().ToString('N') + '.tmp')
$hashTemp = Join-Path $root ('checksum-' + [Guid]::NewGuid().ToString('N') + '.tmp')
try {
  Invoke-WebRequest -Uri "$base/yasctl.pyz" -OutFile $temp
  Invoke-WebRequest -Uri "$base/yasctl.sha256" -OutFile $hashTemp
  $expected = ((Get-Content $hashTemp -Raw) -split '\s+')[0].ToLowerInvariant()
  $actual = (Get-FileHash -Algorithm SHA256 $temp).Hash.ToLowerInvariant()
  if ($actual -ne $expected) { throw 'SHA256 mismatch; refusing installation.' }
  Move-Item $temp $target -Force
} finally {
  Remove-Item $temp,$hashTemp -Force -ErrorAction SilentlyContinue
}
if ($python -eq 'py') {
  $launcher = '@echo off' + "`r`n" + 'py -3 "%LOCALAPPDATA%\YASControlOne\yasctl.pyz" %*' + "`r`n"
} else {
  $launcher = '@echo off' + "`r`n" + 'python "%LOCALAPPDATA%\YASControlOne\yasctl.pyz" %*' + "`r`n"
}
Set-Content -Path $shim -Value $launcher -Encoding Ascii
$userPath = [Environment]::GetEnvironmentVariable('Path', 'User')
if (($userPath -split ';') -notcontains $bin) {
  [Environment]::SetEnvironmentVariable('Path', "$userPath;$bin", 'User')
  $env:PATH += ";$bin"
}
Write-Host 'YAS Control One installed.'
Write-Host "Command: yasctl version"
Write-Host 'Open a new Terminal to use the updated PATH.'
