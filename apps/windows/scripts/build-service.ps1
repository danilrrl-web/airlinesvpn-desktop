$ErrorActionPreference = 'Stop'

$root = Split-Path -Parent $PSScriptRoot
$src = Join-Path $root 'service\AirlinesVPNService.cs'
$binDir = Join-Path $root 'bin'
$outExe = Join-Path $binDir 'AirlinesVPNService.exe'

$csc = Join-Path $env:SystemRoot 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'
if (-not (Test-Path $csc)) {
  throw "Built-in .NET C# compiler not found at $csc"
}

New-Item -ItemType Directory -Force -Path $binDir | Out-Null

& $csc `
  /nologo `
  /target:exe `
  /platform:x64 `
  /optimize+ `
  /out:$outExe `
  /reference:System.ServiceProcess.dll `
  /reference:System.Web.Extensions.dll `
  $src

if ($LASTEXITCODE -ne 0) {
  throw "Failed to compile AirlinesVPNService.cs (exit $LASTEXITCODE)"
}

$hash = (Get-FileHash -Algorithm SHA256 -Path $outExe).Hash.ToLowerInvariant()
Write-Host "  [SERVICE BUILT] $outExe ($([math]::Round((Get-Item $outExe).Length/1KB,1)) KB, sha256=$($hash.Substring(0,12))...)"
