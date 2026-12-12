# Isolated hosted Windows compile-only Pascal Script contract.
# It extracts the production [Code] section verbatim, but never builds,
# executes, uploads, signs or installs any real product package.
[CmdletBinding()]
param()
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
if($env:GITHUB_ACTIONS -ne 'true' -or
   $env:RUNNER_ENVIRONMENT -ne 'github-hosted' -or
   $env:RUNNER_OS -ne 'Windows' -or
   [string]::IsNullOrWhiteSpace($env:RUNNER_TEMP) -or
   [string]::IsNullOrWhiteSpace($env:GITHUB_SHA) -or
   $env:COMPUTERNAME -match 'EMAD-PC') {
  throw 'ONLY_GITHUB_HOSTED_WINDOWS_INNO_SOURCE_COMPILE'
}
$compiler='C:\Program Files (x86)\Inno Setup 6\ISCC.exe'
if(-not [IO.File]::Exists($compiler)){
  throw 'PINNED_GITHUB_HOSTED_INNO6_COMPILER_MISSING'
}
$sourcePath=Join-Path $PSScriptRoot '..\windows\installer\DirectInternetMethod.iss'
$source=[IO.File]::ReadAllText([IO.Path]::GetFullPath($sourcePath))
$defines=[regex]::Matches($source,'(?m)^#define MyAppVersion "[0-9]+\.[0-9]+\.[0-9]+"\r?$')
if($defines.Count -ne 1){throw 'INNO_APP_VERSION_DEFINE_AMBIGUOUS'}
$start=$source.IndexOf('[Code]',[StringComparison]::Ordinal)
if($start -lt 0 -or $source.IndexOf('[Code]', $start+6,[StringComparison]::Ordinal) -ge 0){
  throw 'INNO_CODE_SECTION_AMBIGUOUS'
}
$code=$source.Substring($start)
if($code -notmatch 'function DIMBlockUnsafeInstallerVersion\(\): String;'){
  throw 'INNO_DOWNGRADE_GUARD_MISSING'
}
$temp=Join-Path $env:RUNNER_TEMP ('dim-inno-compile-only-'+[Guid]::NewGuid().ToString('N'))
$null=[IO.Directory]::CreateDirectory($temp)
try{
  $out=Join-Path $temp 'output'
  $null=[IO.Directory]::CreateDirectory($out)
  $scriptFile=Join-Path $temp 'isolated-code-contract.iss'
  $header=($defines[0].Value.Trim())+[Environment]::NewLine+@"
[Setup]
AppName=DIM Inno Pascal QA Fixture
AppVersion={#MyAppVersion}
DefaultDirName={autopf}\DIM-Inno-QA-NEVER-RUN
OutputDir=$out
OutputBaseFilename=DIM-INNO-COMPILE-ONLY-NEVER-RUN
Compression=none
Uninstallable=no
PrivilegesRequired=lowest

"@
  [IO.File]::WriteAllText($scriptFile,$header+[Environment]::NewLine+$code,[Text.UTF8Encoding]::new($false))
  & $compiler /Qp $scriptFile
  if($LASTEXITCODE -ne 0){throw 'INNO6_PASCAL_SOURCE_COMPILE_FAILED'}
  $artifact=Join-Path $out 'DIM-INNO-COMPILE-ONLY-NEVER-RUN.exe'
  if(-not [IO.File]::Exists($artifact)){throw 'INNO6_COMPILE_ARTIFACT_MISSING'}
  Write-Output 'PASS_INNO6_REAL_PASCAL_CODE_COMPILE_ONLY'
  Write-Output 'InstallerExecuted=false; OwnerModified=false; Published=false'
} finally {
  Remove-Item -LiteralPath $temp -Recurse -Force -ErrorAction Stop
}
