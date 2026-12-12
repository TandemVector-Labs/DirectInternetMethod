# Isolated hosted Windows compile-only Pascal Script contract.
# Extract and compile the actual production [Code] unchanged, then run only
# its disposable zero-payload QA stub on a clean github-hosted Windows runner.
# Never execute, sign, publish, or install the actual product package.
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
DefaultDirName={tmp}\DIM-Inno-Hosted-QA-ONLY
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
OutputDir=$out
OutputBaseFilename=DIM-INNO-COMPILE-ONLY-NEVER-RUN
Compression=none
Uninstallable=no
PrivilegesRequired=admin

"@
  [IO.File]::WriteAllText($scriptFile,$header+[Environment]::NewLine+$code,[Text.UTF8Encoding]::new($false))
  & $compiler /Qp $scriptFile
  if($LASTEXITCODE -ne 0){throw 'INNO6_PASCAL_SOURCE_COMPILE_FAILED'}
  $artifact=Join-Path $out 'DIM-INNO-COMPILE-ONLY-NEVER-RUN.exe'
  if(-not [IO.File]::Exists($artifact)){throw 'INNO6_COMPILE_ARTIFACT_MISSING'}
  Write-Output 'PASS_INNO6_REAL_PASCAL_CODE_COMPILE_ONLY'

  # These are genuine Inno PrepareToInstall integration tests. They modify
  # ONLY new, explicitly preflight-absent registry/file fixtures on the
  # ephemeral GitHub-hosted Windows runner, never the owner's machine.
  $serviceRoot=Join-Path ([Environment]::GetFolderPath([Environment+SpecialFolder]::ProgramFiles)) 'DirectInternetMethod'
  $serviceFile=Join-Path $serviceRoot 'Privileged\app\DirectInternetMethod.Service.exe'
  $registryKey='HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\{B5388E8B-9AF3-41F4-87E2-01C9601A36CB}_is1'
  if(Test-Path -LiteralPath $serviceRoot){throw 'HOSTED_TEST_PRODUCT_SERVICE_ROOT_ALREADY_EXISTS'}
  if(Test-Path -LiteralPath $registryKey){throw 'HOSTED_TEST_PRODUCT_REGISTRY_KEY_ALREADY_EXISTS'}
  foreach($name in @('DirectInternetMethodSvc','ctrld')){
    if(Get-Service -Name $name -ErrorAction SilentlyContinue){throw "HOSTED_TEST_FOREIGN_SERVICE_PRESENT:$name"}
  }
  $notepad=Join-Path $env:SystemRoot 'System32\notepad.exe'
  if(-not [IO.File]::Exists($notepad)){throw 'HOSTED_TEST_VERSIONED_WINDOWS_EXE_MISSING'}
  $info=Get-Item -LiteralPath $notepad
  $sourceVersion=[Version]::new($info.VersionInfo.FileMajorPart,$info.VersionInfo.FileMinorPart,$info.VersionInfo.FileBuildPart,$info.VersionInfo.FilePrivatePart)
  if($sourceVersion -le [Version]'1.5.4.0'){throw 'HOSTED_TEST_VERSIONED_SOURCE_NOT_NEWER'}

  function Invoke-NegativeInno {
    param([string]$Case,[string]$ExpectedText)
    $log=Join-Path $temp ($Case+'.log')
    $psi=[Diagnostics.ProcessStartInfo]::new($artifact)
    $psi.UseShellExecute=$false
    $psi.CreateNoWindow=$true
    foreach($arg in @('/VERYSILENT','/SUPPRESSMSGBOXES','/NORESTART','/SP-',('/LOG="'+$log+'"'))){
      [void]$psi.ArgumentList.Add($arg)
    }
    $process=[Diagnostics.Process]::Start($psi)
    if($null -eq $process){throw "INNO_TEST_PROCESS_START_FAILED:$Case"}
    try {
      if(-not $process.WaitForExit(30000)){
        $process.Kill($true)
        throw "INNO_NEGATIVE_INSTALLER_TIMEOUT:$Case"
      }
      $code=$process.ExitCode
    }
    finally {$process.Dispose()}
    if($code -ne 7){
      $diagnostic=if([IO.File]::Exists($log)){[IO.File]::ReadAllText($log)}else{"LOG_FILE_NOT_CREATED"}
      $diagnostic=$diagnostic.Substring([Math]::Max(0,$diagnostic.Length-2500))
      throw ("INNO_EXPECTED_EXIT7 CASE={0} ACTUAL={1} LOGTAIL={2}" -f $Case,$code,$diagnostic)
    }
    if(-not [IO.File]::Exists($log)){throw "INNO_NEGATIVE_PREINSTALL_LOG_MISSING:$Case"}
    $body=[IO.File]::ReadAllText($log)
    if(-not $body.Contains($ExpectedText)){
      throw ("INNO_WRONG_REFUSAL_CAUSE CASE={0} LOGTAIL={1}" -f $Case,$body.Substring([Math]::Max(0,$body.Length-2500)))
    }
    Write-Output ("PASS_INNO6_NATIVE_PREINSTALL_REFUSAL CASE={0} EXIT=7" -f $Case)
  }

  $createdRoot=$false
  $createdRegistry=$false
  try{
    $serviceDir=[IO.Path]::GetDirectoryName($serviceFile)
    $createdRoot=$true
    $null=[IO.Directory]::CreateDirectory($serviceDir)
    [IO.File]::Copy($notepad,$serviceFile, $false)
    if(-not [IO.File]::Exists($serviceFile) -or
       (Get-FileHash -LiteralPath $serviceFile -Algorithm SHA256).Hash -ne
       (Get-FileHash -LiteralPath $notepad -Algorithm SHA256).Hash){
      throw 'INNO_TEST_FAKE_HIGHER_SERVICE_PREIMAGE_MISMATCH'
    }
    Invoke-NegativeInno -Case 'newer-service-binary' -ExpectedText 'Newer Direct Internet Method privileged service is already installed'
    [IO.File]::Delete($serviceFile)
    if([IO.File]::Exists($serviceFile)){throw 'INNO_TEST_FAKE_SERVICE_NOT_REMOVED'}
    # Exact same product AppId, but only on the fresh ephemeral runner; never
    # create any original owner registry key or real Windows service.
    $createdRegistry=$true
    $null=New-Item -Path $registryKey -Force -ErrorAction Stop
    Set-ItemProperty -Path $registryKey -Name 'DisplayVersion' -Value '1.5.7' -ErrorAction Stop
    Invoke-NegativeInno -Case 'newer-hklm-displayversion' -ExpectedText 'A newer registered Direct Internet Method version is installed'
    Set-ItemProperty -Path $registryKey -Name 'DisplayVersion' -Value 'not-a-version' -ErrorAction Stop
    Invoke-NegativeInno -Case 'unparseable-hklm-displayversion' -ExpectedText 'Existing Direct Internet Method version cannot be parsed'
  }
  finally{
    if($createdRegistry){Remove-Item -LiteralPath $registryKey -Force -Recurse -ErrorAction Stop}
    if($createdRoot){Remove-Item -LiteralPath $serviceRoot -Force -Recurse -ErrorAction Stop}
    if(Test-Path -LiteralPath $registryKey){throw 'INNO_REGISTRY_TEST_CLEANUP_FAILED'}
    if(Test-Path -LiteralPath $serviceRoot){throw 'INNO_PROGRAMFILES_TEST_CLEANUP_FAILED'}
  }
  Write-Output 'PASS_INNO6_NATIVE_FICTIONS_ONLY; OwnerModified=false; ProductInstalled=false; Published=false'
} finally {
  Remove-Item -LiteralPath $temp -Recurse -Force -ErrorAction Stop
}
