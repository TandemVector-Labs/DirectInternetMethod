[CmdletBinding()]
param()
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'

$Root=Split-Path $PSScriptRoot -Parent
$RuntimeOwnerRoot=Join-Path $env:ProgramData 'DirectInternetMethod'
$PrivateStateDir=Join-Path $RuntimeOwnerRoot 'PrivilegedState'
$LegacyRuntime=Join-Path $env:ProgramData 'DirectDnsDpiHarness'
$Runtime=Join-Path $PrivateStateDir 'DnsRuntime'
$StatePath=Join-Path $Runtime 'state.json'
$RuntimeCtrld=Join-Path $Runtime 'ctrld'
$RuntimeConfig=Join-Path $RuntimeCtrld 'ctrld.toml'
$Stop=Join-Path $PSScriptRoot 'Stop-Direct.ps1'
$CtrldDir=Join-Path $Root 'bin\ctrld'
$Ctrld=Join-Path $CtrldDir 'ctrld.exe'
$CtrldServiceName='ctrld'
$CtrldSock=Join-Path $CtrldDir 'ctrld_control.sock'
$ZapretDir=Join-Path $Root 'bin\zapret'
$Ula='fd53:4444:48::53'
$LoopbackRoute=Get-NetRoute -AddressFamily IPv6 -DestinationPrefix '::1/128' -ErrorAction Stop | Sort-Object RouteMetric | Select-Object -First 1
if(-not $LoopbackRoute){throw 'LOOPBACK_INTERFACE_MISSING'}
$LoopbackIndex=[int]$LoopbackRoute.InterfaceIndex
$NrptDisplay='DirectDnsDpiHarness'
$NrptComment='Owned by DirectDnsDpiHarness; safe to remove only by this harness.'

function IsAdmin{
 $id=[Security.Principal.WindowsIdentity]::GetCurrent()
 $p=[Security.Principal.WindowsPrincipal]::new($id)
 $p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}
function Same-Path([string]$A,[string]$B){
 try{
  $aa=[IO.Path]::GetFullPath($A).TrimEnd('\')
  $bb=[IO.Path]::GetFullPath($B).TrimEnd('\')
  [string]::Equals($aa,$bb,[StringComparison]::OrdinalIgnoreCase)
 }catch{$false}
}
function Test-UlaRemovalEvidence(
    [bool]$StateOwned,
    [int]$RuleCount,
    [int]$CtrldCount,
    [int]$WinwsCount,
    [int]$DriverCount,
    [bool]$PrivateRuntimeExists
){
    # A matching ULA address and SkipAsSource bit are NOT proof of ownership.
    # With no owned state, require an exact owned NRPT rule AND a separate
    # product-owned process, driver or protected runtime artifact.
    if($StateOwned){return $true}
    if($RuleCount -le 0){return $false}
    return ($CtrldCount -gt 0 -or $WinwsCount -gt 0 -or
            $DriverCount -gt 0 -or $PrivateRuntimeExists)
}

function Get-OwnedDrivers{
 @(Get-CimInstance Win32_SystemDriver -ErrorAction SilentlyContinue|Where-Object{$_.Name -match '^WinDivert' -and $_.PathName -and $_.PathName.Contains($Root,[StringComparison]::OrdinalIgnoreCase)})
}

if(-not(IsAdmin)){
 $p=Start-Process pwsh.exe -Verb RunAs -ArgumentList @('-NoProfile','-ExecutionPolicy','Bypass','-File',$PSCommandPath) -Wait -PassThru
 exit $p.ExitCode
}

function Assert-PrivateDnsRuntimeCustody {
    $paths=@($RuntimeOwnerRoot,$PrivateStateDir,$Runtime)
    if(Test-Path -LiteralPath $RuntimeCtrld){$paths+=,$RuntimeCtrld}
    foreach($path in $paths){
        $item=Get-Item -LiteralPath $path -Force -ErrorAction Stop
        if(-not $item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)){
            throw 'DNS_PRIVATE_RUNTIME_REDIRECTED'
        }
        $acl=Get-Acl -LiteralPath $path -ErrorAction Stop
        $owner=$acl.GetOwner([Security.Principal.SecurityIdentifier])
        if((-not $owner.IsWellKnown([Security.Principal.WellKnownSidType]::LocalSystemSid)) -and
           (-not $owner.IsWellKnown([Security.Principal.WellKnownSidType]::BuiltinAdministratorsSid))){
            throw 'DNS_PRIVATE_RUNTIME_OWNER_UNTRUSTED'
        }
        $forbidden=([Security.AccessControl.FileSystemRights]::Delete -bor
            [Security.AccessControl.FileSystemRights]::DeleteSubdirectoriesAndFiles -bor
            [Security.AccessControl.FileSystemRights]::ChangePermissions -bor
            [Security.AccessControl.FileSystemRights]::TakeOwnership)
        if($path -ne $RuntimeOwnerRoot){
            $forbidden=$forbidden -bor [Security.AccessControl.FileSystemRights]::Write
        }
        foreach($ace in $acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])){
            if($ace.AccessControlType -ne [Security.AccessControl.AccessControlType]::Allow -or
               ($ace.PropagationFlags -band [Security.AccessControl.PropagationFlags]::InheritOnly)){
                continue
            }
            $sid=[Security.Principal.SecurityIdentifier]$ace.IdentityReference
            if($sid.IsWellKnown([Security.Principal.WellKnownSidType]::LocalSystemSid) -or
               $sid.IsWellKnown([Security.Principal.WellKnownSidType]::BuiltinAdministratorsSid)){
                continue
            }
            if($ace.FileSystemRights -band $forbidden){throw 'DNS_PRIVATE_RUNTIME_UNTRUSTED_MUTATION'}
        }
    }
}

Assert-PrivateDnsRuntimeCustody

# Legacy presence alone must never block cleanup of verified private state.
# Without a private state file, do not claim legacy ownership or mutate the network.
if((Test-Path -LiteralPath $LegacyRuntime) -and
   -not(Test-Path -LiteralPath $StatePath -PathType Leaf)){
    throw 'LEGACY_DNS_RUNTIME_RECONCILIATION_REQUIRED'
}

function Safe-Contains($Value,[string]$Needle){
 try{$s=[string]$Value;return ($s.Length -gt 0 -and $s.Contains($Needle,[StringComparison]::OrdinalIgnoreCase))}catch{return $false}
}
function Get-OwnedCtrldService{
 $svc=Get-CimInstance Win32_Service -Filter "Name='$CtrldServiceName'" -ErrorAction SilentlyContinue
 if(-not $svc){return $null}
 $path=[string]$svc.PathName
 if(-not(Safe-Contains $path $Ctrld) -or -not(Safe-Contains $path $RuntimeConfig) -or -not(Safe-Contains $path 'run -s -c')){throw 'REFUSE_EXTERNAL_CTRLD_SERVICE'}
 return $svc
}
function Stop-OwnedCtrldService{
 $svc=Get-OwnedCtrldService
 if(-not $svc){return}
 if([string]$svc.State -ne 'Stopped'){
  & sc.exe stop $CtrldServiceName|Out-Null
  for($i=0;$i -lt 50;$i++){
   Start-Sleep -Milliseconds 100
   $svc=Get-CimInstance Win32_Service -Filter "Name='$CtrldServiceName'" -ErrorAction SilentlyContinue
   if(-not $svc -or [string]$svc.State -eq 'Stopped'){return}
  }
  throw 'CTRLD_SERVICE_STOP_TIMEOUT'
 }
}

$stateOwned=$false
if(Test-Path $StatePath){
 $s=$null
 try{$s=Get-Content $StatePath -Raw -Encoding UTF8|ConvertFrom-Json}catch{throw 'STATE_UNREADABLE'}
 if(-not $s.root -or -not(Same-Path ([string]$s.root) $Root)){throw 'STATE_ROOT_OWNERSHIP_MISMATCH'}
 $stateOwned=$true
 & pwsh.exe -NoProfile -ExecutionPolicy Bypass -File $Stop
 if($LASTEXITCODE -eq 0){exit 0}
}

$ownedRules=@(Get-DnsClientNrptRule -ErrorAction SilentlyContinue|Where-Object{$_.DisplayName -eq $NrptDisplay -and $_.Comment -eq $NrptComment})
$ctrldSvc=Get-OwnedCtrldService
$ownedCtrld=@(Get-Process ctrld -ErrorAction SilentlyContinue|Where-Object{$_.Path -and $_.Path.StartsWith($CtrldDir,[StringComparison]::OrdinalIgnoreCase)})
$ownedWinws=@(Get-Process winws -ErrorAction SilentlyContinue|Where-Object{$_.Path -and $_.Path.StartsWith($ZapretDir,[StringComparison]::OrdinalIgnoreCase)})
$ownedDrivers=@(Get-OwnedDrivers)
$runtimeExists=Test-Path $RuntimeCtrld
$ulaCandidates=@(Get-NetIPAddress -InterfaceIndex $LoopbackIndex -AddressFamily IPv6 -ErrorAction SilentlyContinue|Where-Object IPAddress -eq $Ula)
$ownedUla=$false
if($ulaCandidates.Count -gt 1){throw 'ULA_OWNERSHIP_AMBIGUOUS'}
if($ulaCandidates.Count -eq 1){
 $u=$ulaCandidates[0]
 if([int]$u.PrefixLength -ne 128 -or -not [bool]$u.SkipAsSource){throw 'ULA_OWNERSHIP_MISMATCH'}
 $ownedUla=$true
}
$ownedTrace=[bool]($stateOwned -or $ownedRules.Count -gt 0 -or
    $ownedCtrld.Count -gt 0 -or $ownedWinws.Count -gt 0 -or
    $ownedDrivers.Count -gt 0 -or $runtimeExists)
if(-not $ownedTrace){
    if($ownedUla){throw 'RECOVERY_ORPHAN_ULA_OWNER_UNVERIFIED'}
    Write-Host 'Recovery PASS_NO_OWNED_RESOURCES. Network state unchanged.'
    return
}
$canRemoveOwnedUla=Test-UlaRemovalEvidence $stateOwned $ownedRules.Count `
    $ownedCtrld.Count $ownedWinws.Count $ownedDrivers.Count $runtimeExists
# Fail BEFORE any network/service side effects if an address can be foreign.
if($ownedUla -and -not $canRemoveOwnedUla){
    throw 'RECOVERY_ULA_OWNER_EVIDENCE_INSUFFICIENT'
}

foreach($r in $ownedRules){Remove-DnsClientNrptRule -Name $r.Name -Force -ErrorAction SilentlyContinue}
Clear-DnsClientCache -ErrorAction SilentlyContinue
$ownedWinws|Stop-Process -Force -ErrorAction SilentlyContinue
Stop-OwnedCtrldService
Start-Sleep -Milliseconds 300
Remove-Item -LiteralPath $CtrldSock -Force -ErrorAction SilentlyContinue
foreach($d in $ownedDrivers){& sc.exe stop $d.Name|Out-Null;Start-Sleep -Milliseconds 100;& sc.exe delete $d.Name|Out-Null}
Start-Sleep -Milliseconds 300

if($ownedUla -and $canRemoveOwnedUla){
 Remove-NetIPAddress -InterfaceIndex $LoopbackIndex -IPAddress $Ula -AddressFamily IPv6 -Confirm:$false -ErrorAction Stop
}
Remove-Item -LiteralPath $RuntimeCtrld -Recurse -Force -ErrorAction SilentlyContinue
if($stateOwned){Remove-Item -LiteralPath $StatePath -Force -ErrorAction SilentlyContinue}
Clear-DnsClientCache -ErrorAction SilentlyContinue

$leftRules=@(Get-DnsClientNrptRule -ErrorAction SilentlyContinue|Where-Object{$_.DisplayName -eq $NrptDisplay -and $_.Comment -eq $NrptComment})
$leftCtrld=@(Get-Process ctrld -ErrorAction SilentlyContinue|Where-Object{$_.Path -and $_.Path.StartsWith($CtrldDir,[StringComparison]::OrdinalIgnoreCase)})
$leftWinws=@(Get-Process winws -ErrorAction SilentlyContinue|Where-Object{$_.Path -and $_.Path.StartsWith($ZapretDir,[StringComparison]::OrdinalIgnoreCase)})
$leftDrivers=@(Get-OwnedDrivers)
$leftUla=@(Get-NetIPAddress -InterfaceIndex $LoopbackIndex -AddressFamily IPv6 -ErrorAction SilentlyContinue|Where-Object IPAddress -eq $Ula)
if($leftRules.Count -or $leftCtrld.Count -or $leftWinws.Count -or $leftDrivers.Count -or $leftUla.Count -or (Test-Path -LiteralPath $CtrldSock)){throw 'RECOVERY_INCOMPLETE'}

Write-Host 'Recovery PASS. Owned Direct Internet resources are clean.'
