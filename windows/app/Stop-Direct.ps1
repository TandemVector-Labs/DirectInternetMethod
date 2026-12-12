[CmdletBinding()]
param()
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'

$Root=Split-Path $PSScriptRoot -Parent
$CtrldDir=Join-Path $Root 'bin\ctrld'
$Ctrld=Join-Path $CtrldDir 'ctrld.exe'
$CtrldServiceName='ctrld'
$CtrldSock=Join-Path $CtrldDir 'ctrld_control.sock'
$ZapretDir=Join-Path $Root 'bin\zapret'
$RuntimeOwnerRoot=Join-Path $env:ProgramData 'DirectInternetMethod'
$PrivateStateDir=Join-Path $RuntimeOwnerRoot 'PrivilegedState'
$LegacyRuntime=Join-Path $env:ProgramData 'DirectDnsDpiHarness'
$Runtime=Join-Path $PrivateStateDir 'DnsRuntime'
$RuntimeCtrld=Join-Path $Runtime 'ctrld'
$RuntimeConfig=Join-Path $RuntimeCtrld 'ctrld.toml'
$StatePath=Join-Path $Runtime 'state.json'
$Evidence=Join-Path $Root 'evidence\stop-latest.json'
$Ula='fd53:4444:48::53'
$LoopbackRoute=Get-NetRoute -AddressFamily IPv6 -DestinationPrefix '::1/128' -ErrorAction Stop | Sort-Object RouteMetric | Select-Object -First 1
if(-not $LoopbackRoute){throw 'LOOPBACK_INTERFACE_MISSING'}
$LoopbackIndex=[int]$LoopbackRoute.InterfaceIndex
$NrptDisplay='DirectDnsDpiHarness'
$NrptComment='Owned by DirectDnsDpiHarness; safe to remove only by this harness.'

function Test-Admin{
 $id=[Security.Principal.WindowsIdentity]::GetCurrent()
 $p=[Security.Principal.WindowsPrincipal]::new($id)
 return $p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}
function Write-JsonAtomic([string]$Path,$Value){
 $d=Split-Path -Parent $Path
 New-Item -ItemType Directory -Force -Path $d|Out-Null
 $tmp=$Path+'.'+[guid]::NewGuid().ToString('N')+'.tmp'
 [IO.File]::WriteAllText($tmp,($Value|ConvertTo-Json -Depth 24),[Text.UTF8Encoding]::new($false))
 [IO.File]::Move($tmp,$Path,$true)
}
function Same-Path([string]$A,[string]$B){
 try{
  $aa=[IO.Path]::GetFullPath($A).TrimEnd('\')
  $bb=[IO.Path]::GetFullPath($B).TrimEnd('\')
  return [string]::Equals($aa,$bb,[StringComparison]::OrdinalIgnoreCase)
 }catch{return $false}
}
function Same-Json($a,$b){($a|ConvertTo-Json -Depth 20 -Compress) -eq ($b|ConvertTo-Json -Depth 20 -Compress)}
function Safe-Contains($Value,[string]$Needle){
 try{$s=[string]$Value;return ($s.Length -gt 0 -and $s.Contains($Needle,[StringComparison]::OrdinalIgnoreCase))}catch{return $false}
}
function Get-Ics{
 $s=Get-CimInstance Win32_Service -Filter "Name='SharedAccess'" -ErrorAction SilentlyContinue
 if(-not $s){return [ordered]@{exists=$false;state='';pid=0}}
 [ordered]@{exists=$true;state=[string]$s.State;pid=[int64]$s.ProcessId}
}
function Get-ExternalNrpt([string]$OwnedName){
 @(
  Get-DnsClientNrptRule -ErrorAction SilentlyContinue |
   Where-Object {$_.Name -ne $OwnedName} |
   Sort-Object Name |
   ForEach-Object {
    [ordered]@{
     Name=[string]$_.Name;DisplayName=[string]$_.DisplayName
     Namespace=@($_.Namespace|ForEach-Object{[string]$_})
     NameServers=@($_.NameServers|ForEach-Object{[string]$_})
     Comment=[string]$_.Comment
    }
   }
 )
}
function Get-BroadRoutes{
 @(
  foreach($prefix in @('0.0.0.0/1','128.0.0.0/1')){
   Get-NetRoute -AddressFamily IPv4 -DestinationPrefix $prefix -ErrorAction SilentlyContinue |
    Sort-Object InterfaceIndex,NextHop,RouteMetric |
    ForEach-Object {
     [ordered]@{
      DestinationPrefix=[string]$_.DestinationPrefix
      InterfaceIndex=[int]$_.InterfaceIndex
      InterfaceAlias=[string]$_.InterfaceAlias
      NextHop=[string]$_.NextHop
      RouteMetric=[int]$_.RouteMetric
     }
    }
  }
 )
}
function Get-OwnedDrivers{
 @(
  Get-CimInstance Win32_SystemDriver -ErrorAction SilentlyContinue |
   Where-Object {$_.Name -match '^WinDivert' -and $_.PathName -and $_.PathName.Contains($Root,[StringComparison]::OrdinalIgnoreCase)}
 )
}
function Stop-OwnedWinws{
 Get-Process winws -ErrorAction SilentlyContinue |
  Where-Object {$_.Path -and $_.Path.StartsWith($ZapretDir,[StringComparison]::OrdinalIgnoreCase)} |
  Stop-Process -Force -ErrorAction SilentlyContinue
 Start-Sleep -Milliseconds 250
 foreach($d in @(Get-OwnedDrivers)){
  & sc.exe stop $d.Name|Out-Null
  Start-Sleep -Milliseconds 100
  & sc.exe delete $d.Name|Out-Null
 }
 Start-Sleep -Milliseconds 300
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

function Get-OwnedCtrld{
 @(Get-Process ctrld -ErrorAction SilentlyContinue|Where-Object{$_.Path -and $_.Path.StartsWith($CtrldDir,[StringComparison]::OrdinalIgnoreCase)})
}
function Get-Ula{
 @(Get-NetIPAddress -InterfaceIndex $LoopbackIndex -AddressFamily IPv6 -ErrorAction SilentlyContinue|Where-Object IPAddress -eq $Ula)
}

if(-not(Test-Admin)){
 $p=Start-Process pwsh.exe -Verb RunAs -ArgumentList @('-NoProfile','-ExecutionPolicy','Bypass','-File',$PSCommandPath) -PassThru -Wait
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

if(-not(Test-Path -LiteralPath $StatePath)){
 $ownedRules=@(Get-DnsClientNrptRule -ErrorAction SilentlyContinue|Where-Object{$_.DisplayName -eq $NrptDisplay -and $_.Comment -eq $NrptComment})
 foreach($r in $ownedRules){Remove-DnsClientNrptRule -Name $r.Name -Force -ErrorAction SilentlyContinue}
 Clear-DnsClientCache -ErrorAction SilentlyContinue
 Stop-OwnedCtrldService
 Stop-OwnedWinws
 Remove-Item -LiteralPath $RuntimeCtrld -Recurse -Force -ErrorAction SilentlyContinue
 $r=[ordered]@{status='PASS_NO_STATE';ownedNrptRemoved=$ownedRules.Count;note='ULA is not removed without state ownership evidence.'}
 Write-JsonAtomic $Evidence $r
 $r|ConvertTo-Json -Depth 6
 return
}

$s=Get-Content -LiteralPath $StatePath -Raw -Encoding UTF8|ConvertFrom-Json
if(-not $s.root -or -not(Same-Path ([string]$s.root) $Root)){throw 'STATE_ROOT_OWNERSHIP_MISMATCH'}
$ownedName=[string]$s.nrptRuleName
$before=[ordered]@{
 dnsV4=@((Get-DnsClientServerAddress -InterfaceAlias ([string]$s.interface) -AddressFamily IPv4 -ErrorAction SilentlyContinue).ServerAddresses)
 dnsV6=@((Get-DnsClientServerAddress -InterfaceAlias ([string]$s.interface) -AddressFamily IPv6 -ErrorAction SilentlyContinue).ServerAddresses)
 externalNrpt=@(Get-ExternalNrpt $ownedName)
 broadRoutes=@(Get-BroadRoutes)
 winHttp=(netsh winhttp show proxy|Out-String).Trim()
 ics=Get-Ics
}
$actions=@()
try{
 if($ownedName){
  $r=Get-DnsClientNrptRule -Name $ownedName -ErrorAction SilentlyContinue
  if($r){
   if([string]$r.DisplayName -ne $NrptDisplay -or [string]$r.Comment -ne $NrptComment){throw 'NRPT_OWNERSHIP_MISMATCH'}
   Remove-DnsClientNrptRule -Name $ownedName -Force
  }
  $actions+='Removed owned NRPT catch-all'
 }
 Clear-DnsClientCache -ErrorAction SilentlyContinue

 if($s.winwsPid){
  $wp=Get-Process -Id ([int]$s.winwsPid) -ErrorAction SilentlyContinue
  if($wp -and $wp.Path -and $wp.Path.StartsWith($ZapretDir,[StringComparison]::OrdinalIgnoreCase)){Stop-Process -Id $wp.Id -Force -ErrorAction SilentlyContinue}
 }
 Stop-OwnedWinws
 $actions+='Stopped owned winws and WinDivert'

 Stop-OwnedCtrldService
 Start-Sleep -Milliseconds 350
 Remove-Item -LiteralPath $CtrldSock -Force -ErrorAction SilentlyContinue
 $actions+='Stopped owned ctrld'

 if([bool]$s.ulaCreated){
  $a=@(Get-Ula)
  if($a.Count){
   if([int]$a[0].PrefixLength -ne 128 -or -not [bool]$a[0].SkipAsSource){throw 'ULA_OWNERSHIP_MISMATCH'}
   Remove-NetIPAddress -InterfaceIndex $LoopbackIndex -IPAddress $Ula -AddressFamily IPv6 -Confirm:$false -ErrorAction Stop
  }
  $actions+='Removed owned loopback ULA'
 }
 Remove-Item -LiteralPath $RuntimeCtrld -Recurse -Force -ErrorAction SilentlyContinue
 Clear-DnsClientCache -ErrorAction SilentlyContinue
 Start-Sleep -Milliseconds 350

 $post=[ordered]@{
  dnsV4=@((Get-DnsClientServerAddress -InterfaceAlias ([string]$s.interface) -AddressFamily IPv4 -ErrorAction SilentlyContinue).ServerAddresses)
  dnsV6=@((Get-DnsClientServerAddress -InterfaceAlias ([string]$s.interface) -AddressFamily IPv6 -ErrorAction SilentlyContinue).ServerAddresses)
  externalNrpt=@(Get-ExternalNrpt $ownedName)
  broadRoutes=@(Get-BroadRoutes)
  winHttp=(netsh winhttp show proxy|Out-String).Trim()
  ics=Get-Ics
  ownedNrptCount=@(Get-DnsClientNrptRule -ErrorAction SilentlyContinue|Where-Object{$_.DisplayName -eq $NrptDisplay -and $_.Comment -eq $NrptComment}).Count
  ulaCount=@(Get-Ula).Count
  ctrldOwnedCount=@(Get-OwnedCtrld).Count
  winwsOwnedCount=@(Get-Process winws -ErrorAction SilentlyContinue|Where-Object{$_.Path -and $_.Path.StartsWith($ZapretDir,[StringComparison]::OrdinalIgnoreCase)}).Count
  driverOwnedCount=@(Get-OwnedDrivers).Count
  runtimeCtrldExists=(Test-Path -LiteralPath $RuntimeCtrld)
  ctrldSocketExists=(Test-Path -LiteralPath $CtrldSock)
 }
 if(($post.dnsV4 -join '|') -ne ($before.dnsV4 -join '|')){throw 'STOP_MUTATED_ADAPTER_DNSV4'}
 if(($post.dnsV6 -join '|') -ne ($before.dnsV6 -join '|')){throw 'STOP_MUTATED_ADAPTER_DNSV6'}
 if(-not(Same-Json @($post.externalNrpt) @($before.externalNrpt))){throw 'STOP_MUTATED_EXTERNAL_NRPT'}
 if(-not(Same-Json @($post.broadRoutes) @($before.broadRoutes))){throw 'STOP_MUTATED_EXTERNAL_ROUTES'}
 if($post.winHttp -ne $before.winHttp){throw 'STOP_MUTATED_WINHTTP'}
 if(-not(Same-Json $post.ics $before.ics)){throw 'STOP_MUTATED_ICS'}
 if($post.ownedNrptCount -or $post.ctrldOwnedCount -or $post.winwsOwnedCount -or $post.driverOwnedCount -or $post.runtimeCtrldExists -or $post.ctrldSocketExists){throw 'STOP_OWNED_RESIDUE'}
 if([bool]$s.ulaCreated -and $post.ulaCount){throw 'STOP_ULA_RESIDUE'}

 Remove-Item -LiteralPath $StatePath -Force
 $result=[ordered]@{status='PASS';actions=$actions;externalPreserved=$true;before=$before;post=$post}
 Write-JsonAtomic $Evidence $result
 $result|ConvertTo-Json -Depth 16
 return
}catch{
 $result=[ordered]@{status='FAIL';actions=$actions;error=$_.Exception.Message;stack=$_.ScriptStackTrace}
 Write-JsonAtomic $Evidence $result
 $result|ConvertTo-Json -Depth 10
 throw ('STOP_FAIL_'+$result.error)
}
