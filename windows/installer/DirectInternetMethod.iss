#define MyAppName "Direct Internet Method"
#define MyAppVersion "1.5.4"
#define MyAppPublisher "Direct Internet Method"
#define MyAppExeName "DirectInternetMethod.exe"

[Setup]
AppId={{B5388E8B-9AF3-41F4-87E2-01C9601A36CB}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppPublisher={#MyAppPublisher}
DefaultDirName={localappdata}\Programs\DirectInternetMethod
UsePreviousAppDir=yes
; Historical 1.5.1 appended uninstall logs contain broad cleanup entries.
; Overwriting the old uninstaller log on an accepted same-AppId in-place update
; prevents previously recorded recursive deletion of user-generated evidence.
; New [Files] records remain authoritative, and unknown old files stay preserved.
UninstallLogMode=overwrite
DefaultGroupName=Direct Internet Method
DisableProgramGroupPage=yes
OutputDir=..\..\delivery
OutputBaseFilename=DirectInternetMethod_1.5.4_Windows_Setup
Compression=lzma2/max
SolidCompression=yes
WizardStyle=modern
SetupIconFile=..\app\DirectInternetMethod.ico
UninstallDisplayIcon={app}\app\DirectInternetMethod.exe
PrivilegesRequired=admin
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
Uninstallable=yes
SetupLogging=yes
CloseApplications=yes
RestartApplications=no

[Dirs]
Name: "{commonappdata}\DirectInternetMethod\UserConfig"; Permissions: users-modify

[Files]
Source: "..\app\DirectInternetMethod.exe"; DestDir: "{app}\app"; Flags: ignoreversion
Source: "..\app\DirectInternetMethod.ico"; DestDir: "{app}\app"; Flags: ignoreversion
Source: "..\app\Status.ps1"; DestDir: "{app}\app"; Flags: ignoreversion
Source: "..\..\router_gateway\providers.json"; DestDir: "{app}\app\router_gateway"; Flags: ignoreversion onlyifdoesntexist
Source: "..\docs\*"; DestDir: "{app}\docs"; Flags: ignoreversion recursesubdirs createallsubdirs
Source: "..\manifest.json"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\RELEASE.json"; DestDir: "{app}"; Flags: ignoreversion

Source: "..\app\DirectInternetMethod.Service.exe"; DestDir: "{commonpf}\DirectInternetMethod\Privileged\app"; Flags: ignoreversion
Source: "..\vendor\pwsh\*"; DestDir: "{commonpf}\DirectInternetMethod\Privileged\runtime\pwsh"; Flags: ignoreversion recursesubdirs createallsubdirs
Source: "..\app\Start-Direct.ps1"; DestDir: "{commonpf}\DirectInternetMethod\Privileged\app"; Flags: ignoreversion
Source: "..\app\Stop-Direct.ps1"; DestDir: "{commonpf}\DirectInternetMethod\Privileged\app"; Flags: ignoreversion
Source: "..\app\Recovery.ps1"; DestDir: "{commonpf}\DirectInternetMethod\Privileged\app"; Flags: ignoreversion
Source: "..\app\SafeLegacyProviderRollback.ps1"; DestDir: "{commonpf}\DirectInternetMethod\Privileged\app"; Flags: ignoreversion
Source: "..\bin\ctrld\ctrld.exe"; DestDir: "{commonpf}\DirectInternetMethod\Privileged\bin\ctrld"; Flags: ignoreversion
Source: "..\bin\ctrld\ctrld.toml"; DestDir: "{commonpf}\DirectInternetMethod\Privileged\bin\ctrld"; Flags: ignoreversion
Source: "..\bin\ctrld\LICENSE.txt"; DestDir: "{commonpf}\DirectInternetMethod\Privileged\bin\ctrld"; Flags: ignoreversion
Source: "..\bin\zapret\winws.exe"; DestDir: "{commonpf}\DirectInternetMethod\Privileged\bin\zapret"; Flags: ignoreversion
Source: "..\bin\zapret\WinDivert.dll"; DestDir: "{commonpf}\DirectInternetMethod\Privileged\bin\zapret"; Flags: ignoreversion
Source: "..\bin\zapret\WinDivert64.sys"; DestDir: "{commonpf}\DirectInternetMethod\Privileged\bin\zapret"; Flags: ignoreversion
Source: "..\bin\zapret\cygwin1.dll"; DestDir: "{commonpf}\DirectInternetMethod\Privileged\bin\zapret"; Flags: ignoreversion
Source: "..\bin\zapret\LICENSE.Cygwin.txt"; DestDir: "{commonpf}\DirectInternetMethod\Privileged\bin\zapret"; Flags: ignoreversion
Source: "..\bin\zapret\LGPL3.Cygwin.txt"; DestDir: "{commonpf}\DirectInternetMethod\Privileged\bin\zapret"; Flags: ignoreversion
Source: "..\bin\zapret\GPL3.Cygwin.txt"; DestDir: "{commonpf}\DirectInternetMethod\Privileged\bin\zapret"; Flags: ignoreversion
Source: "..\bin\zapret\hosts.txt"; DestDir: "{commonpf}\DirectInternetMethod\Privileged\bin\zapret"; Flags: ignoreversion
Source: "..\bin\zapret\adult-fallback-hosts.txt"; DestDir: "{commonpf}\DirectInternetMethod\Privileged\bin\zapret"; Flags: ignoreversion
Source: "..\bin\zapret\strong-override-hosts.txt"; DestDir: "{commonpf}\DirectInternetMethod\Privileged\bin\zapret"; Flags: ignoreversion
Source: "..\bin\zapret\LICENSE.txt"; DestDir: "{commonpf}\DirectInternetMethod\Privileged\bin\zapret"; Flags: ignoreversion
Source: "..\bin\zapret\LICENSE.WinDivert.txt"; DestDir: "{commonpf}\DirectInternetMethod\Privileged\bin\zapret"; Flags: ignoreversion

[InstallDelete]
Type: files; Name: "{app}\app\ControlPanel.cmd"
Type: files; Name: "{app}\app\ControlPanel.ps1"
Type: files; Name: "{app}\app\Start.cmd"
Type: files; Name: "{app}\app\Stop.cmd"
Type: files; Name: "{app}\app\Status.cmd"
Type: files; Name: "{app}\app\Recovery.cmd"
Type: files; Name: "{app}\app\Toggle.ps1"
Type: files; Name: "{app}\app\Start-Direct.ps1"
Type: files; Name: "{app}\app\Stop-Direct.ps1"
Type: files; Name: "{app}\app\Recovery.ps1"
Type: files; Name: "{app}\app\DirectInternetMethod.Helper.exe"
; Legacy {app}\bin could contain user files and is not recursively deleted.
Type: files; Name: "{app}\is-*.tmp"
Type: files; Name: "{app}\app\is-*.tmp"

[UninstallDelete]
; Keep user-generated evidence on uninstall (no broad recursive deletion).
Type: files; Name: "{app}\is-*.tmp"
Type: files; Name: "{app}\app\is-*.tmp"
Type: dirifempty; Name: "{app}\app"
Type: dirifempty; Name: "{app}"
; Uninstaller tracks each managed file under Privileged; never delete a mixed directory recursively.
Type: dirifempty; Name: "{commonpf}\DirectInternetMethod\Privileged"
Type: dirifempty; Name: "{commonpf}\DirectInternetMethod"

[Icons]
Name: "{group}\Direct Internet Method"; Filename: "{app}\app\DirectInternetMethod.exe"; WorkingDir: "{app}\app"; IconFilename: "{app}\app\DirectInternetMethod.exe"
Name: "{autodesktop}\Direct Internet Method"; Filename: "{app}\app\DirectInternetMethod.exe"; WorkingDir: "{app}\app"; IconFilename: "{app}\app\DirectInternetMethod.exe"

[Run]
Filename: "{app}\app\DirectInternetMethod.exe"; Description: "Open Direct Internet Method"; Flags: nowait postinstall skipifsilent

[Code]
const
  ServiceName = 'DirectInternetMethodSvc';
  CtrldServiceName = 'ctrld';
  DIM_SC_MANAGER_CONNECT = $0001;
  DIM_SERVICE_QUERY_STATUS = $0004;
  DIM_SERVICE_STOPPED = 1;
  DIM_SERVICE_STOP_PENDING = 3;

type
  TDIMServiceStatus = record
    dwServiceType: DWORD;
    dwCurrentState: DWORD;
    dwControlsAccepted: DWORD;
    dwWin32ExitCode: DWORD;
    dwServiceSpecificExitCode: DWORD;
    dwCheckPoint: DWORD;
    dwWaitHint: DWORD;
  end;

function DIMOpenSCManager(MachineName: String; DatabaseName: String; DesiredAccess: DWORD): THandle;
  external 'OpenSCManagerW@advapi32.dll stdcall';
function DIMOpenService(Manager: THandle; ServiceName: String; DesiredAccess: DWORD): THandle;
  external 'OpenServiceW@advapi32.dll stdcall';
function DIMQueryServiceStatus(Service: THandle; var Status: TDIMServiceStatus): Boolean;
  external 'QueryServiceStatus@advapi32.dll stdcall';
function DIMCloseServiceHandle(Handle: THandle): Boolean;
  external 'CloseServiceHandle@advapi32.dll stdcall';

function RunSc(Params: String; var ResultCode: Integer): Boolean;
begin
  Result := Exec(ExpandConstant('{sys}\sc.exe'), Params, '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
end;

// Native SCM checks avoid locale-dependent text parsing of sc.exe query.
// Any inability to query SCM aborts Setup/Uninstall rather than guessing.
function DIMReadServiceState(const Target: String): DWORD;
var
  Manager: THandle;
  Service: THandle;
  Status: TDIMServiceStatus;
begin
  Manager := DIMOpenSCManager('', '', DIM_SC_MANAGER_CONNECT);
  if Manager = 0 then
    RaiseException('Unable to open Windows Service Control Manager: ' +
      SysErrorMessage(DLLGetLastError));
  try
    Service := DIMOpenService(Manager, Target, DIM_SERVICE_QUERY_STATUS);
    if Service = 0 then
      RaiseException('Unable to query service ' + Target + ': ' +
        SysErrorMessage(DLLGetLastError));
    try
      if not DIMQueryServiceStatus(Service, Status) then
        RaiseException('QueryServiceStatus failed for ' + Target + ': ' +
          SysErrorMessage(DLLGetLastError));
      Result := Status.dwCurrentState;
    finally
      DIMCloseServiceHandle(Service);
    end;
  finally
    DIMCloseServiceHandle(Manager);
  end;
end;

// A successful sc stop request does not mean STOPPED. Wait at most 30s.
procedure DIMStopServiceAndWait(const Target: String);
var
  ResultCode: Integer;
  State: DWORD;
  Attempt: Integer;
begin
  State := DIMReadServiceState(Target);
  if State = DIM_SERVICE_STOPPED then
    exit;
  if State <> DIM_SERVICE_STOP_PENDING then
  begin
    if (not RunSc('stop "' + Target + '"', ResultCode)) or
       ((ResultCode <> 0) and (ResultCode <> 1062)) then
      RaiseException('Unable to stop ' + Target + '. sc.exe exit=' +
        IntToStr(ResultCode));
  end;
  for Attempt := 1 to 120 do
  begin
    if DIMReadServiceState(Target) = DIM_SERVICE_STOPPED then
      exit;
    Sleep(250);
  end;
  RaiseException('Service ' + Target +
    ' did not reach STOPPED in 30 seconds; installation/uninstall aborted.');
end;

function ServiceExists(): Boolean;
var
  ResultCode: Integer;
begin
  Result := RunSc('query "' + ServiceName + '"', ResultCode) and (ResultCode = 0);
end;

function CtrldServiceExists(): Boolean;
var
  ResultCode: Integer;
begin
  Result := RunSc('query "' + CtrldServiceName + '"', ResultCode) and (ResultCode = 0);
end;

function CtrldServiceOwned(): Boolean;
var
  ImagePath: String;
  OwnedExe: String;
begin
  Result := False;
  if not RegQueryStringValue(HKLM, 'SYSTEM\CurrentControlSet\Services\' + CtrldServiceName, 'ImagePath', ImagePath) then
    exit;
  OwnedExe := ExpandConstant('{commonpf}\DirectInternetMethod\Privileged\bin\ctrld\ctrld.exe');
  Result := Pos(LowerCase(OwnedExe), LowerCase(ImagePath)) > 0;
end;

// Refuse a second installation path. Existing AppId updates in the same directory.
function DIMExistingAppPathConflicts(): Boolean;
var
  OldDir: String;
  OtherDir: String;
  Key: String;
begin
  Result := False;
  Key := 'SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\{B5388E8B-9AF3-41F4-87E2-01C9601A36CB}_is1';
  if RegQueryStringValue(HKCU, Key, 'InstallLocation', OtherDir) then
  begin
    Result := True;
    exit;
  end;
  if RegQueryStringValue(HKLM, Key, 'InstallLocation', OldDir) then
  begin
    Result := LowerCase(AddBackslash(OldDir)) <>
      LowerCase(AddBackslash(ExpandConstant('{app}')));
    exit;
  end;
  if FileExists(ExpandConstant('{app}\app\DirectInternetMethod.exe')) then
    Result := True;  // Unknown orphan program copy preserved; not overwritten.
end;

procedure StopCtrldServiceIfOwned();
begin
  if CtrldServiceExists() and CtrldServiceOwned() then
    DIMStopServiceAndWait(CtrldServiceName);
end;

procedure InstallOrUpdateCtrldService();
var
  ResultCode: Integer;
  CtrldExe: String;
  CtrldConfig: String;
  BinPath: String;
  Params: String;
begin
  CtrldExe := ExpandConstant('{commonpf}\DirectInternetMethod\Privileged\bin\ctrld\ctrld.exe');
  CtrldConfig := ExpandConstant('{commonappdata}\DirectInternetMethod\PrivilegedState\DnsRuntime\ctrld\ctrld.toml');
  BinPath := '\"' + CtrldExe + '\" run -s -c \"' + CtrldConfig + '\"';

  if CtrldServiceExists() and (not CtrldServiceOwned()) then
    RaiseException('A different Windows service named ctrld already exists. Direct Internet Method will not overwrite it.');

  if not CtrldServiceExists() then
  begin
    Params := 'create "' + CtrldServiceName + '" binPath= "' + BinPath + '" start= demand DisplayName= "Direct Internet Method DNS Helper"';
    if (not RunSc(Params, ResultCode)) or (ResultCode <> 0) then
      RaiseException('Unable to create owned ctrld service. sc.exe exit=' + IntToStr(ResultCode));
  end
  else
  begin
    Params := 'config "' + CtrldServiceName + '" binPath= "' + BinPath + '" start= demand DisplayName= "Direct Internet Method DNS Helper"';
    if (not RunSc(Params, ResultCode)) or (ResultCode <> 0) then
      RaiseException('Unable to update owned ctrld service. sc.exe exit=' + IntToStr(ResultCode));
  end;

  RunSc('description "' + CtrldServiceName + '" "Owned DNS helper for Direct Internet Method; do not start manually"', ResultCode);
  RunSc('failure "' + CtrldServiceName + '" reset= 0 actions= ""', ResultCode);
end;

procedure StopServiceIfPresent();
begin
  if ServiceExists() then
    DIMStopServiceAndWait(ServiceName);
end;

procedure InstallOrUpdateService();
var
  ResultCode: Integer;
  ServiceExe: String;
  Params: String;
  Sddl: String;
begin
  ServiceExe := ExpandConstant('{commonpf}\DirectInternetMethod\Privileged\app\DirectInternetMethod.Service.exe');

  if not ServiceExists() then
  begin
    Params := 'create "' + ServiceName + '" binPath= "' + ServiceExe + '" start= auto DisplayName= "Direct Internet Method Service"';
    if (not RunSc(Params, ResultCode)) or (ResultCode <> 0) then
      RaiseException('Unable to create Direct Internet Method service. sc.exe exit=' + IntToStr(ResultCode));
  end
  else
  begin
    Params := 'config "' + ServiceName + '" binPath= "' + ServiceExe + '" start= auto DisplayName= "Direct Internet Method Service"';
    if (not RunSc(Params, ResultCode)) or (ResultCode <> 0) then
      RaiseException('Unable to update Direct Internet Method service. sc.exe exit=' + IntToStr(ResultCode));
  end;

  RunSc('description "' + ServiceName + '" "Privilege-separated backend for Direct Internet Method"', ResultCode);

  Sddl := 'D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;LCCR;;;IU)';
  if (not RunSc('sdset "' + ServiceName + '" "' + Sddl + '"', ResultCode)) or (ResultCode <> 0) then
    RaiseException('Unable to set Direct Internet Method service permissions. sc.exe exit=' + IntToStr(ResultCode));

  RunSc('failure "' + ServiceName + '" reset= 86400 actions= restart/5000/restart/10000', ResultCode);
  RunSc('failureflag "' + ServiceName + '" 1', ResultCode);

  if (not RunSc('start "' + ServiceName + '"', ResultCode)) or ((ResultCode <> 0) and (ResultCode <> 1056)) then
    RaiseException('Unable to start Direct Internet Method service. sc.exe exit=' + IntToStr(ResultCode));
end;

// Version monotonicity is checked BEFORE stopping either native service.
// A source-only v1.5.4 candidate must never overwrite a signed/unsigned,
// already-installed v1.5.7 service or its associated uninstaller state.
function DIMBlockUnsafeInstallerVersion(): String;
var
  CandidateVersion: Int64;
  ExistingVersion: Int64;
  ServiceFile: String;
  Key: String;
  DisplayVersion: String;
begin
  Result := '';
  if not StrToVersion('{#MyAppVersion}.0', CandidateVersion) then
  begin
    Result := 'Installer version metadata is invalid; refusing installation.';
    exit;
  end;

  // Fixed OS Program Files path, not InstallLocation or user PATH.
  ServiceFile := ExpandConstant('{commonpf}\DirectInternetMethod\Privileged\app\DirectInternetMethod.Service.exe');
  if FileExists(ServiceFile) then
  begin
    if not GetPackedVersion(ServiceFile, ExistingVersion) then
    begin
      Result := 'Installed privileged service version cannot be verified; refusing overwrite.';
      exit;
    end;
    if ComparePackedVersion(ExistingVersion, CandidateVersion) > 0 then
    begin
      Result := 'Newer Direct Internet Method privileged service is already installed. Downgrade refused.';
      exit;
    end;
  end
  else if ServiceExists() then
  begin
    Result := 'Installed privileged service is registered but its expected executable is unavailable.';
    exit;
  end;

  // The actual Inno Setup AppId registration, not a caller-supplied path.
  Key := 'SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\{B5388E8B-9AF3-41F4-87E2-01C9601A36CB}_is1';
  if RegKeyExists(HKLM, Key) then
  begin
    if not RegQueryStringValue(HKLM, Key, 'DisplayVersion', DisplayVersion) then
    begin
      Result := 'Existing Direct Internet Method version registry evidence is missing.';
      exit;
    end;
    DisplayVersion := Trim(DisplayVersion);
    // Inno DisplayVersion may contain either three or four components.
    if not StrToVersion(DisplayVersion, ExistingVersion) then
    begin
      if not StrToVersion(DisplayVersion + '.0', ExistingVersion) then
      begin
        Result := 'Existing Direct Internet Method version cannot be parsed; refusing overwrite.';
        exit;
      end;
    end;
    if ComparePackedVersion(ExistingVersion, CandidateVersion) > 0 then
    begin
      Result := 'A newer registered Direct Internet Method version is installed. Downgrade refused.';
      exit;
    end;
  end;
end;

function PrepareToInstall(var NeedsRestart: Boolean): String;
var
  StatePath: String;
  LegacyRuntime: String;
begin
  Result := DIMBlockUnsafeInstallerVersion();
  if Result <> '' then
    exit;
  StatePath := ExpandConstant('{commonappdata}\DirectInternetMethod\PrivilegedState\DnsRuntime\state.json');
  LegacyRuntime := ExpandConstant('{commonappdata}\DirectDnsDpiHarness');
  if DirExists(LegacyRuntime) then
  begin
    Result := 'Legacy DNS runtime exists. Owner reconciliation required before upgrade; no automatic delete or ACL reset.';
    exit;
  end;
  if DIMExistingAppPathConflicts() then
  begin
    Result := 'Existing Direct Internet Method installation is registered in a different location, or a previous unregistered program copy exists. Side-by-side installation refused.';
    exit;
  end;
  if FileExists(StatePath) then
  begin
    Result := 'Direct Internet Method is active. Use Stop or Recovery before installing/upgrading.';
    exit;
  end;
  if CtrldServiceExists() and (not CtrldServiceOwned()) then
  begin
    Result := 'A different Windows service named ctrld already exists. Direct Internet Method will not overwrite it.';
    exit;
  end;
  StopCtrldServiceIfOwned();
  StopServiceIfPresent();
  Result := '';
end;

procedure CompletePendingDirectUpdate();
var
  PendingPath: String;
begin
  PendingPath := ExpandConstant('{commonappdata}\DirectInternetMethod\PrivilegedState\pending-update.json');
  // Do not report an update as completed or delete SHA/provenance while Setup
  // is still running. Only the installed service, after restart, may verify
  // the exact staged installer hash and then close its one pending slot.
  if FileExists(PendingPath) then
    Log('Direct Internet Method updater pending verification retained until new service completes SHA-checked cleanup.');
end;

procedure CurStepChanged(CurStep: TSetupStep);
begin
  if CurStep = ssPostInstall then
  begin
    InstallOrUpdateCtrldService();
    InstallOrUpdateService();
    CompletePendingDirectUpdate();
  end;
end;

function InitializeUninstall(): Boolean;
var
  ResultCode: Integer;
  ScriptPath: String;
  PwshPath: String;
  StatePath: String;
  LegacyRuntime: String;
  Args: String;
begin
  LegacyRuntime := ExpandConstant('{commonappdata}\DirectDnsDpiHarness');
  if DirExists(LegacyRuntime) then
  begin
    MsgBox('Legacy DNS runtime requires owner reconciliation. Uninstall cancelled; no network or data change.', mbError, MB_OK);
    Result := False;
    exit;
  end;
  StatePath := ExpandConstant('{commonappdata}\DirectInternetMethod\PrivilegedState\DnsRuntime\state.json');
  if FileExists(StatePath) then
  begin
    ScriptPath := ExpandConstant('{commonpf}\DirectInternetMethod\Privileged\app\Recovery.ps1');
    if not FileExists(ScriptPath) then
    begin
      MsgBox('Direct Method is active but the protected Recovery backend is missing. Uninstall was cancelled to avoid leaving network state behind.', mbError, MB_OK);
      Result := False;
      exit;
    end;

    PwshPath := ExpandConstant('{commonpf}\DirectInternetMethod\Privileged\runtime\pwsh\pwsh.exe');
    if not FileExists(PwshPath) then
    begin
      MsgBox('Direct Method is active but the protected bundled PowerShell runtime is missing. Uninstall was cancelled to avoid leaving network state behind.', mbError, MB_OK);
      Result := False;
      exit;
    end;
    Args := '-NoLogo -NoProfile -NonInteractive -WindowStyle Hidden -ExecutionPolicy Bypass -File "' + ScriptPath + '"';
    if (not Exec(PwshPath, Args, ExtractFileDir(ScriptPath), SW_HIDE, ewWaitUntilTerminated, ResultCode)) or (ResultCode <> 0) then
    begin
      MsgBox('Recovery did not complete. Uninstall was stopped to avoid leaving network state behind.', mbError, MB_OK);
      Result := False;
      exit;
    end;
  end;

  StopCtrldServiceIfOwned();
  StopServiceIfPresent();
  Result := True;
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
var
  ResultCode: Integer;
begin
  if CurUninstallStep = usUninstall then
  begin
    StopCtrldServiceIfOwned();
    if CtrldServiceExists() and CtrldServiceOwned() then
      RunSc('delete "' + CtrldServiceName + '"', ResultCode);
    StopServiceIfPresent();
    RunSc('delete "' + ServiceName + '"', ResultCode);
    Sleep(500);
  end;
end;
