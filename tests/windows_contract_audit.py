#!/usr/bin/env python3
from pathlib import Path
import hashlib,json,re,sys,subprocess
R=Path(__file__).resolve().parents[1]
W=R/"windows"
def txt(rel): return (W/rel).read_text(encoding="utf-8-sig")
start,stop,recovery,status,iss=map(txt,["app/Start-Direct.ps1","app/Stop-Direct.ps1","app/Recovery.ps1","app/Status.ps1","installer/DirectInternetMethod.iss"])
legacy_provider_guard=txt("app/SafeLegacyProviderRollback.ps1")
gui=txt("gui/MainWindow.xaml.cs"); xaml=txt("gui/MainWindow.xaml")
routergui=txt("gui/RouterGatewayClient.cs")
svc=txt("service/Program.cs"); client=txt("gui/ServiceClient.cs"); updater=txt("gui/UpdateClient.cs")
manifest=json.loads(txt("manifest.json")); ctrldcfg=txt("bin/ctrld/ctrld.toml"); hostlist=txt("bin/zapret/hosts.txt"); adult_fallback=txt("bin/zapret/adult-fallback-hosts.txt"); strong_override=txt("bin/zapret/strong-override-hosts.txt")
payload_builder=(R/"tests"/"build_windows_152_payload.ps1").read_text(encoding="utf-8-sig")
installer_builder=(R/"tests"/"build_windows_152_installer.ps1").read_text(encoding="utf-8-sig")
ci_workflow=(R/".github"/"workflows"/"ci.yml").read_text(encoding="utf-8-sig")
signature_gate=(R/"tests"/"windows_distribution_signature_audit.ps1").read_text(encoding="utf-8-sig")
gitattributes=(R/".gitattributes").read_text(encoding="utf-8-sig")
install_registration_guard=(R/"tests"/"windows_install_registration_audit.ps1").read_text(encoding="utf-8-sig")
installed_release_verifier=(R/"tests"/"windows_installed_release_audit.ps1").read_text(encoding="utf-8-sig")
D={"schema":2,"status":"PASS","checks":{},"hashes":{}}
def check(name,cond):
    D["checks"][name]=bool(cond)
    if not cond:D["status"]="FAIL"
def idx(s,x): return s.find(x)

check("start_refuses_broad_tunnel_before_mutation", idx(start,"REFUSE_BROAD_TUNNEL_ROUTE")>=0 and idx(start,"REFUSE_BROAD_TUNNEL_ROUTE") < idx(start,"New-NetIPAddress"))
check("loopback_index_dynamic", all("DestinationPrefix '::1/128'" in x and "$LoopbackIndex=[int]$LoopbackRoute.InterfaceIndex" in x and "$LoopbackIndex=1" not in x for x in (start,stop,recovery)) and "DestinationPrefix '::1/128'" in status and "InterfaceIndex 1" not in status)
check("no_adapter_dns_set", "Set-DnsClientServerAddress" not in start+stop+recovery)
check("no_default_route_create", not re.search(r'(New-NetRoute|route\.exe\s+add|netsh\s+interface\s+ipv4\s+add\s+route)',start,re.I))
check("direct_multiprotocol_engine", all(x in start for x in (
    "$DirectMethods=@('encrypted-dns-doh','http-host-split-tcp80','tls-sni-desync-tcp443','quic-desync-udp443','custom-hostlist','adult-catalog','strategy-profile')",
    "'--wf-tcp=80,443'","'--wf-udp=443'","'--filter-tcp=80'","'--filter-tcp=443'","'--filter-udp=443'","'--filter-l7=quic'",
    "'--dpi-desync-split-pos=method+2'","'--dpi-desync-split-pos=1,midsld'","'--dpi-desync-repeats=6'","'--new'"
)))
check("direct_multiprotocol_scope_controlled", "Add-ScopeHost" in start and "$scope='targeted'" in start and "all-sites" in start and "--hostlist-auto=" not in start)
check("secure_dns_no_os_leak", 'leak_on_upstream_failure = false' in ctrldcfg)
check("start_adapter_dns_regression", "ADAPTER_DNS_CHANGED" in start)
check("start_winhttp_regression", "WINHTTP_PROXY_CHANGED" in start)
check("start_ics_regression", "ICS_CHANGED_LIVE" in start and "ICS_CHANGED_DURING_DNS_STAGE" in start)
check("start_rollback", "Rollback $state" in start and "START_FAIL_" in start)
check("start_exact_process_argument_boundaries", "Start-ExactProcess" in start and "ProcessStartInfo" in start and "$psi.ArgumentList.Add" in start and "Start-Process -FilePath $Ctrld" not in start and "Start-Process -FilePath $Winws" not in start)
check("ctrld_scm_owned_service_architecture", "$CtrldServiceName='ctrld'" in start and "Start-OwnedCtrldService" in start and "CTRLD_SERVICE_PROCESS_OWNERSHIP_MISMATCH" in start and "$cp=Start-ExactProcess $Ctrld" not in start)
check("ctrld_external_service_fail_closed", "REFUSE_EXTERNAL_CTRLD_SERVICE" in start and "REFUSE_EXTERNAL_CTRLD_SERVICE" in stop and "REFUSE_EXTERNAL_CTRLD_SERVICE" in recovery)
check("ctrld_stop_recovery_service_managed", "Stop-OwnedCtrldService" in stop and "Stop-OwnedCtrldService" in recovery)
check("stop_preserves_external_routes", "STOP_MUTATED_EXTERNAL_ROUTES" in stop)
check("stop_preserves_external_nrpt", "STOP_MUTATED_EXTERNAL_NRPT" in stop)
check("stop_preserves_adapter_dns", "STOP_MUTATED_ADAPTER_DNSV4" in stop and "STOP_MUTATED_ADAPTER_DNSV6" in stop)
check("stop_no_state_does_not_remove_ula", "ULA is not removed without state ownership evidence." in stop)
check("recovery_state_root_guard", "STATE_ROOT_OWNERSHIP_MISMATCH" in recovery)
check("recovery_exact_orphan_ula_guard", all(x in recovery for x in ("ULA_OWNERSHIP_AMBIGUOUS","ULA_OWNERSHIP_MISMATCH","$ownedUla","Remove-NetIPAddress","RECOVERY_INCOMPLETE")))
check("status_pid_name_ownership", "Get-PidHealth" in status and "ProcessName" in status)
check("status_external_conflict", all(x in status for x in ("CONFLICT","BLOCKED","VPN/tunnel")))
check("status_fast_primitives", "Win32_SystemDriver" not in status and "Win32_Service" not in status)

def trusted_gui_folder_roots(source,router_source):
    # Preserve organization's existing ProgramFiles and PrivilegedState roots;
    # only ProgramData and per-user LocalAppData may be native known folders.
    return (all(token in source for token in (
      'SHGetKnownFolderPath(ref folderId, 0, IntPtr.Zero, out native)',
      'Marshal.FreeCoTaskMem(native)',
      'ProgramData() => Resolve(new Guid("62ab5d82-fdc1-4dc3-a9dd-070d1d495d97"))',
      'LocalAppData() => Resolve(new Guid("f1b32785-6fba-4fcf-9d55-7b8e7f157091"))',
      'TrustedProgramFilesDirectory()',
      '"PrivilegedState", "DnsRuntime", "state.json"',
    )) and source.count('MachineKnownFolders.ProgramData()')==8
      and source.count('MachineKnownFolders.LocalAppData()')==1
      and router_source.count('MachineKnownFolders.LocalAppData()')==1
      and 'Environment.GetFolderPath(' not in source+router_source)

check("org_gui_config_router_native_knownfolders",
      trusted_gui_folder_roots(gui,routergui))
check("org_gui_folder_roots_reject_env_fallback_negative",
      not trusted_gui_folder_roots(
       gui.replace('MachineKnownFolders.ProgramData()','Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData)',1),routergui)
      and not trusted_gui_folder_roots(
       gui,routergui.replace('MachineKnownFolders.LocalAppData()','Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData)',1)))

check("ui_native_exe_hidden_status_backend", "bundledPwshPath" in gui and '"Privileged", "runtime", "pwsh", "pwsh.exe"' in gui and "CreateNoWindow = true" in gui and "UseShellExecute = false" in gui)
check("ui_no_external_pwsh_dependency", 'ProcessStartInfo("pwsh.exe"' not in gui)
check("ui_no_direct_runas", 'Verb = "runas"' not in gui)
check("ui_uses_service_client", 'ServiceClient.Send(action)' in gui)
check("ui_waits_service_completion", "WaitForActionAsync" in gui and "action-status.json" in gui)
check("ui_blocked_state", '"BLOCKED"' in gui and "Disconnect external VPN/tunnel to Start" in gui)
check("ui_vector_hero", "<Viewbox" in xaml and "زن زندگی آزادی" in xaml)
check("ui_preferred_startup_size_1289x632", 'Width="1289"' in xaml and 'Height="632"' in xaml and 'SizeToContent="Manual"' in xaml)
check("ui_layout_rounding", 'UseLayoutRounding="True"' in xaml and 'SnapsToDevicePixels="True"' in xaml)
check("ui_footer_responsive_no_stack_overflow", '<WrapPanel Orientation="Horizontal">' in xaml and 'TextWrapping="Wrap"' in xaml and '<ColumnDefinition Width="360"/>' in xaml)
check("target_hostlist_scope", "^gemini.google.com" in hostlist.splitlines() and all(x not in hostlist.splitlines() for x in ("pornhub.com","phncdn.com","xvideos.com","xnxx.com","xhamster.com")) and all(x in adult_fallback.splitlines() for x in ("pornhub.com","phncdn.com","xvideos.com","xvideos-cdn.com","xvcdn.com","xnxx.com","xnxx-cdn.com","xhamster.com","xhcdn.com","redtube.com","rdtcdn.com")))
check("critical_global_services_hostlist", all(x in hostlist.splitlines() for x in ("openai.com","chatgpt.com","oaistatic.com","oaiusercontent.com","github.com","githubusercontent.com","githubassets.com","reddit.com","redditstatic.com","redditmedia.com","redd.it")))
check("r073_dns_runtime_private_custody",
    all(x in svc for x in (
        'static string DnsRuntimeDir => Path.Combine(PrivateStateDir, "DnsRuntime");',
        'static string NetworkStatePath => Path.Combine(DnsRuntimeDir, "state.json");',
        'FileSystemAclExtensions.CreateDirectory(BuildPrivateStateAcl(), DnsRuntimeDir);',
        'AssertNoUntrustedAclRights(DnsRuntimeDir,',
        'RejectLegacyDnsRuntime();'))
    and all(x in start for x in (
        "$Runtime=Join-Path $PrivateStateDir 'DnsRuntime'",
        "foreach($path in $custodyPaths)",
        "LEGACY_DNS_RUNTIME_RECONCILIATION_REQUIRED"))
    and all(
        "$Runtime=Join-Path $PrivateStateDir 'DnsRuntime'" in script
        and "function Assert-PrivateDnsRuntimeCustody {" in script
        and "Assert-PrivateDnsRuntimeCustody" in script
        and "DNS_PRIVATE_RUNTIME_UNTRUSTED_MUTATION" in script
        and "LEGACY_DNS_RUNTIME_RECONCILIATION_REQUIRED" in script
        for script in (stop,recovery))
    and all(x in status for x in (
        r"DirectInternetMethod\PrivilegedState\DnsRuntime\state.json",
        "legacyRuntimeUnreconciled"))
    and '"DirectInternetMethod", "PrivilegedState", "DnsRuntime", "state.json"' in gui
    and all(x in iss for x in (
        r"{commonappdata}\DirectInternetMethod\PrivilegedState\DnsRuntime\ctrld\ctrld.toml",
        r"{commonappdata}\DirectInternetMethod\PrivilegedState\DnsRuntime\state.json",
        r"{commonappdata}\DirectInternetMethod\PrivilegedState\pending-update.json",
        "if DirExists(LegacyRuntime) then"))
    and r"DirectDnsDpiHarness\state.json" not in iss
    and r"DirectDnsDpiHarness\ctrld\ctrld.toml" not in iss)

check("r075_legacy_root_cannot_veto_verified_private_stop_recovery",
    all(x in svc for x in (
        'static bool LegacyDnsRuntimeBlocksAction(',
        '(actionName != "stop" && actionName != "recovery") || !privateStateExists',
        'actionName, HasLegacyDnsRuntime(), File.Exists(NetworkStatePath)))'))
    and all(
        "Assert-PrivateDnsRuntimeCustody\n\n" in script
        and "if((Test-Path -LiteralPath $LegacyRuntime) -and" in script
        and "-not(Test-Path -LiteralPath $StatePath -PathType Leaf))" in script
        for script in (stop,recovery))
    and "$privateStateFilePresent=Test-Path -LiteralPath $StatePath -PathType Leaf" in status
    and "$legacyOnlyHold=[bool]($legacyRuntimeUnreconciled -and (-not $privateStateFilePresent))" in status
    and "$mode=if($legacyOnlyHold){'BLOCKED'}elseif($legacyRuntimeUnreconciled){'DEGRADED'}" in status
    and 'StopButton.IsEnabled = mode is "ACTIVE" or "CONFLICT" or "DEGRADED"' in gui
    and 'RecoveryButton.IsEnabled = mode is "DEGRADED" or "CONFLICT"' in gui)

check("r076_orphan_ula_requires_independent_ownership_before_any_mutation",
    all(x in recovery for x in (
        "function Test-UlaRemovalEvidence(",
        "if($StateOwned){return $true}",
        "if($RuleCount -le 0){return $false}",
        "$CtrldCount -gt 0 -or $WinwsCount -gt 0 -or",
        "$DriverCount -gt 0 -or $PrivateRuntimeExists)",
        "$ownedTrace=[bool]($stateOwned -or $ownedRules.Count -gt 0",
        "if($ownedUla){throw 'RECOVERY_ORPHAN_ULA_OWNER_UNVERIFIED'}",
        "$canRemoveOwnedUla=Test-UlaRemovalEvidence",
        "if($ownedUla -and -not $canRemoveOwnedUla)",
        "throw 'RECOVERY_ULA_OWNER_EVIDENCE_INSUFFICIENT'",
        "if($ownedUla -and $canRemoveOwnedUla){\n Remove-NetIPAddress",
    ))
    and recovery.index("if(-not $ownedTrace)") <
        recovery.index("foreach($r in $ownedRules){") <
        recovery.index("Remove-NetIPAddress")
    and recovery.index("if($ownedUla -and -not $canRemoveOwnedUla)") <
        recovery.index("foreach($r in $ownedRules){"))

check("custom_site_hostlist", all(x in start for x in ("$CustomHosts=Join-Path $UserConfigDir 'custom-hosts.txt'","$PrivateStateDir=Join-Path $RuntimeOwnerRoot 'PrivilegedState'", "$RuntimeHostList=Join-Path $PrivateStateDir 'runtime-hosts.txt'", "function Assert-PrivilegedHostListCustody {", "Get-Acl -LiteralPath $path -ErrorAction Stop", "Assert-PrivilegedHostListCustody","USER_CONFIG_INVALID","WriteAllLines($RuntimeHostList")) and all(x in gui for x in ("CustomSites_Click","NormalizeCustomSite","customHostsPath","Maximum 256 entries")) and 'Content="Custom Sites"' in xaml and 'DirectInternetMethod\\UserConfig' in iss and 'users-modify' in iss)
check("strategy_profiles", all(x in start for x in ("$StrategyFile=Join-Path $UserConfigDir 'strategy.txt'","balanced","compatibility","strong","fakedsplit","hostfakesplit","sniext+1","STRATEGY_INVALID")) and all(x in gui for x in ("Strategy_Click","strategyPath","Compatibility","Strong")) and 'Content="Strategy"' in xaml)
check("all_sites_scope_optional_default_targeted", all(x in start for x in ("$ScopeFile=Join-Path $UserConfigDir 'scope.txt'","$scope='targeted'","all-sites","SCOPE_INVALID","Add-ScopeHost")) and all(x in gui for x in ("scopePath","Apply DPI strategy to all web sites (experimental)","all-sites","targeted")))
check("ui_gemini_adult_live_checks", all(x in xaml for x in ('Text="Gemini"','Text="Adult coverage"','x:Name="AdultSiteCheckToggle"','x:Name="GeminiText"','x:Name="AdultSiteText"')) and all(x in gui for x in ("https://www.pornhub.com/","https://www.xvideos.com/","https://www.xnxx.com/","https://xhamster.com/","FmtAdult")) and "pornhub" not in xaml.lower())
check("ui_adult_check_default_off_persisted", all(x in gui for x in ("adultSiteLiveCheck","settings.json","AdultSiteCheckToggle_Changed")) and "bool adultCheckEnabled;" in gui)
check("adult_catalog_opt_in", all(x in gui for x in ("adultCoverageEnabled","adult-enabled.txt","adult-hosts.txt","nsfw-onlydomains.txt","EnsureAdultCatalogAsync","Adult catalog is unexpectedly small","xvideos.com","xnxx.com","xhamster.com")) and all(x in start for x in ("$AdultEnabledFile","$AdultHosts","$AdultFallback","adultHostCount","ADULT_CATALOG_INVALID")) and 'adult-fallback-hosts.txt' in iss)
check("startup_https_health_quorum", all(x in start for x in ("Curl-Probe-Retry","HTTPS_HEALTH_QUORUM_FAIL","$httpsProbePassCount -lt 2","httpsHealth=[ordered]@{required=2")) and all(x not in start for x in ("throw 'YOUTUBE_HTTP80_FAIL'","throw 'YOUTUBE_HTTPS_FAIL'","throw 'OPENAI_HTTPS_FAIL'","throw 'GITHUB_HTTPS_FAIL'")))
check("adult_strong_override_profile", all(x in strong_override.splitlines() for x in ("xhamster.com","xhamsterlive.com","xhcdn.com","reddit.com","redditstatic.com","redditmedia.com","redd.it")) and all(x in start for x in ("$StrongOverrideHostList","strong-override-hosts.txt","--hostlist='+$StrongOverrideHostList","--dpi-desync=fake,hostfakesplit","--dpi-desync-repeats=11")) and 'strong-override-hosts.txt' in iss)
check("ui_openai_403_cannot_be_chatgpt_login_pass",
    'FmtOpenAiApiProbe(await oaTask)' in gui
    and 'ProbeAsync("https://api.openai.com/v1/models", IpText.Text, new[] { "200", "401" })' in gui
    and 'ProbeAsync("https://api.openai.com/v1/models", IpText.Text, new[] { "200", "401", "403" })' not in gui
    and '"403" when p.Reached => "API HTTP 403 forbidden · login unverified"' in gui
    and '"401" when p.Reached => "API HTTP 401 auth required · login unverified"' in gui
    and '"200" when p.Reached => "API HTTP 200 reachable · login unverified"' in gui
    and '"API transport unavailable · login unverified"' in gui)

# Static source contract, not a runtime URL sanitizer or full C# parser.
def exact_gemini_probe(source):
    args = re.findall(r'(?m)^[ \t]*var geminiTask\s*=\s*ProbeAsync\(\s*"([^"\r\n]*)"\s*,', source)
    return args == ["https://gemini.google.com/"]

_probe_fixture = 'var geminiTask = ProbeAsync("https://gemini.google.com/", IpText.Text, codes);'
check("ui_gemini_probe_exact_literal_contract", exact_gemini_probe(_probe_fixture) and not any(exact_gemini_probe(x) for x in (
    '// '+_probe_fixture,
    _probe_fixture+'\n'+_probe_fixture,
    _probe_fixture.replace('https://gemini.google.com/', 'https://example.invalid/?next=https://gemini.google.com/'),
    _probe_fixture.replace('https://gemini.google.com/', 'https://gemini.google.com/example'),
    _probe_fixture.replace('https://gemini.google.com/', 'https://gemini.google.com.example.invalid/'),
    _probe_fixture.replace('https://gemini.google.com/', 'http://gemini.google.com/'),
)))
check("ui_live_probe_semantics", "FAIL · HTTP" in gui and exact_gemini_probe(gui) and "adultTasks is not null" in gui and "full pages" in gui)
check("ui_direct_update_service_handoff", 'ServiceClient.Send("update")' in gui and 'ServiceClient.Send("recovery")' in gui and '"handoff"' in gui and "300000" in gui and "DownloadVerifiedAsync" not in gui and "LaunchInstaller" not in gui)
check("ui_update_advisory_release_digest", "InstallerDigest" in updater and "digest" in updater and "SHA256SUMS.txt" in updater and "DownloadVerifiedAsync" not in updater and "Process.Start" not in updater)

check("service_custom_controls", all(x in svc for x in ("CTRL_START = 128","CTRL_STOP = 129","CTRL_RECOVERY = 130","CTRL_UPDATE = 131")) and "case CTRL_UPDATE:" in svc and "_ = Task.Run(RunUpdateAsync)" in svc)
check("service_direct_update_security", all(x in svc for x in ("LatestReleaseApi","SHA256SUMS.txt","ApiSha256","SHA256.HashDataAsync","CryptographicException","GetLatestUpdateAsync","ParseExpectedSha256")) and "expected.Equals(package.ApiSha256" in svc and "actual.Equals(expected" in svc)
check("service_direct_update_atomic_download", '".part"' in svc and "DownloadWithSystemCurlAsync" in svc and '"-L", "--fail", "--silent", "--show-error"' in svc and '"--max-time", "210"' in svc and "File.Move(partPath, finalPath);" in svc and "OwnedUpdateInstallerPath" in svc and "Prior update still needs verification" in svc and "update-incomplete-preserved" in svc)
check("service_direct_update_silent_installer", all(x in svc for x in ('"/VERYSILENT"','"/SUPPRESSMSGBOXES"','"/NORESTART"','"/NORESTARTAPPLICATIONS"','"/CLOSEAPPLICATIONS"','"/SP-"')) and "UseShellExecute = false" in svc and 'Verb = "runas"' not in svc)
check("service_direct_update_requires_clean_off", "NetworkStatePath" in svc and "Direct Method must be OFF before update." in svc)
check("service_direct_update_post_restart_finalize",
    all(x in svc for x in ("FinalizePendingAfterServiceRestartAsync",
      "_ = Task.Run(FinalizePendingAfterServiceRestartAsync);",
      "FinalizePendingUpdate();",
      "pending-update-finalization-deferred-no-overwrite",
      "update-stage-file-locked-preserving-single-pending-slot",
      "pending-update.json", '"update", "done"', "targetVersion"))
    and "StopEvent.IsSet" in svc)
check("service_direct_update_preserves_registered_user_install", "GetRegisteredInstallDirectory" in svc and "Registry.LocalMachine.OpenSubKey" in svc and "InstallLocation" in svc and '"/DIR=" + installDir' in svc and "DirectInternetMethod.exe" in svc and "manifest.json" in svc)
check("service_action_gate", "SemaphoreSlim ActionGate" in svc and "WaitAsync(0)" in svc)
check("service_action_status", "action-status.json" in svc and "WriteActionStatus" in svc and 'phase = "done"' not in svc)
check("service_fixed_scripts", all(x in svc for x in ('RunActionAsync("Start-Direct.ps1"','RunActionAsync("Stop-Direct.ps1"','RunActionAsync("Recovery.ps1"')))
check("service_hidden_backend", "CreateNoWindow = true" in svc and "WindowStyle = ProcessWindowStyle.Hidden" in svc)
check("service_bundled_pwsh_only", '"runtime", "pwsh", "pwsh.exe"' in svc and 'return File.Exists(p) ? p : "pwsh.exe"' not in svc)
check("service_action_timeout_guard", "WaitForExit(120000)" in svc and "Kill(entireProcessTree: true)" in svc and "exceeded the 120 second safety timeout" in svc)
check("service_action_completion_no_inherited_pipe_deadlock", "RedirectStandardOutput = true" not in svc and "RedirectStandardError = true" not in svc and "ReadToEndAsync" not in svc and 'Log($"action-end:{actionName}:exit={p.ExitCode}")' in svc)
check("ui_wait_timeout_exceeds_service_timeout", "int timeoutMs = 130000" in gui)
check("client_minimum_access", "SERVICE_QUERY_STATUS | SERVICE_USER_DEFINED_CONTROL" in client and "SERVICE_CHANGE_CONFIG" not in client and "SERVICE_START" not in client and "SERVICE_STOP" not in client)
check("installer_service_acl_interactive_users_minimum", "(A;;LCCR;;;IU)" in iss and "sdset" in iss and "(A;;LCCR;;;AU)" not in iss)
check("installer_service_protected_root", "{commonpf}\\DirectInternetMethod\\Privileged" in iss)
check("single_registered_Windows_install_and_preserve_user_evidence",
    'AppId={{B5388E8B-9AF3-41F4-87E2-01C9601A36CB}' in iss
    and "UsePreviousAppDir=yes" in iss and "UninstallLogMode=overwrite" in iss
    and "DIMExistingAppPathConflicts()" in iss
    and "RegQueryStringValue(HKLM, Key, 'InstallLocation', OldDir)" in iss
    and r'Type: filesandordirs; Name: "{app}\evidence"' not in iss
    and r'Type: filesandordirs; Name: "{app}\bin"' not in iss
    and r'Type: filesandordirs; Name: "{commonpf}\DirectInternetMethod\Privileged"' not in iss
    and r'Type: dirifempty; Name: "{commonpf}\DirectInternetMethod\Privileged"' in iss)
check("owned_update_cache_never_duplicates_versioned_installers",
    all(x in svc for x in ("OwnedUpdateInstallerPath", "DirectInternetMethod-update-stage.exe",
       "Previous update is pending" if False else "Prior update still needs verification",
       "File.Move(partPath, finalPath);",
       "update-incomplete-preserved",
       "update-stage-file-locked-preserving-single-pending-slot"))
    and "File.Move(partPath, finalPath, true)" not in svc)

check("legacy_provider_rollback_explicit_only_and_exact_SHA",
    all(k in legacy_provider_guard for k in (
      "PUBLISHED_STABLE_151_INSTALLER_SHA_CHANGED", "PRESERVE_CUSTOM_PROVIDER_BEFORE_LEGACY_151_REINSTALL",
      "PASS_LEGACY_151_PROVIDER_RESTORED_SHA", "FOREIGN_POST_STAGE_PROVIDER_EDIT_PRESERVED",
      "PENDING_SLOT_EXISTS_NO_BLIND_REPLAY", "RESTORED_PROVIDER_SHA_FAILED",
      "LEGACY_151_BINARY_POSTINSTALL_SHA_NOT_ACCEPTED"))
    and "Remove-Item -Recurse" not in legacy_provider_guard
    and 'Source: "..\\app\\SafeLegacyProviderRollback.ps1"; DestDir: "{commonpf}\\DirectInternetMethod\\Privileged\\app"; Flags: ignoreversion' in iss
    and ("privileged","app/SafeLegacyProviderRollback.ps1") in
        {(v["scope"],v["file"]) for v in manifest["files"]})
check("legacy_151_rollback_preserves_custom_bin_tree",
    all(x in legacy_provider_guard for x in ["binFiles","BIN_RESTORATION_SHA_FAILED","FOREIGN_BIN_EDIT_PRESERVED","BIN_SNAPSHOT_UNKNOWN_CONTENT","BIN_STAGED_FILE_CHANGED","FOREIGN_STAGE_SYMLINK"])
    and "Remove-Item -Recurse" not in legacy_provider_guard)
check("inno_preserves_custom_router_gateway_provider_on_upgrade",
    'Source: "..\\..\\router_gateway\\providers.json"; DestDir: "{app}\\app\\router_gateway"; Flags: ignoreversion onlyifdoesntexist' in iss)
check("installer_admin_only_install", "PrivilegesRequired=admin" in iss)
check("installer_service_recovery", 'failure "' in iss and "failureflag" in iss)
check("installer_preserves_pending_update_until_service_SHA_verifies",
    "CompletePendingDirectUpdate" in iss and "pending-update.json" in iss
    and "new service completes SHA-checked cleanup" in iss
    and r"PendingPath := ExpandConstant('{commonappdata}\DirectInternetMethod\PrivilegedState\pending-update.json')" in iss
    and "DeleteFile(PendingPath)" not in iss
    and '"action":"update","phase":"done"' not in iss)
check("installer_ctrld_owned_demand_service", "CtrldServiceName = 'ctrld'" in iss and "InstallOrUpdateCtrldService" in iss and "start= demand" in iss and "CurrentControlSet\\Services\\" in iss)
check("installer_ctrld_collision_fail_closed", "A different Windows service named ctrld already exists" in iss and "CtrldServiceOwned()" in iss)
check("installer_ctrld_owned_uninstall", "StopCtrldServiceIfOwned" in iss and "delete \"" in iss and "CtrldServiceName" in iss)
check("installer_shortcuts_exe", 'DirectInternetMethod.exe' in iss and 'ControlPanel.cmd' not in "\n".join(x for x in iss.splitlines() if x.startswith("Name:")))
check("installer_active_guard", "PrepareToInstall" in iss and "DirectDnsDpiHarness" in iss and "state.json" in iss)
check("installer_bundled_pwsh", '..\\vendor\\pwsh\\*' in iss and 'Privileged\\runtime\\pwsh' in iss and "PowerShell7Available" not in iss)
check("installer_uninstall_recovery_gate", "InitializeUninstall" in iss and "Recovery did not complete" in iss)
check("windows_install_registration_guard", all(x in install_registration_guard for x in ("HKLM:\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall","HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall","noSameAppIdPerUserDuplicate","registeredUninstallerPresent","installedReleaseMatches")))
check("installed_release_verifier_delegates_registration_guard", "windows_install_registration_audit.ps1" in installed_release_verifier and "Where-Object DisplayName" not in installed_release_verifier and "pwsh.exe" in installed_release_verifier)
check("windows_build_shared_exclusive_lock", all(x in payload_builder for x in ("windows-152-build.lock","FileShare]::None","WINDOWS_152_BUILD_LOCKED")) and all(x in installer_builder for x in ("windows-152-build.lock","FileShare]::None","WINDOWS_152_BUILD_LOCKED")))
check("windows_build_python_portability_failfast", all(x in payload_builder for x in (
    "param([switch]$PreflightOnly)",
    "WINDOWS_BUILD_PYTHON_MISSING:",
    "WINDOWS_BUILD_VENDOR_PWSH_SHA_INVALID",
    "WINDOWS_BUILD_PORTABLE_PYTHON_SHA_INVALID",
    "4942B86A6597E5AEE0128DAA00050ED79BC21F6E709A78EB19CBFEB0C2F39AC9",
    r"& $PythonExe '.\tests\build_windows_manifest.py'",
    r"& $PythonExe '.\tests\windows_contract_audit.py'",
)) and "& py " not in payload_builder and
    payload_builder.index("WINDOWS_BUILD_PYTHON_MISSING:") < payload_builder.index("& dotnet publish"))
check("windows_installer_output_stability_guard", all(x in installer_builder for x in ("OUTPUT_STILL_LOCKED_AFTER_ISCC_EXIT","@($Sizes | Select-Object -Unique).Count","OUTPUT_SIZE_UNSTABLE_","outputStableSamples")))
tracked_strong=subprocess.run(["git","ls-files","--error-unmatch","windows/bin/zapret/strong-override-hosts.txt"],cwd=R,text=True,capture_output=True).returncode==0
check("windows_strong_override_source_tracked", tracked_strong)
check("windows_hash_pinned_text_eol_policy", all(x in gitattributes for x in ("windows/bin/zapret/hosts.txt text eol=crlf","windows/bin/zapret/adult-fallback-hosts.txt text eol=lf","windows/bin/zapret/strong-override-hosts.txt text eol=crlf")))
check("optional_signed_diagnostic_fails_closed_but_is_not_public_gate", all(x in signature_gate for x in (
    "Get-AuthenticodeSignature",
    "Assert-EligibleSignerForSmartAppControl -Signature $sig",
    "if([string]$Signature.Status -ne 'Valid')",
    "SELF_SIGNED_SIGNER_NOT_PUBLIC_TRUSTED",
    "SMART_APP_CONTROL_RSA_SIGNER_REQUIRED",
    "CODE_SIGNING_EKU_REQUIRED",
    "PUBLIC_TRUST_CHAIN_UNVERIFIED",
    "FAIL_CLOSED","exit 42"
)))
tag_job_source = ci_workflow.split("  windows-release-contract:",1)[1] if ci_workflow.count("  windows-release-contract:")==1 else ""
check("tag_release_invokes_real_unsigned_three_way_sha_and_hosted_rollback",
    tag_job_source.count("python -B tests/unsigned_public_release_contract.py --public-tag")==1
    and "if: startsWith(github.ref, 'refs/tags/v')" in tag_job_source
    and "GH_TOKEN:" in tag_job_source and "GITHUB_TOKEN:" in tag_job_source
    and "actions: read" in tag_job_source
    and "windows_distribution_signature_audit.ps1" not in tag_job_source
    and "windows_release_draft_asset_stage.ps1" not in tag_job_source
    and "continue-on-error: true" not in tag_job_source
    and "if($LASTEXITCODE -ne 0){ exit $LASTEXITCODE }" in tag_job_source)

draft_stage_source=(R/"tests"/"windows_release_draft_asset_stage.ps1").read_text(encoding="utf-8-sig")
draft_fixture_source=(R/"tests"/"windows_release_draft_asset_contract.ps1").read_text(encoding="utf-8-sig")
windows_source_section=ci_workflow.split("  windows-source:",1)[1].split("  windows-release-contract:",1)[0]
check("windows_ci_runs_offline_draft_staging_negative_regressions",
    windows_source_section.count("pwsh.exe -NoProfile -NonInteractive -File tests/windows_release_draft_asset_contract.ps1")==1
    and "continue-on-error: true" not in windows_source_section)
check("windows_source_ci_runs_unsigned_release_negative_fixtures",
    windows_source_section.count("python tests/unsigned_public_release_contract.py --fixtures")==1)
check("unsigned_publication_never_requires_private_signed_draft_staging",
    "windows_release_draft_asset_stage.ps1" not in tag_job_source
    and "windows_distribution_signature_audit.ps1" not in tag_job_source
    and "unsigned_public_release_contract.py --fixtures" in tag_job_source
    and "unsigned_public_release_contract.py --public-tag" in tag_job_source
    and "continue-on-error: true" not in tag_job_source)
check("unsigned_verifier_checks_remote_sha_and_raw_hosted_receipts",
    all(s in (R/"tests"/"unsigned_public_release_contract.py").read_text(encoding="utf-8-sig") for s in (
    "PUBLIC_THREE_WAY_SHA_DISAGREEMENT", "HOSTED_RAW_REPORT_SHA_MISMATCH",
    "HOSTED_REPORT_UNRESOLVED_ERRORS", "GITHUB_RUN_NOT_SUCCESS",
    "SIGNING_POLICY_MUST_NOT_BE_REQUIRED")))

check("draft_release_stager_fails_closed_on_identity_digest_and_rerun",
    all(s in draft_stage_source for s in (
        "RELEASE_NOT_PRIVATE_DRAFT","RELEASE_TARGET_COMMIT_MISMATCH","SIGNED_DRAFT_INSTALLER_DIGEST_MISMATCH",
        "SIGNED_DRAFT_INSTALLER_ASSET_ORIGIN_MISMATCH","UNSAFE_RERUN_STAGING_PATH_OCCUPIED",
        "TAG_CHECKOUT_COMMIT_MISMATCH","SIGNED_DRAFT_INSTALLER_DOWNLOADED_SHA_MISMATCH","exit 42")))
check("draft_release_negative_fixtures_present",
    all(s in draft_fixture_source for s in (
        "Deny 'published'","Deny 'tag'","Deny 'commit'","Deny 'duplicate'",
        "Deny 'digest'","Deny 'origin'","PASS 10/10")))

# Check the actual grouped pwsh step. A global count of exit guards can
# mask a missing immediate guard after an earlier native Python command.
audit_section=ci_workflow.partition("      - name: Full Windows and Router Gateway contract audits\n")[2].partition(
    "      - name: Verify raw Linux proof negative fixtures for v1.5.3 tag\n")[0]
audit_lines=audit_section.splitlines()
audited_calls=[i for i,line in enumerate(audit_lines) if line.strip().startswith("python tests/")]
check("windows_ci_external_audits_fail_fast",
    bool(audit_section) and len(audited_calls)>=11 and
    all(i+1<len(audit_lines) and
        audit_lines[i+1].strip()=="if($LASTEXITCODE -ne 0){ exit $LASTEXITCODE }"
        for i in audited_calls))

files={(x["scope"],x["file"]) for x in manifest["files"]}
check("manifest_version", manifest.get("version")=="1.5.4")
check("manifest_direct_update", manifest.get("directUpdate",{}).get("userUacRequired") is False and "SHA256SUMS.txt" in manifest.get("directUpdate",{}).get("integrity",""))
check("manifest_native_exe", ("user","app/DirectInternetMethod.exe") in files)
check("manifest_router_gateway_data", ("user","app/router_gateway/providers.json") in files)
check("manifest_adult_fallback", ("privileged","bin/zapret/adult-fallback-hosts.txt") in files)
check("manifest_strong_override", ("privileged","bin/zapret/strong-override-hosts.txt") in files)
check("manifest_service", ("privileged","app/DirectInternetMethod.Service.exe") in files)
check("manifest_no_helper", not any(x[1].endswith("Helper.exe") for x in files))
check("manifest_bundled_pwsh", manifest.get("bundledPowerShellVersion")=="7.6.6" and manifest.get("bundledPowerShellArchiveSha256")=="02FE458BE20493FBDF43F61EA20610B811EE6C738AB1676C61B9CFCD1A33C860" and ("privileged","runtime/pwsh/pwsh.exe") in files)
check("manifest_bundled_pwsh_tree", sum(1 for s,f in files if s=="privileged" and f.startswith("runtime/pwsh/")) >= 650)
check("manifest_no_legacy_launchers", not any(scope=="user" and (f.endswith(".cmd") or f in {"app/ControlPanel.ps1","app/Toggle.ps1"}) for scope,f in files))

pin_paths={
"ctrld.exe":"bin/ctrld/ctrld.exe",
"ctrld.toml":"bin/ctrld/ctrld.toml",
"winws.exe":"bin/zapret/winws.exe",
"WinDivert.dll":"bin/zapret/WinDivert.dll",
"WinDivert64.sys":"bin/zapret/WinDivert64.sys",
"cygwin1.dll":"bin/zapret/cygwin1.dll",
"hosts.txt":"bin/zapret/hosts.txt",
"adult-fallback-hosts.txt":"bin/zapret/adult-fallback-hosts.txt",
"strong-override-hosts.txt":"bin/zapret/strong-override-hosts.txt",
}
start_pins=dict(re.findall(r"'([^']+)'='([0-9A-F]{64})'",start))
pin_actual={k:hashlib.sha256((W/v).read_bytes()).hexdigest().upper() for k,v in pin_paths.items()}
D["selfIntegrityPins"]={"declared":{k:start_pins.get(k) for k in pin_paths},"actual":pin_actual}
check("start_self_integrity_pins",all(start_pins.get(k)==v for k,v in pin_actual.items()))

expected={
"ctrld":"FC966FD7DD5EE850A9709F632789CFB5BBC06C45D903D24B8ECFCE3306B658CD",
"winws":"A14BFF1DF6234EA555D2E0C61B589F0707C0B12D6C9B7EECCDA76012154996E8",
"windivertdll":"C1E060EE19444A259B2162F8AF0F3FE8C4428A1C6F694DCE20DE194AC8D7D9A2",
"windivertsys":"8DA085332782708D8767BCACE5327A6EC7283C17CFB85E40B03CD2323A90DDC2",
"pwsh":"BFB46AF89433268872DDB43D1CA7A3F433452EE91ED356A9786940F90118E285"}
for name,rel in (("ctrld","bin/ctrld/ctrld.exe"),("winws","bin/zapret/winws.exe"),("windivertdll","bin/zapret/WinDivert.dll"),("windivertsys","bin/zapret/WinDivert64.sys"),("pwsh","vendor/pwsh/pwsh.exe")):
    h=hashlib.sha256((W/rel).read_bytes()).hexdigest().upper();D["hashes"][name]=h;check("runtime_"+name+"_pin",h==expected[name])

thirdparty_notice_hashes={
    "LICENSE.WinDivert.txt":"14A0CB5214D536E4FDAE6AA3F5696F981EEDA106CD026E9794BBA489EE79D628",
    "LICENSE.Cygwin.txt":"794433752103CF4BBB4A84A1BDB8FBC150ABB1762704BB35FECC9F7F820BE984",
    "LGPL3.Cygwin.txt":"DA7EABB7BAFDF7D3AE5E9F223AA5BDC1EECE45AC569DC21B3B037520B4464768",
    "GPL3.Cygwin.txt":"8CEB4B9EE5ADEDDE47B31E975C1D90C73AD27B6B165A1DCD80C7C545EB65B903",
}
def checked_notice_mapping(filename):
    src = r"..\bin\zapret" + "\\" + filename
    dest = r"{commonpf}\DirectInternetMethod\Privileged\bin\zapret"
    line = 'Source: "' + src + '"; DestDir: "' + dest + '"; Flags: ignoreversion'
    return iss.splitlines().count(line)==1
check("installer_four_upstream_license_notices_byte_pinned",
    all(
       (W/"bin"/"zapret"/filename).is_file()
       and hashlib.sha256((W/"bin"/"zapret"/filename).read_bytes()).hexdigest().upper()==expected
       and checked_notice_mapping(filename)
       and "windows/bin/zapret/"+filename+" text eol=lf" in gitattributes
       for filename,expected in thirdparty_notice_hashes.items()
    ))

print(json.dumps(D,indent=2))
sys.exit(0 if D["status"]=="PASS" else 20)
