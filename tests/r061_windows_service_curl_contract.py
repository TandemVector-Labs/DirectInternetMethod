#!/usr/bin/env python3
"""R061 no-execution Windows service curl provenance contract, with negative fixtures."""
import pathlib
import re
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
SOURCE = ROOT / "windows" / "service" / "Program.cs"


def service_method(text):
    match = re.search(
        r"static async Task DownloadWithSystemCurlAsync\b[\s\S]*?(?=\n    static async Task RunUpdateAsync\b)",
        text,
    )
    if not match:
        raise AssertionError("R061_DOWNLOAD_METHOD_NOT_FOUND")
    return match.group(0)


def require_contract(text):
    method = service_method(text)
    required = (
        "Environment.SystemDirectory",
        "string.IsNullOrWhiteSpace(systemFolder)",
        "Path.IsPathFullyQualified(systemFolder)",
        'Path.GetFullPath(Path.Combine(systemFolder, "curl.exe"))',
        "if (!File.Exists(curl))",
        "new ProcessStartInfo(curl)",
        "UseShellExecute = false",
        "psi.ArgumentList.Add(arg)",
        "using var p = Process.Start(psi)",
        "await p.WaitForExitAsync(ct)",
    )
    for fragment in required:
        if fragment not in method:
            raise AssertionError("R061_MISSING_" + fragment)
    forbidden = (
        "Environment.GetFolderPath(",
        "Environment.GetEnvironmentVariable(",
        'new ProcessStartInfo("curl.exe")',
        "UseShellExecute = true",
        "psi.Arguments =",
        'Process.Start("curl.exe"',
    )
    for fragment in forbidden:
        if fragment in method:
            raise AssertionError("R061_UNSAFE_" + fragment)
    if method.index("Path.IsPathFullyQualified(systemFolder)") > method.index("new ProcessStartInfo(curl)"):
        raise AssertionError("R061_GUARD_AFTER_PROCESS_PLAN")
    if method.index("if (!File.Exists(curl))") > method.index("new ProcessStartInfo(curl)"):
        raise AssertionError("R061_EXISTENCE_AFTER_PROCESS_PLAN")
    return True



def require_installer_stage_pin(source):
    """The hashed file handle must stay open until the trusted image is started."""
    start=source.index("    static async Task RunUpdateAsync()")
    stop=source.index("    static async Task RunActionAsync(", start)
    body=source[start:stop]
    required=(
        "File.Move(partPath, finalPath);",
        "File.GetAttributes(finalPath) & FileAttributes.ReparsePoint",
        "File.GetAttributes(UpdatesDir) & FileAttributes.ReparsePoint",
        "using var pinnedInstaller = new FileStream(",
        "finalPath, FileMode.Open, FileAccess.Read, FileShare.Read",
        "SHA256.HashData(pinnedInstaller)",
        "pinnedSha.Equals(actual, StringComparison.OrdinalIgnoreCase)",
        "throw new CryptographicException(\"Owned installer staging bytes changed before launch.\")",
        "WriteJsonAtomic(PendingUpdatePath, new",
        "var psi = new ProcessStartInfo(finalPath)",
        "var installer = Process.Start(psi);",
    )
    at=0
    for fragment in required:
        position=body.find(fragment,at)
        if position<0:
            raise AssertionError("R068_STAGE_GUARD_MISSING_OR_OUT_OF_ORDER:"+fragment)
        at=position+len(fragment)
    if "FileShare.ReadWrite" in body or "FileShare.Read | FileShare.Delete" in body:
        raise AssertionError("R068_STAGE_WRITABLE_OR_DELETABLE_WHILE_PINNED")
    return True



def require_owned_updater_acl_guard(source):
    begin=source.find("    static void AssertNoUntrustedAclRights(")
    end=source.find("    static async Task DownloadWithSystemCurlAsync(",begin)
    if begin<0 or end<0:
        raise AssertionError("R069_ACL_INSPECTION_HELPER_MISSING")
    method=source[begin:end]
    required=(
        "new DirectoryInfo(directory)",
        "FileAttributes.ReparsePoint",
        "GetAccessControl(AccessControlSections.Access | AccessControlSections.Owner)",
        "GetOwner(typeof(SecurityIdentifier))",
        "WellKnownSidType.LocalSystemSid",
        "WellKnownSidType.BuiltinAdministratorsSid",
        "GetAccessRules(true, true, typeof(SecurityIdentifier))",
        "PropagationFlags.InheritOnly",
        "(rule.FileSystemRights & forbiddenRights) != 0",
        "AssertNoUntrustedAclRights(RuntimeDir,",
        "FileSystemRights.DeleteSubdirectoriesAndFiles",
        "AssertNoUntrustedAclRights(UpdatesDir,",
        "FileSystemRights.Write | FileSystemRights.Delete",
    )
    for fragment in required:
        if fragment not in method:
            raise AssertionError("R069_ACL_REQUIRED_FRAGMENT_MISSING:"+fragment)
    start=source.index("    static async Task RunUpdateAsync()")
    finish=source.index("    static async Task RunActionAsync(",start)
    update=source[start:finish]
    ordered=(
        "Directory.CreateDirectory(UpdatesDir);",
        "VerifyUpdaterStagingCustody();",
        "UpdateHttp.GetStringAsync(package.ChecksumsUrl",
        "DownloadWithSystemCurlAsync(package.InstallerUrl",
    )
    last=0
    for fragment in ordered:
        index=update.find(fragment,last)
        if index<0:
            raise AssertionError("R069_ACL_CHECK_NOT_BEFORE_DOWNLOAD:"+fragment)
        last=index+len(fragment)
    if "SetAccessControl(" in method or "SetAccessControl(" in update:
        raise AssertionError("R069_SILENT_NATIVE_ACL_CHANGE_FORBIDDEN")
    return True



def require_r070_private_runtime(source, gui):
    required = (
        'static string PrivateStateDir => Path.Combine(RuntimeDir, "PrivilegedState");',
        'static string LogPath => Path.Combine(PrivateStateDir, "service.log");',
        'static string ActionStatusPath => Path.Combine(PrivateStateDir, "action-status.json");',
        'static string UpdatesDir => Path.Combine(PrivateStateDir, "updates");',
        'static string PendingUpdatePath => Path.Combine(PrivateStateDir, "pending-update.json");',
        'FileSystemAclExtensions.CreateDirectory(BuildPrivateStateAcl(), PrivateStateDir);',
        'AssertNoUntrustedAclRights(PrivateStateDir,',
        'acl.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);',
        'WellKnownSidType.LocalSystemSid, FileSystemRights.FullControl',
        'WellKnownSidType.BuiltinAdministratorsSid, FileSystemRights.FullControl',
        'WellKnownSidType.BuiltinUsersSid, FileSystemRights.ReadAndExecute',
        'FileSystemRights.Write | FileSystemRights.Delete',
        'File.Exists(LegacyPendingUpdatePath)',
    )
    for fragment in required:
        if fragment not in source:
            raise AssertionError("R070_MISSING_" + fragment)
    if source.count("EnsurePrivateStateDirectory();") < 5:
        raise AssertionError("R070_PRIVILEGED_IO_UNGUARDED")
    if 'Directory.CreateDirectory(RuntimeDir);\n            File.AppendAllText(LogPath,' in source:
        raise AssertionError("R070_INSECURE_LEGACY_LOG")
    if '"DirectInternetMethod", "PrivilegedState", "action-status.json"' not in gui:
        raise AssertionError("R070_GUI_STATUS_NOT_MIGRATED")
    if '"DirectInternetMethod", "action-status.json"' in gui:
        raise AssertionError("R070_GUI_OLD_STATUS_PATH")
    return True



def require_r071_private_hostlist(script):
    required=(
        "$RuntimeOwnerRoot=Join-Path $env:ProgramData 'DirectInternetMethod'",
        "$PrivateStateDir=Join-Path $RuntimeOwnerRoot 'PrivilegedState'",
        "$RuntimeHostList=Join-Path $PrivateStateDir 'runtime-hosts.txt'",
        "function Assert-PrivilegedHostListCustody {",
        "Get-Acl -LiteralPath $path -ErrorAction Stop",
        "$acl.GetOwner([Security.Principal.SecurityIdentifier])",
        "[IO.FileAttributes]::ReparsePoint",
        "[Security.AccessControl.FileSystemRights]::Write",
        "PRIVILEGED_HOSTLIST_UNTRUSTED_MUTATION",
        "Assert-PrivilegedHostListCustody",
    )
    for s in required:
        if s not in script:
            raise AssertionError("R071_RUNTIME_HOSTLIST_MISSING_"+s)
    if "$RuntimeHostList=Join-Path $env:ProgramData 'DirectInternetMethod" in script:
        raise AssertionError("R071_HOSTLIST_IN_UNTRUSTED_PARENT")
    preflight = "Assert-PrivilegedHostListCustody\nNew-Item -ItemType Directory"
    if preflight not in script:
        raise AssertionError("R071_GUARD_MISSING_BEFORE_NETWORK_SIDE_EFFECTS")
    if script.index(preflight) >= script.index("[IO.File]::WriteAllLines($RuntimeHostList,"):
        raise AssertionError("R071_GUARD_AFTER_HOSTLIST_WRITE")
    return True



def require_r073_dns_runtime(svc, start, stop, recovery, status, gui, installer):
    required_service = (
        'static string DnsRuntimeDir => Path.Combine(PrivateStateDir, "DnsRuntime");',
        'static string NetworkStatePath => Path.Combine(DnsRuntimeDir, "state.json");',
        'FileSystemAclExtensions.CreateDirectory(BuildPrivateStateAcl(), DnsRuntimeDir);',
        'AssertNoUntrustedAclRights(DnsRuntimeDir,',
        'RejectLegacyDnsRuntime();',
    )
    for term in required_service:
        if term not in svc:
            raise AssertionError("R073_SERVICE_MISSING_" + term)
    for name, script in (("START", start), ("STOP", stop), ("RECOVERY", recovery)):
        for term in ("$Runtime=Join-Path $PrivateStateDir 'DnsRuntime'",
                     "LEGACY_DNS_RUNTIME_RECONCILIATION_REQUIRED"):
            if term not in script:
                raise AssertionError("R073_" + name + "_MISSING_" + term)
        if "$Runtime=Join-Path $env:ProgramData 'DirectDnsDpiHarness'" in script:
            raise AssertionError("R073_" + name + "_USER_WRITABLE_STATE")
    if "foreach($path in $custodyPaths)" not in start or \
       "Assert-PrivilegedHostListCustody" not in start:
        raise AssertionError("R073_START_PARENT_ACL_MISSING")
    for name, script in (("STOP",stop),("RECOVERY",recovery)):
        if "function Assert-PrivateDnsRuntimeCustody {" not in script or \
           "Assert-PrivateDnsRuntimeCustody" not in script or \
           "DNS_PRIVATE_RUNTIME_UNTRUSTED_MUTATION" not in script or \
           "Assert-PrivateDnsRuntimeCustody\n\n" not in script:
            raise AssertionError("R073_" + name + "_ACL_MISSING")
    if r"DirectInternetMethod\PrivilegedState\DnsRuntime\state.json" not in status or \
       "legacyRuntimeUnreconciled" not in status:
        raise AssertionError("R073_STATUS_MIGRATION")
    if '"DirectInternetMethod", "PrivilegedState", "DnsRuntime", "state.json"' not in gui:
        raise AssertionError("R073_GUI_MIGRATION")
    for term in (
        r"{commonappdata}\DirectInternetMethod\PrivilegedState\DnsRuntime\ctrld\ctrld.toml",
        r"{commonappdata}\DirectInternetMethod\PrivilegedState\DnsRuntime\state.json",
        r"{commonappdata}\DirectInternetMethod\PrivilegedState\pending-update.json",
        "if DirExists(LegacyRuntime) then",
    ):
        if term not in installer:
            raise AssertionError("R073_INSTALLER_MISSING_" + term)
    if r"DirectDnsDpiHarness\state.json" in installer or \
       r"DirectDnsDpiHarness\ctrld\ctrld.toml" in installer:
        raise AssertionError("R073_INSTALLER_OLD_ACTIVE_PATH")
    return True



def require_r075_legacy_cleanup_not_user_veto(svc, stop, recovery, status):
    for fragment in (
        'static bool LegacyDnsRuntimeBlocksAction(',
        '(actionName != "stop" && actionName != "recovery") || !privateStateExists',
        'actionName, HasLegacyDnsRuntime(), File.Exists(NetworkStatePath)))',
        'if (HasLegacyDnsRuntime())',
        'RejectLegacyDnsRuntime();',
    ):
        if fragment not in svc:
            raise AssertionError("R075_SERVICE_MISSING_" + fragment)
    start_updater = svc.index("    static async Task RunUpdateAsync()")
    run_action = svc.index("    static async Task RunActionAsync(", start_updater)
    if "RejectLegacyDnsRuntime();" not in svc[start_updater:run_action]:
        raise AssertionError("R075_UPDATE_LEGACY_HOLD_MISSING")
    for name, script in (("STOP",stop),("RECOVERY",recovery)):
        for fragment in (
            "Assert-PrivateDnsRuntimeCustody\n\n",
            "if((Test-Path -LiteralPath $LegacyRuntime) -and",
            "-not(Test-Path -LiteralPath $StatePath -PathType Leaf))",
            "LEGACY_DNS_RUNTIME_RECONCILIATION_REQUIRED",
        ):
            if fragment not in script:
                raise AssertionError("R075_" + name + "_MISSING_" + fragment)
        if script.index("Assert-PrivateDnsRuntimeCustody\n\n") >= script.index(
                "if((Test-Path -LiteralPath $LegacyRuntime) -and"):
            raise AssertionError("R075_" + name + "_GUARD_ORDER")
        if "if(Test-Path -LiteralPath $LegacyRuntime){\n    throw" in script:
            raise AssertionError("R075_" + name + "_UNCONDITIONAL_LEGACY_VETO")
    for fragment in (
        "$privateStateFilePresent=Test-Path -LiteralPath $StatePath -PathType Leaf",
        "$legacyOnlyHold=[bool]($legacyRuntimeUnreconciled -and (-not $privateStateFilePresent))",
        "$mode=if($legacyOnlyHold){'BLOCKED'}elseif($legacyRuntimeUnreconciled){'DEGRADED'}",
        "privateStateFilePresent=$privateStateFilePresent",
    ):
        if fragment not in status:
            raise AssertionError("R075_STATUS_MISSING_" + fragment)
    return True



def require_r076_recovery_ula_ownership_guard(recovery):
    fn = recovery.index("function Test-UlaRemovalEvidence(")
    evidence = recovery.index("$ownedTrace=[bool](")
    gate = recovery.index("if(-not $ownedTrace)", evidence)
    proof = recovery.index("$canRemoveOwnedUla=Test-UlaRemovalEvidence",gate)
    deny = recovery.index("if($ownedUla -and -not $canRemoveOwnedUla)",proof)
    mutation = recovery.index("foreach($r in $ownedRules){",deny)
    remove = recovery.index("Remove-NetIPAddress", mutation)
    if not (fn < evidence < gate < proof < deny < mutation < remove):
        raise AssertionError("R076_ULA_GUARD_ORDER")
    require = (
        "if($StateOwned){return $true}",
        "if($RuleCount -le 0){return $false}",
        "$CtrldCount -gt 0 -or $WinwsCount -gt 0 -or",
        "$DriverCount -gt 0 -or $PrivateRuntimeExists)",
        "if($ownedUla){throw 'RECOVERY_ORPHAN_ULA_OWNER_UNVERIFIED'}",
        "throw 'RECOVERY_ULA_OWNER_EVIDENCE_INSUFFICIENT'",
        "if($ownedUla -and $canRemoveOwnedUla){\n Remove-NetIPAddress",
        "return\n}\n$canRemoveOwnedUla=Test-UlaRemovalEvidence",
    )
    for term in require:
        if term not in recovery:
            raise AssertionError("R076_ULA_GUARD_MISSING_" + term)
    if "$ownedTrace=[bool]($stateOwned -or $ownedRules.Count -gt 0" not in recovery:
        raise AssertionError("R076_MISSING_NON_ULA_INDEPENDENT_TRACE")
    if "$ownedDrivers.Count -gt 0 -or $runtimeExists)" not in recovery:
        raise AssertionError("R076_PROVENANCE_DEFINITION_MISSING")
    if "$ownedUla -or $ownedRules" in recovery:
        raise AssertionError("R076_ULA_SELF_CORROBORATION")
    return True


class TestSystemCurlProvenance(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.src = SOURCE.read_text(encoding="utf-8")

    def test_valid_service_source(self):
        self.assertTrue(require_contract(self.src))

    def test_fail_closed_to_old_special_folder_lookup(self):
        text = self.src.replace(
            "Environment.SystemDirectory",
            "Environment.GetFolderPath(Environment.SpecialFolder.System)",
        )
        with self.assertRaises(AssertionError):
            require_contract(text)

    def test_fail_closed_to_path_lookup(self):
        text = self.src.replace("Environment.SystemDirectory", 'Environment.GetEnvironmentVariable("PATH")')
        with self.assertRaises(AssertionError):
            require_contract(text)

    def test_fail_closed_if_absolute_path_guard_removed(self):
        text = self.src.replace("!Path.IsPathFullyQualified(systemFolder)", "false")
        with self.assertRaises(AssertionError):
            require_contract(text)

    def test_fail_closed_if_process_shell_enabled(self):
        method = service_method(self.src).replace("UseShellExecute = false", "UseShellExecute = true")
        with self.assertRaises(AssertionError):
            require_contract(self.src.replace(service_method(self.src), method))

    def test_fail_closed_to_non_tokenized_arguments(self):
        method = service_method(self.src).replace("psi.ArgumentList.Add(arg)", "psi.Arguments = arg")
        with self.assertRaises(AssertionError):
            require_contract(self.src.replace(service_method(self.src), method))

    def test_fail_closed_to_bare_executable(self):
        method = service_method(self.src).replace("new ProcessStartInfo(curl)", 'new ProcessStartInfo("curl.exe")')
        with self.assertRaises(AssertionError):
            require_contract(self.src.replace(service_method(self.src), method))

    def test_checksum_still_verified_before_installer_execution(self):
        source = self.src
        self.assertIn("await Sha256FileAsync(partPath, timeout.Token)", source)
        self.assertIn("actual.Equals(expected, StringComparison.OrdinalIgnoreCase)", source)
        self.assertIn("var psi = new ProcessStartInfo(finalPath)", source)
        self.assertLess(
            source.index("await Sha256FileAsync(partPath, timeout.Token)"),
            source.index("var psi = new ProcessStartInfo(finalPath)"),
        )



    # A previous digest of .part is insufficient: finalPath can be replaced
    # after File.Move but before Process.Start unless its *actual* handle is held.
    def test_r068_stage_handle_pinned_through_process_start(self):
        self.assertTrue(require_installer_stage_pin(self.src))

    def test_r068_denies_writable_sharing_regression(self):
        if "using var pinnedInstaller = new FileStream(" not in self.src:
            self.skipTest("R068 guard not yet implemented")
        altered=self.src.replace(
            "finalPath, FileMode.Open, FileAccess.Read, FileShare.Read",
            "finalPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite")
        self.assertNotEqual(altered,self.src)
        with self.assertRaises(AssertionError):
            require_installer_stage_pin(altered)

    def test_r068_denies_unpinned_hash_source(self):
        if "using var pinnedInstaller = new FileStream(" not in self.src:
            self.skipTest("R068 guard not yet implemented")
        altered=self.src.replace(
            "SHA256.HashData(pinnedInstaller)",
            "SHA256.HashData(File.OpenRead(finalPath))")
        self.assertNotEqual(altered,self.src)
        with self.assertRaises(AssertionError):
            require_installer_stage_pin(altered)

    def test_r068_denies_stage_digest_comparison_removed(self):
        if "using var pinnedInstaller = new FileStream(" not in self.src:
            self.skipTest("R068 guard not yet implemented")
        altered=self.src.replace(
            "pinnedSha.Equals(actual, StringComparison.OrdinalIgnoreCase)",
            "pinnedSha.Length > 0")
        self.assertNotEqual(altered,self.src)
        with self.assertRaises(AssertionError):
            require_installer_stage_pin(altered)

    def test_r068_denies_staged_file_reparse_guard_removed(self):
        if "using var pinnedInstaller = new FileStream(" not in self.src:
            self.skipTest("R068 guard not yet implemented")
        altered=self.src.replace(
            "File.GetAttributes(finalPath) & FileAttributes.ReparsePoint",
            "File.GetAttributes(finalPath) & FileAttributes.Hidden")
        self.assertNotEqual(altered,self.src)
        with self.assertRaises(AssertionError):
            require_installer_stage_pin(altered)

    def test_r068_denies_staging_dir_reparse_guard_removed(self):
        if "using var pinnedInstaller = new FileStream(" not in self.src:
            self.skipTest("R068 guard not yet implemented")
        altered=self.src.replace(
            "File.GetAttributes(UpdatesDir) & FileAttributes.ReparsePoint",
            "File.GetAttributes(UpdatesDir) & FileAttributes.Hidden")
        self.assertNotEqual(altered,self.src)
        with self.assertRaises(AssertionError):
            require_installer_stage_pin(altered)

    def test_r068_denies_hash_after_process_start(self):
        if "using var pinnedInstaller = new FileStream(" not in self.src:
            self.skipTest("R068 guard not yet implemented")
        token="var installer = Process.Start(psi);"
        altered=self.src.replace(
            token,"var installer = Process.Start(psi);\n"
            "            // disallow delaying verification until after start\n"
            "            var pinnedSha = Convert.ToHexString(SHA256.HashData(pinnedInstaller));"
        ).replace(
            "var pinnedSha = Convert.ToHexString(SHA256.HashData(pinnedInstaller));\n",
            "",1)
        self.assertNotEqual(altered,self.src)
        with self.assertRaises(AssertionError):
            require_installer_stage_pin(altered)



    def test_r069_owner_private_staging_acl_required_before_download(self):
        self.assertTrue(require_owned_updater_acl_guard(self.src))

    def test_r069_five_hostile_acl_source_mutations_fail_closed(self):
        if "    static void AssertNoUntrustedAclRights(" not in self.src:
            self.skipTest("R069 not yet implemented; negative-first positive is RED")
        changes=(
            ("VerifyUpdaterStagingCustody();","// removed ACL preflight"),
            ("GetAccessRules(true, true, typeof(SecurityIdentifier))",
             "GetAccessRules(true, false, typeof(SecurityIdentifier))"),
            ("FileSystemRights.Write | FileSystemRights.Delete",
             "FileSystemRights.Delete"),
            ("GetOwner(typeof(SecurityIdentifier))",
             "GetGroup(typeof(SecurityIdentifier))"),
            ("(rule.FileSystemRights & forbiddenRights) != 0",
             "false"),
        )
        for before,after in changes:
            with self.subTest(removal=before):
                changed=self.src.replace(before,after)
                self.assertNotEqual(changed,self.src)
                with self.assertRaises(AssertionError):
                    require_owned_updater_acl_guard(changed)



    def test_r070_private_runtime_contract(self):
        gui = (ROOT / "windows" / "gui" / "MainWindow.xaml.cs").read_text(encoding="utf-8")
        self.assertTrue(require_r070_private_runtime(self.src, gui))

    def test_r070_negative_source_mutations(self):
        gui = (ROOT / "windows" / "gui" / "MainWindow.xaml.cs").read_text(encoding="utf-8")
        mutations = (
            ("FileSystemAclExtensions.CreateDirectory(BuildPrivateStateAcl(), PrivateStateDir);",
             "Directory.CreateDirectory(PrivateStateDir);"),
            ("acl.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);",
             "acl.SetAccessRuleProtection(isProtected: false, preserveInheritance: true);"),
            ("WellKnownSidType.BuiltinUsersSid, FileSystemRights.ReadAndExecute",
             "WellKnownSidType.BuiltinUsersSid, FileSystemRights.FullControl"),
            ('static string ActionStatusPath => Path.Combine(PrivateStateDir, "action-status.json");',
             'static string ActionStatusPath => Path.Combine(RuntimeDir, "action-status.json");'),
            ('static string PendingUpdatePath => Path.Combine(PrivateStateDir, "pending-update.json");',
             'static string PendingUpdatePath => Path.Combine(RuntimeDir, "pending-update.json");'),
            ("File.Exists(LegacyPendingUpdatePath)", "false"),
        )
        for before, after in mutations:
            with self.subTest(mutated=before):
                changed = self.src.replace(before, after)
                self.assertNotEqual(changed, self.src)
                with self.assertRaises(AssertionError):
                    require_r070_private_runtime(changed, gui)
        with self.assertRaises(AssertionError):
            require_r070_private_runtime(self.src,
                gui.replace('"PrivilegedState", "action-status.json"', '"action-status.json"'))


    def test_r071_hostlist_private_write_contract(self):
        script=(ROOT / "windows" / "app" / "Start-Direct.ps1").read_text(encoding="utf-8")
        self.assertTrue(require_r071_private_hostlist(script))

    def test_r071_hostile_hostlist_source_mutations_rejected(self):
        script=(ROOT / "windows" / "app" / "Start-Direct.ps1").read_text(encoding="utf-8")
        mutations=(
            ("$RuntimeHostList=Join-Path $PrivateStateDir 'runtime-hosts.txt'",
             "$RuntimeHostList=Join-Path $RuntimeOwnerRoot 'runtime-hosts.txt'"),
            ("Assert-PrivilegedHostListCustody\nNew-Item -ItemType Directory",
             "New-Item -ItemType Directory"),
            ("$acl.GetOwner([Security.Principal.SecurityIdentifier])",
             "$acl.GetGroup([Security.Principal.SecurityIdentifier])"),
            ("[Security.AccessControl.FileSystemRights]::Write",
             "[Security.AccessControl.FileSystemRights]::Read"),
            ("[IO.FileAttributes]::ReparsePoint", "[IO.FileAttributes]::Hidden"),
        )
        for before, after in mutations:
            with self.subTest(mutated=before):
                changed=script.replace(before,after)
                self.assertNotEqual(script,changed)
                with self.assertRaises(AssertionError):
                    require_r071_private_hostlist(changed)


    def test_r073_dns_runtime_lifecycle_contract(self):
        def read(path):
            return (ROOT / path).read_text(encoding="utf-8-sig")
        self.assertTrue(require_r073_dns_runtime(
            self.src, read("windows/app/Start-Direct.ps1"),
            read("windows/app/Stop-Direct.ps1"),
            read("windows/app/Recovery.ps1"), read("windows/app/Status.ps1"),
            read("windows/gui/MainWindow.xaml.cs"),
            read("windows/installer/DirectInternetMethod.iss")))

    def test_r073_dangerous_runtime_mutations_are_rejected(self):
        def read(path):
            return (ROOT / path).read_text(encoding="utf-8-sig")
        fields=[self.src, read("windows/app/Start-Direct.ps1"),
            read("windows/app/Stop-Direct.ps1"),
            read("windows/app/Recovery.ps1"), read("windows/app/Status.ps1"),
            read("windows/gui/MainWindow.xaml.cs"),
            read("windows/installer/DirectInternetMethod.iss")]
        mutations=(
            (0,'static string NetworkStatePath => Path.Combine(DnsRuntimeDir, "state.json");',
               'static string NetworkStatePath => Path.Combine(LegacyDnsRuntimeDir, "state.json");'),
            (0,'FileSystemAclExtensions.CreateDirectory(BuildPrivateStateAcl(), DnsRuntimeDir);',
               'Directory.CreateDirectory(DnsRuntimeDir);'),
            (1,"$Runtime=Join-Path $PrivateStateDir 'DnsRuntime'",
               "$Runtime=Join-Path $env:ProgramData 'DirectDnsDpiHarness'"),
            (2,"Assert-PrivateDnsRuntimeCustody\n\n",
               "NO_GUARD\n\n"),
            (3,"LEGACY_DNS_RUNTIME_RECONCILIATION_REQUIRED",
               "LEGACY_RUNTIME_IGNORED"),
            (4,"legacyRuntimeUnreconciled",
               "legacyRuntimeIgnored"),
            (5,'"DirectInternetMethod", "PrivilegedState", "DnsRuntime", "state.json"',
               '"DirectDnsDpiHarness", "state.json"'),
            (6,r"{commonappdata}\DirectInternetMethod\PrivilegedState\DnsRuntime\ctrld\ctrld.toml",
               r"{commonappdata}\DirectDnsDpiHarness\ctrld\ctrld.toml"),
        )
        for ix,before,after in mutations:
            with self.subTest(path_index=ix, change=before):
                altered=fields.copy()
                altered[ix]=altered[ix].replace(before,after)
                self.assertNotEqual(altered[ix],fields[ix])
                with self.assertRaises(AssertionError):
                    require_r073_dns_runtime(*altered)


    def test_r075_legacy_directory_does_not_veto_private_recovery(self):
        def read(path):
            return (ROOT / path).read_text(encoding="utf-8-sig")
        self.assertTrue(require_r075_legacy_cleanup_not_user_veto(
            self.src, read("windows/app/Stop-Direct.ps1"),
            read("windows/app/Recovery.ps1"), read("windows/app/Status.ps1")))

    def test_r075_negative_cleanup_migrations(self):
        def read(path):
            return (ROOT / path).read_text(encoding="utf-8-sig")
        files=[self.src,read("windows/app/Stop-Direct.ps1"),
            read("windows/app/Recovery.ps1"),read("windows/app/Status.ps1")]
        mutations=(
            (0,'(actionName != "stop" && actionName != "recovery") || !privateStateExists',
               '(actionName != "start" && actionName != "update") || !privateStateExists'),
            (0,'actionName, HasLegacyDnsRuntime(), File.Exists(NetworkStatePath)))',
               'actionName, HasLegacyDnsRuntime(), false))'),
            (1,'-not(Test-Path -LiteralPath $StatePath -PathType Leaf))',
               '$true)'),
            (2,'-not(Test-Path -LiteralPath $StatePath -PathType Leaf))',
               '$true)'),
            (3,"$mode=if($legacyOnlyHold){'BLOCKED'}elseif($legacyRuntimeUnreconciled){'DEGRADED'}",
               "$mode=if($legacyRuntimeUnreconciled){'BLOCKED'}elseif($legacyOnlyHold){'DEGRADED'}"),
        )
        for ix,before,after in mutations:
            with self.subTest(path_index=ix,source_fragment=before):
                changed=files.copy()
                changed[ix]=changed[ix].replace(before,after)
                self.assertNotEqual(changed[ix],files[ix])
                with self.assertRaises(AssertionError):
                    require_r075_legacy_cleanup_not_user_veto(*changed)


    def test_r076_orphan_ula_requires_independent_provenance(self):
        recovery=(ROOT / "windows/app/Recovery.ps1").read_text(encoding="utf-8-sig")
        self.assertTrue(require_r076_recovery_ula_ownership_guard(recovery))

    def test_r076_orphan_ula_source_mutations_rejected(self):
        recovery=(ROOT / "windows/app/Recovery.ps1").read_text(encoding="utf-8-sig")
        mutations=(
            ("if($RuleCount -le 0){return $false}", "if($RuleCount -lt 0){return $false}"),
            ("if($ownedUla){throw 'RECOVERY_ORPHAN_ULA_OWNER_UNVERIFIED'}",
             "if($ownedUla){Write-Host 'Not my address'}"),
            ("if($ownedUla -and -not $canRemoveOwnedUla)",
             "if($ownedUla -and $canRemoveOwnedUla)"),
            ("if($ownedUla -and $canRemoveOwnedUla){\n Remove-NetIPAddress",
             "if($ownedUla){\n Remove-NetIPAddress"),
            ("$ownedTrace=[bool]($stateOwned -or $ownedRules.Count -gt 0",
             "$ownedTrace=[bool]($stateOwned -or $ownedUla -or $ownedRules.Count -gt 0"),
            ("$DriverCount -gt 0 -or $PrivateRuntimeExists)",
             "$DriverCount -gt 0 -or $false)"),
        )
        for before, after in mutations:
            with self.subTest(term=before):
                changed=recovery.replace(before,after)
                self.assertNotEqual(changed,recovery)
                with self.assertRaises((AssertionError,ValueError)):
                    require_r076_recovery_ula_ownership_guard(changed)

if __name__ == "__main__":
    unittest.main(verbosity=2)
