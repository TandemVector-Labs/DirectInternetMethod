using System.Reflection;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Security.Cryptography;
using System.Text.Json;

// Isolation guard: never run on the owner's physical Windows machine.
if (Environment.GetEnvironmentVariable("GITHUB_ACTIONS") != "true" ||
    Environment.GetEnvironmentVariable("RUNNER_ENVIRONMENT") != "github-hosted" ||
    Environment.GetEnvironmentVariable("RUNNER_OS") != "Windows" ||
    string.IsNullOrWhiteSpace(Environment.GetEnvironmentVariable("RUNNER_TEMP")) ||
    string.IsNullOrWhiteSpace(Environment.GetEnvironmentVariable("GITHUB_SHA")) ||
    (Environment.GetEnvironmentVariable("COMPUTERNAME") ?? "")
        .Contains("EMAD-PC", StringComparison.OrdinalIgnoreCase))
    throw new InvalidOperationException("ONLY_GITHUB_HOSTED_WINDOWS_CUSTODY_TEST");

var assembly = Assembly.Load("DirectInternetMethod.Service");
var program = assembly.GetType("DirectInternetMethod.Service.Program", throwOnError: true)!;
var check = program.GetMethod("AssertNoUntrustedAclRights",
    BindingFlags.Static | BindingFlags.NonPublic)
    ?? throw new InvalidOperationException("CUSTODY_ADMISSION_MISSING");
var root = Path.Combine(Environment.GetEnvironmentVariable("RUNNER_TEMP")!,
    "DIM_CUSTODY_" + Guid.NewGuid().ToString("N"));
Directory.CreateDirectory(root);
try
{
    var runtimeProperty = program.GetProperty("RuntimeDir",
        BindingFlags.Static | BindingFlags.NonPublic)
        ?? throw new InvalidOperationException("TRUSTED_RUNTIME_ROOT_MISSING");
    string runtimeRoot() => runtimeProperty.GetValue(null) as string
        ?? throw new InvalidOperationException("TRUSTED_RUNTIME_ROOT_NULL");
    var expectedRuntime = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
        "DirectInternetMethod");
    var observed = runtimeRoot();
    if (!string.Equals(Path.GetFullPath(observed), Path.GetFullPath(expectedRuntime),
            StringComparison.OrdinalIgnoreCase))
        throw new InvalidOperationException("KNOWNFOLDER_RUNTIME_PARITY_FAILED");
    // Poison only this fixture process's environment, never OS settings.
    // SHGetKnownFolderPath must remain anchored to the OS-owned known folder.
    var oldProgramData = Environment.GetEnvironmentVariable("ProgramData");
    var oldAllUsers = Environment.GetEnvironmentVariable("ALLUSERSPROFILE");
    try
    {
        Environment.SetEnvironmentVariable("ProgramData", root);
        Environment.SetEnvironmentVariable("ALLUSERSPROFILE", root);
        if (!string.Equals(runtimeRoot(), observed, StringComparison.OrdinalIgnoreCase))
            throw new InvalidOperationException("PROCESS_ENV_REDIRECTED_KNOWNFOLDER");
    }
    finally
    {
        Environment.SetEnvironmentVariable("ProgramData", oldProgramData);
        Environment.SetEnvironmentVariable("ALLUSERSPROFILE", oldAllUsers);
    }
    // The runner's writable temporary tree must never be accepted as a
    // privileged executable directory. Uses no service, UAC or owner state.
    bool refused = false;
    try
    {
        check.Invoke(null, new object?[] {root,
            FileSystemRights.Write | FileSystemRights.Delete |
            FileSystemRights.ChangePermissions | FileSystemRights.TakeOwnership});
    }
    catch (TargetInvocationException e) when (
        e.InnerException is CryptographicException)
    {
        refused = true;
    }
    if (!refused)
        throw new InvalidOperationException("WRITABLE_TEMP_WAS_ADMITTED_AS_PRIVILEGED");
    // Reuse the production private-state ACL factory, but instantiate it ONLY
    // under the hosted runner's disposable temp tree. Never touch ProgramData
    // or call EnsurePrivateStateDirectory on a physical owner machine.
    var builder = program.GetMethod("BuildPrivateStateAcl",
        BindingFlags.Static | BindingFlags.NonPublic)
        ?? throw new InvalidOperationException("PRIVATE_STATE_ACL_FACTORY_MISSING");
    var privateAcl = builder.Invoke(null, null) as DirectorySecurity
        ?? throw new InvalidOperationException("PRIVATE_STATE_ACL_FACTORY_INVALID");
    if (!privateAcl.AreAccessRulesProtected)
        throw new InvalidOperationException("PRIVATE_STATE_MUST_DISABLE_INHERITANCE");
    var sawSystem = false;
    var sawAdmins = false;
    var sawUsers = false;
    const FileSystemRights mutation = FileSystemRights.Write | FileSystemRights.Delete |
        FileSystemRights.DeleteSubdirectoriesAndFiles |
        FileSystemRights.ChangePermissions | FileSystemRights.TakeOwnership;
    foreach (FileSystemAccessRule rule in privateAcl.GetAccessRules(
        true, true, typeof(SecurityIdentifier)))
    {
        if (rule.AccessControlType != AccessControlType.Allow)
            throw new InvalidOperationException("PRIVATE_STATE_UNEXPECTED_DENY_RULE");
        var sid = (SecurityIdentifier)rule.IdentityReference;
        if (sid.IsWellKnown(WellKnownSidType.LocalSystemSid))
            sawSystem = (rule.FileSystemRights & FileSystemRights.FullControl) ==
                FileSystemRights.FullControl;
        else if (sid.IsWellKnown(WellKnownSidType.BuiltinAdministratorsSid))
            sawAdmins = (rule.FileSystemRights & FileSystemRights.FullControl) ==
                FileSystemRights.FullControl;
        else if (sid.IsWellKnown(WellKnownSidType.BuiltinUsersSid))
        {
            sawUsers = (rule.FileSystemRights & mutation) == 0;
            if (!sawUsers)
                throw new InvalidOperationException("PRIVATE_STATE_USERS_HAVE_WRITE");
        }
        else
            throw new InvalidOperationException("PRIVATE_STATE_UNTRUSTED_SID");
    }
    if (!sawSystem || !sawAdmins || !sawUsers)
        throw new InvalidOperationException("PRIVATE_STATE_REQUIRED_ACL_ROLE_MISSING");
    var privateTestDir = Path.Combine(root, "disposable-private-state");
    FileSystemAclExtensions.CreateDirectory(privateAcl, privateTestDir);
    var actualPrivateAcl = new DirectoryInfo(privateTestDir).GetAccessControl();
    if (!actualPrivateAcl.AreAccessRulesProtected)
        throw new InvalidOperationException("PRIVATE_STATE_ON_DISK_INHERITANCE_CHANGED");
    var file = Path.Combine(root, "disposable-verified-stage.bin");
    var bytes = new byte[] {0x44, 0x49, 0x4D, 0x2D, 0x51, 0x41};
    File.WriteAllBytes(file, bytes);
    using (var pin = new FileStream(file, FileMode.Open, FileAccess.Read, FileShare.Read))
    {
        var actual = Convert.ToHexString(SHA256.HashData(pin));
        var expected = Convert.ToHexString(SHA256.HashData(bytes));
        if (actual != expected)
            throw new InvalidOperationException("PINNED_STAGE_HASH_MISMATCH");
        bool writeRefused = false;
        try
        {
            using var overwrite = new FileStream(
                file, FileMode.Open, FileAccess.Write, FileShare.None);
        }
        catch (IOException) {writeRefused = true;}
        if (!writeRefused)
            throw new InvalidOperationException("PINNED_STAGE_WRITABLE_DURING_ADMISSION");
    }
    Console.WriteLine(JsonSerializer.Serialize(new
    {
        State = "PASS_DISPOSABLE_WINDOWS_CUSTODY_NEGATIVE",
        Host = "github-hosted-only",
        WritableTempDenied = true,
        PinnedFileRejectsOverwrite = true,
        ProgramDataKnownFolderParity = true,
        EnvPoisonResistant = true,
        PrivateStateAclFactoryProtected = true,
        PrivateStateUsersHaveNoMutationRights = true,
        ServiceStarted = false,
        InstallerExecuted = false,
        OwnerHostModified = false
    }));
}
finally
{
    Directory.Delete(root, recursive: true);
}
