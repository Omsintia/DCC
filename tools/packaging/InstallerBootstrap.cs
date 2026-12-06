using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Reflection;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using Microsoft.Win32;

// Compiled with the inbox x64 .NET Framework compiler. Windows Installer runs this
// executable from the MSI Binary table before trusting code in the product directories.
internal static class InstallerBootstrap
{
    private const string InstallScript = "install-actions.ps1";
    private const string UninstallScript = "uninstall-actions.ps1";
    private const string FallbackScript = "uninstall-fallback.ps1";
    private const string Certificate = "DnsCryptControl-Release.cer";
    private const string Manifest = "installed-binary.json";
    private const string Helper = "DnsCryptControl.Service.exe";
    private const FileSystemRights ReadOnly = FileSystemRights.ReadAndExecute | FileSystemRights.Synchronize;
    private const int ReplaceRights = (int)(FileSystemRights.DeleteSubdirectoriesAndFiles |
        FileSystemRights.Delete | FileSystemRights.ChangePermissions | FileSystemRights.TakeOwnership) |
        unchecked((int)0x50000000); // GENERIC_ALL and GENERIC_WRITE
    private const AccessControlSections SecuritySections = AccessControlSections.Owner | AccessControlSections.Access;
    private static readonly SecurityIdentifier SystemSid = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
    private static readonly SecurityIdentifier AdminSid = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
    private static readonly SecurityIdentifier UserSid = new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid, null);
    private static readonly SecurityIdentifier InstallerSid =
        new SecurityIdentifier("S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464");

    private static int Main(string[] args)
    {
        try
        {
            if (args.Length == 1 && args[0] == "fresh-service-check")
            {
                // This check precedes InstallInitialize, before a fresh rollback can be scheduled.
                using (RegistryKey service = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\dnscrypt-proxy"))
                {
                    if (service != null)
                        throw new InvalidOperationException("An existing dnscrypt-proxy service prevents a clean installation.");
                }
                return 0;
            }

            string data = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "DnsCryptControl");
            string state = Path.Combine(data, "state");
            if (args.Length == 2 && args[0] == "purge")
            {
                string installFolder = ReadDirectoryArgument(args[1]);
                try
                {
                    VerifyAncestors(data);
                    if (VerifyObject(data, true, ~(int)ReadOnly, false))
                        Directory.Delete(data, true);
                }
                finally
                {
                    RemoveEmptyInstallFolders(installFolder, path =>
                    {
                        VerifyAncestors(path);
                        return VerifyObject(path, true, ~(int)ReadOnly, false);
                    });
                }
                return 0;
            }

            if (args.Length == 7 && args[0] == "prepare")
            {
                Prepare(args, data, state);
                return 0;
            }

            if (args.Length != 2 || (args[0] != "probe" && args[0] != "install" && args[0] != "upgrade" &&
                args[0] != "uninstall" && args[0] != "rollback"))
                throw new InvalidOperationException("Unknown installer operation.");

            string install = ReadDirectoryArgument(args[1]);
            string scripts = Path.Combine(install, "scripts");
            string helper = Path.Combine(install, "helper");
            VerifyAncestors(install);
            VerifyObject(install, true, ~(int)ReadOnly, true);
            VerifyObject(scripts, true, ~(int)ReadOnly, true);
            VerifyAncestors(data);
            VerifyObject(data, true, ~(int)ReadOnly, true);
            VerifyObject(state, true, ~(int)ReadOnly, true);

            switch (args[0])
            {
                case "probe":
                    VerifyTree(helper);
                    VerifyObject(Path.Combine(helper, Helper), false, ~(int)ReadOnly, true);
                    using (FileStream script = OpenPackageFile(scripts, InstallScript, true))
                        return Run(script.Name, "-ProbeRuntimeOnly");
                case "install":
                case "upgrade":
                    using (FileStream script = OpenPackageFile(scripts, InstallScript, true))
                    using (OpenPackageFile(install, Certificate, true))
                    using (OpenPackageFile(state, Manifest, true))
                        return Run(script.Name, args[0] == "upgrade" ? "-Upgrade" : "");
                default:
                    using (FileStream script = OpenPackageFile(scripts, UninstallScript, true))
                    using (OpenPackageFile(install, Certificate, false))
                    using (FileStream fallback = TryOpenFallback(scripts))
                    {
                        string flags = args[0] == "rollback" ? "-InstallRollback " : "";
                        if (!CanRunHelper(helper)) flags += "-SkipHelper ";
                        if (fallback == null) flags += "-SkipFallback";
                        return Run(script.Name, flags);
                    }
            }
        }
        catch (Exception error)
        {
            Console.Error.WriteLine("Installer safety check failed: " + error.Message);
            return 1;
        }
    }

    private static void RemoveEmptyInstallFolders(string install, Func<string, bool> verifyDirectory)
    {
        // An arbitrary custom directory selected in the wizard may belong to the user.
        if (!string.Equals(Path.GetFileName(install), "DnsCryptControl", StringComparison.OrdinalIgnoreCase) ||
            !verifyDirectory(install))
            return;

        var children = new List<string>();
        foreach (string child in Directory.EnumerateFileSystemEntries(install))
        {
            string name = Path.GetFileName(child);
            if (name != "ui" && name != "helper" && name != "scripts")
                return;
            if (!verifyDirectory(child))
                return;
            using (var entries = Directory.EnumerateFileSystemEntries(child).GetEnumerator())
            {
                if (entries.MoveNext())
                    return;
            }
            children.Add(child);
        }

        // MSI may try the parent first. Retry only these verified directories, child-first.
        // Nonrecursive deletion also preserves any contents that appeared after enumeration.
        foreach (string child in children)
        {
            if (verifyDirectory(child))
                Directory.Delete(child, false);
        }
        if (verifyDirectory(install))
            Directory.Delete(install, false);
    }

    private static void Prepare(string[] args, string data, string state)
    {
        string install = ReadDirectoryArgument(args[1]);
        string ui = Path.Combine(install, "ui");
        string helper = Path.Combine(install, "helper");
        string scripts = Path.Combine(install, "scripts");
        string[] expected = { ui, helper, scripts, data, state };
        for (int i = 0; i < expected.Length; i++)
        {
            if (!string.Equals(ReadDirectoryArgument(args[i + 2]), expected[i], StringComparison.OrdinalIgnoreCase))
                throw new InvalidOperationException("Unexpected installer folder layout.");
        }

        EnsureProtectedDirectory(install, FileSystemRights.ReadAndExecute);
        EnsureProtectedDirectory(ui, FileSystemRights.ReadAndExecute);
        EnsureProtectedDirectory(helper, FileSystemRights.ReadAndExecute);
        EnsureProtectedDirectory(scripts, FileSystemRights.ReadAndExecute);
        EnsureProtectedDirectory(data, FileSystemRights.Read);
        EnsureProtectedDirectory(state, FileSystemRights.Read);
        foreach (string directory in new[] { ui, helper, scripts, state })
            VerifyTree(directory);
        VerifyObject(Path.Combine(install, Certificate), false, ~(int)ReadOnly, false);
        VerifyObject(Path.Combine(install, "THIRD-PARTY-NOTICES.md"), false, ~(int)ReadOnly, false);
        VerifyObject(Path.Combine(data, "dnscrypt-proxy.exe"), false, ~(int)ReadOnly, false);
        VerifyObject(Path.Combine(data, "dnscrypt-proxy.toml"), false, ~(int)ReadOnly, false);
    }

    private static string ReadDirectoryArgument(string argument)
    {
        // The dot marks the trailing directory separator in the MSI's quoted argument.
        if (argument.Length < 5 || !argument.EndsWith(@"\.", StringComparison.Ordinal) ||
            !IsDriveLetter(argument[0]) || argument[1] != ':' || argument[2] != '\\')
            throw new InvalidOperationException("Expected a fixed local installer path.");

        string path = argument.Substring(0, argument.Length - 2);
        foreach (string part in path.Substring(3).Split('\\'))
        {
            if (part.Length == 0 || part.EndsWith(" ", StringComparison.Ordinal) ||
                part.EndsWith(".", StringComparison.Ordinal) || part.IndexOfAny(Path.GetInvalidFileNameChars()) >= 0)
                throw new InvalidOperationException("The installer path has an unsupported name.");
        }

        path = Path.GetFullPath(path);
        if (new DriveInfo(Path.GetPathRoot(path)).DriveType != DriveType.Fixed)
            throw new InvalidOperationException("The installer requires a fixed local drive.");
        return path;
    }

    private static bool IsDriveLetter(char letter)
    {
        return (letter >= 'A' && letter <= 'Z') || (letter >= 'a' && letter <= 'z');
    }

    private static void EnsureProtectedDirectory(string path, FileSystemRights userRights)
    {
        var parents = new Stack<string>();
        for (string item = Path.GetDirectoryName(path); item != null; item = Path.GetDirectoryName(item))
            parents.Push(item);
        foreach (string parent in parents)
        {
            if (!VerifyObject(parent, true, ReplaceRights, false))
                CreateProtectedDirectory(parent, FileSystemRights.ReadAndExecute);
        }
        if (!VerifyObject(path, true, ~(int)ReadOnly, false))
            CreateProtectedDirectory(path, userRights);
    }

    private static void CreateProtectedDirectory(string path, FileSystemRights userRights)
    {
        var security = new DirectorySecurity();
        security.SetAccessRuleProtection(true, false);
        const InheritanceFlags children = InheritanceFlags.ObjectInherit | InheritanceFlags.ContainerInherit;
        security.AddAccessRule(new FileSystemAccessRule(SystemSid, FileSystemRights.FullControl, children, PropagationFlags.None, AccessControlType.Allow));
        security.AddAccessRule(new FileSystemAccessRule(AdminSid, FileSystemRights.FullControl, children, PropagationFlags.None, AccessControlType.Allow));
        security.AddAccessRule(new FileSystemAccessRule(UserSid, userRights, children, PropagationFlags.None, AccessControlType.Allow));
        // Supply the DACL on creation and verify the resulting directory, including if it already exists.
        Directory.CreateDirectory(path, security);
        VerifyObject(path, true, ~(int)ReadOnly, true);
    }

    private static void VerifyAncestors(string path)
    {
        var parents = new Stack<string>();
        for (string item = Path.GetDirectoryName(path); item != null; item = Path.GetDirectoryName(item))
            parents.Push(item);
        foreach (string parent in parents)
            VerifyObject(parent, true, ReplaceRights, true);
    }

    private static bool VerifyObject(string path, bool directory, int denied, bool required)
    {
        FileAttributes attributes;
        try { attributes = File.GetAttributes(path); }
        catch (FileNotFoundException) { if (!required) return false; throw; }
        catch (DirectoryNotFoundException) { if (!required) return false; throw; }

        if ((attributes & FileAttributes.ReparsePoint) != 0 || ((attributes & FileAttributes.Directory) != 0) != directory)
            throw new InvalidOperationException("Unexpected filesystem object at " + path);

        FileSystemSecurity security = directory ? (FileSystemSecurity)Directory.GetAccessControl(path, SecuritySections)
            : File.GetAccessControl(path, SecuritySections);
        var descriptor = new RawSecurityDescriptor(security.GetSecurityDescriptorBinaryForm(), 0);
        if (!IsTrusted(descriptor.Owner) || descriptor.DiscretionaryAcl == null)
            throw new InvalidOperationException("Unexpected owner or missing permissions at " + path);

        foreach (GenericAce item in descriptor.DiscretionaryAcl)
        {
            if ((item.AceFlags & AceFlags.InheritOnly) != 0)
                continue;
            var rule = item as QualifiedAce;
            if (rule == null || (rule.AceQualifier == AceQualifier.AccessAllowed &&
                !IsTrusted(rule.SecurityIdentifier) && (rule.AccessMask & denied) != 0))
                throw new InvalidOperationException("Unexpected permissions at " + path);
        }
        return true;
    }

    private static bool IsTrusted(SecurityIdentifier identity)
    {
        return SystemSid.Equals(identity) || AdminSid.Equals(identity) || InstallerSid.Equals(identity);
    }

    private static void VerifyTree(string directory)
    {
        VerifyObject(directory, true, ~(int)ReadOnly, true);
        foreach (string path in Directory.EnumerateFileSystemEntries(directory))
        {
            if ((File.GetAttributes(path) & FileAttributes.Directory) != 0)
                VerifyTree(path);
            else
                VerifyObject(path, false, ~(int)ReadOnly, true);
        }
    }

    private static FileStream OpenPackageFile(string directory, string name, bool required)
    {
        string path = Path.Combine(directory, name);
        if (!VerifyObject(path, false, ~(int)ReadOnly, required))
            return null;

        var file = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
        try
        {
            using (Stream expected = Assembly.GetExecutingAssembly().GetManifestResourceStream(name))
            using (SHA256 sha = SHA256.Create())
            {
                if (expected == null || !string.Equals(Convert.ToBase64String(sha.ComputeHash(expected)),
                    Convert.ToBase64String(sha.ComputeHash(file)), StringComparison.Ordinal))
                    throw new InvalidOperationException("The installed file does not match this MSI: " + name);
            }
            return file;
        }
        catch { file.Dispose(); throw; }
    }

    private static bool CanRunHelper(string directory)
    {
        try
        {
            VerifyTree(directory);
            VerifyObject(Path.Combine(directory, Helper), false, ~(int)ReadOnly, true);
            return true;
        }
        catch (Exception error)
        {
            Console.Error.WriteLine("Helper teardown unavailable: " + error.Message);
            return false;
        }
    }

    private static FileStream TryOpenFallback(string directory)
    {
        try { return OpenPackageFile(directory, FallbackScript, true); }
        catch (Exception error)
        {
            Console.Error.WriteLine("DNS fallback unavailable: " + error.Message);
            return null;
        }
    }

    private static int Run(string script, string flags)
    {
        string system = Environment.SystemDirectory;
        string powershell = Path.Combine(system, @"WindowsPowerShell\v1.0\powershell.exe");
        var start = new ProcessStartInfo(powershell,
            "-ExecutionPolicy Bypass -NonInteractive -NoProfile -File \"" + script + "\" " + flags);
        start.WorkingDirectory = system;
        start.UseShellExecute = false;
        start.CreateNoWindow = true;
        using (Process process = Process.Start(start))
        {
            if (process == null) throw new InvalidOperationException("Windows PowerShell could not be started.");
            process.WaitForExit();
            return process.ExitCode;
        }
    }
}
