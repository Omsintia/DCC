using System;
using System.Security.AccessControl;
using DnsCryptControl.Service.Windows;
using Xunit;

namespace DnsCryptControl.Service.Tests;

public class SignerAllowListTests
{
    [Theory]
    [InlineData("O:SYD:(A;;FA;;;SY)(A;;FRFX;;;BU)", true, true)]
    [InlineData("O:SYD:(A;;FA;;;SY)(A;;FW;;;BU)", true, false)]
    [InlineData("O:BUD:(A;;FA;;;SY)", false, false)]
    [InlineData("O:SYD:(A;;FA;;;SY)(A;;0x4;;;AU)", false, true)]
    [InlineData("O:SYD:(A;;FA;;;SY)(A;;0x40;;;AU)", false, false)]
    public void Package_permissions_protect_contents_and_parent_replacement(string sddl, bool packageDirectory, bool expected)
    {
        if (!OperatingSystem.IsWindows()) return;
        Assert.Equal(expected, WinVerifyTrustCallerVerifier.HasProtectedAcl(new RawSecurityDescriptor(sddl), packageDirectory));
    }

    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    public void Authenticode_closes_the_state_returned_by_the_provider(int result)
    {
        if (!OperatingSystem.IsWindows()) return;
        var actions = new List<uint>();
        int Provider(ref NativeMethods.WINTRUST_DATA data)
        {
            actions.Add(data.dwStateAction);
            if (data.dwStateAction == 1)
            {
                data.hWVTStateData = (nint)123;
                return result;
            }
            Assert.Equal((nint)123, data.hWVTStateData);
            return 0;
        }

        Assert.Equal(result == 0, NativeMethods.VerifyAuthenticode("fixture.exe", Provider));
        Assert.Equal(new uint[] { 1, 2 }, actions);
    }

    [Fact]
    public void Installed_caller_requires_both_signed_files_at_the_sibling_UI_location()
    {
        if (!OperatingSystem.IsWindows()) return;
        var root = Directory.CreateTempSubdirectory();
        try
        {
            var helper = root.CreateSubdirectory("helper");
            var ui = root.CreateSubdirectory("ui");
            var exe = Path.Combine(ui.FullName, "DnsCryptControl.UI.exe");
            var dll = Path.ChangeExtension(exe, ".dll");
            File.WriteAllText(exe, "apphost fixture");
            File.WriteAllText(dll, "assembly fixture");
            var files = new List<string>();
            bool Accept(FileStream pin)
            {
                files.Add(pin.Name);
                return true;
            }
            Assert.True(WinVerifyTrustCallerVerifier.VerifyInstalledCaller(helper.FullName, exe, Accept));
            Assert.Equal(new[] { exe, dll }, files);
            Assert.False(WinVerifyTrustCallerVerifier.VerifyInstalledCaller(helper.FullName, exe, pin => pin.Name != dll));
            files.Clear();
            Assert.False(WinVerifyTrustCallerVerifier.VerifyInstalledCaller(helper.FullName, Path.Combine(root.FullName, Path.GetFileName(exe)), Accept));
            Assert.Empty(files);
        }
        finally { root.Delete(recursive: true); }
    }

    [Fact]
    public void IsAllowed_matchesThumbprint_caseInsensitively_trimmed()
    {
        var list = new SignerAllowList(new[] { "AABBCCDDEEFF00112233" });
        Assert.True(list.IsAllowed("aabbccddeeff00112233"));
        Assert.True(list.IsAllowed("  AABBCCDDEEFF00112233  "));
        Assert.False(list.IsAllowed("DEADBEEF"));
    }

    [Fact]
    public void IsAllowed_emptyOrNull_isFalse()
    {
        var list = new SignerAllowList(new[] { "AABB" });
        Assert.False(list.IsAllowed(""));
        Assert.False(list.IsAllowed(null!));
    }

    [Theory]
    [InlineData(true,  "AABB", true)]   // valid signature + allowed signer => trusted
    [InlineData(false, "AABB", false)]  // invalid signature => never trusted
    [InlineData(true,  "DEAD", false)]  // valid but signer not on allow-list
    [InlineData(true,  null,   false)]  // valid but no signer extracted => fail closed
    public void Decide_combinesValidityAndAllowList(bool valid, string? thumb, bool expected)
    {
        if (!OperatingSystem.IsWindows()) return;
        var verifier = new WinVerifyTrustCallerVerifier(new SignerAllowList(new[] { "AABB" }));
        Assert.Equal(expected, verifier.Decide(valid, thumb));
    }
}
