using System;
using DnsCryptControl.Ipc.Security;
using DnsCryptControl.Service.Windows;
using Xunit;

namespace DnsCryptControl.Service.Tests;

[Trait("Category", "ManualIntegration")]
public class WinVerifyTrustCallerVerifierTests
{
    [DisposableVmFact]
    public void SignedWindowsBinary_passesValidity_butFailsUnlessOnAllowList()
    {
        if (!OperatingSystem.IsWindows()) return;
        // notepad.exe is Microsoft-signed: WinVerifyTrust validity should be TRUE,
        // but its signer is NOT on our allow-list, so IsTrusted must be FALSE.
        var verifier = new WinVerifyTrustCallerVerifier(new SignerAllowList(new[] { "OUR_OWN_THUMBPRINT_PLACEHOLDER" }));
        var caller = new CallerIdentity(0, Environment.SystemDirectory + "\\notepad.exe");
        Assert.False(verifier.IsTrusted(caller)); // outside the installed UI directory
    }

    [DisposableVmFact]
    public void UnsignedOrMissingFile_isNotTrusted()
    {
        if (!OperatingSystem.IsWindows()) return;
        var verifier = new WinVerifyTrustCallerVerifier(new SignerAllowList(new[] { "AABB" }));
        Assert.False(verifier.IsTrusted(new CallerIdentity(0, @"C:\does\not\exist.exe")));
    }

    // The POSITIVE real-crypto branch (valid signature AND on the allow-list => trusted) cannot be
    // proven hermetically — it needs a real signed binary + the OS trust chain. The two tests below
    // are armed ONLY by tools/manual-integration/Invoke-ManualIntegration.ps1 -SelfSignForCallerGate,
    // which (inside the throwaway VM) generates a trusted self-signed code-signing cert, signs a
    // binary with it, and sets DNSCC_SELFSIGN_EXE + DNSCC_SELFSIGN_THUMBPRINT. They skip (and so do
    // not assert) whenever those env vars are absent, i.e. in every normal/CI/headless run.

    [DisposableVmFact]
    public void Signed_fixture_has_an_allowed_signature_but_is_not_the_installed_UI()
    {
        if (!OperatingSystem.IsWindows()) return;
        var exe = Environment.GetEnvironmentVariable("DNSCC_SELFSIGN_EXE");
        var thumbprint = Environment.GetEnvironmentVariable("DNSCC_SELFSIGN_THUMBPRINT");
        if (string.IsNullOrEmpty(exe) || string.IsNullOrEmpty(thumbprint) || !System.IO.File.Exists(exe))
            return; // self-sign step not run => skip

        var verifier = new WinVerifyTrustCallerVerifier(new SignerAllowList(new[] { thumbprint }));
        using var pin = System.IO.File.OpenRead(exe);
        Assert.True(verifier.HasAllowedSignature(pin));
        Assert.False(verifier.IsTrusted(new CallerIdentity(0, exe)));
    }

    [DisposableVmFact]
    public void OurSignedBinary_notOnAllowList_isNotTrusted()
    {
        if (!OperatingSystem.IsWindows()) return;
        var exe = Environment.GetEnvironmentVariable("DNSCC_SELFSIGN_EXE");
        var thumbprint = Environment.GetEnvironmentVariable("DNSCC_SELFSIGN_THUMBPRINT");
        if (string.IsNullOrEmpty(exe) || string.IsNullOrEmpty(thumbprint) || !System.IO.File.Exists(exe))
            return; // self-sign step not run => skip

        // Same validly-signed binary, but an allow-list WITHOUT its thumbprint => valid signature, wrong signer.
        var verifier = new WinVerifyTrustCallerVerifier(
            new SignerAllowList(new[] { "0000000000000000000000000000000000000000" }));
        using var pin = System.IO.File.OpenRead(exe);
        Assert.False(verifier.HasAllowedSignature(pin));
    }
}
