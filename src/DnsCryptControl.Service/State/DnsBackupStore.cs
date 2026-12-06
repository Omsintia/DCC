using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Runtime.Versioning;
using System.Text.Json;
using DnsCryptControl.Core.Security;
using DnsCryptControl.Service.Windows;
using Microsoft.Win32;

namespace DnsCryptControl.Service.State;

/// <summary>Atomic, ACL'd persistence for the unified DNS backup (state\backup.json). Writes via
/// temp + File.Replace/File.Move and tightens the file/dir DACL to SYSTEM+Administrators (Users-Read),
/// gated to elevated, mirroring FileSystemConfigStore. A single internal lock guarantees single-writer
/// safety. The CaptureXxxIfAbsent helpers merge ONLY a missing slice so an un-restored pristine capture
/// is never overwritten (R[10] idempotency rule).</summary>
[SupportedOSPlatform("windows")]
public sealed class DnsBackupStore
{
    private readonly string _backupFilePath;
    private readonly object _gate = new();

    public DnsBackupStore(string backupFilePath)
    {
        ArgumentException.ThrowIfNullOrEmpty(backupFilePath);
        _backupFilePath = backupFilePath;
    }

    public bool Exists => File.Exists(_backupFilePath);

    public DnsBackupState? Load()
    {
        lock (_gate)
        {
            return LoadNoLock();
        }
    }

    private DnsBackupState? LoadNoLock()
    {
        try
        {
            if (!File.Exists(_backupFilePath)) return null;
            if (JsonStateReadGuard.IsOversized(_backupFilePath)) return null;             // OOM/amplification guard
            var json = File.ReadAllText(_backupFilePath);
            if (!JsonStateReadGuard.IsWellFormedWithinDepth(json)) return null;            // depth/malformed guard
            return JsonSerializer.Deserialize(json, DnsBackupJsonContext.Default.DnsBackupState);
        }
        catch (IOException) { return null; }
        catch (UnauthorizedAccessException) { return null; }
        catch (JsonException) { return null; }
    }

    public void Save(DnsBackupState state)
    {
        ArgumentNullException.ThrowIfNull(state);
        lock (_gate)
        {
            SaveNoLock(state);
        }
    }

    private void SaveNoLock(DnsBackupState state)
    {
        ValidateBackup(state);
        var dir = Path.GetDirectoryName(_backupFilePath)!;
        Directory.CreateDirectory(dir);
        AclHelper.TryHardenAcl(dir);

        var json = JsonSerializer.Serialize(state, DnsBackupJsonContext.Default.DnsBackupState);
        var temp = _backupFilePath + ".tmp";
        File.WriteAllText(temp, json);
        AclHelper.TryHardenAcl(temp);

        if (File.Exists(_backupFilePath))
            File.Replace(temp, _backupFilePath, destinationBackupFileName: null);
        else
            File.Move(temp, _backupFilePath, overwrite: true);

        AclHelper.TryHardenAcl(_backupFilePath);
    }

    public void Delete()
    {
        lock (_gate)
        {
            DeleteNoLock();
        }
    }

    private void DeleteNoLock()
    {
        try { if (File.Exists(_backupFilePath)) File.Delete(_backupFilePath); }
        catch (IOException) { }
        catch (UnauthorizedAccessException) { }
    }

    /// <summary>Revert-path save: if EVERY slice in <paramref name="state"/> is empty (nothing left to
    /// restore), delete the backup file so a clean disable-all leaves zero residue; otherwise Save
    /// normally. Each subsystem's revert clears its own slice and routes through here, so the file
    /// disappears exactly when the LAST remaining slice is cleared. Runs under the single-writer lock.</summary>
    public void SaveOrDeleteIfEmpty(DnsBackupState state)
    {
        ArgumentNullException.ThrowIfNull(state);
        lock (_gate)
        {
            LoadForMutationNoLock(); // preserve an unreadable incumbent, even on direct use
            PersistRestoredNoLock(state);
        }
    }

    private void PersistRestoredNoLock(DnsBackupState state)
    {
        if (state.Interfaces.Count == 0 && state.RegistryValues.Count == 0 &&
            state.AddedFirewallRuleNames.Count == 0 && state.BrowserPolicyValues.Count == 0)
        {
            try { File.Delete(_backupFilePath); }
            catch (DirectoryNotFoundException) { } // already absent
        }
        else SaveNoLock(state);
    }

    /// <summary>Release restored values against the latest backup, preserving captures made during OS work.</summary>
    internal void UpdateAfterRestore(Func<DnsBackupState, DnsBackupState> removeRestored)
    {
        lock (_gate)
        {
            var current = LoadForMutationNoLock();
            if (current is null) return;
            var updated = removeRestored(current);
            if (!ReferenceEquals(current, updated))
                PersistRestoredNoLock(updated);
        }
    }

    /// <summary>Capture the interface slice ONLY if not already present in an existing backup.</summary>
    public void CaptureInterfacesIfAbsent(Func<IReadOnlyList<InterfaceDnsBackup>> capture)
    {
        ArgumentNullException.ThrowIfNull(capture);
        lock (_gate)
        {
            var existing = LoadForMutationNoLock();
            if (existing is not null && existing.Interfaces.Count > 0) return;
            var slice = capture();
            SaveNoLock(Merge(existing) with { Interfaces = slice });
        }
    }

    /// <summary>Persist first-seen adapter settings without replacing any earlier capture.</summary>
    internal void CaptureMissingInterfaces(IReadOnlyList<AdapterInfo> eligible, Func<AdapterInfo, InterfaceDnsBackup> capture)
    {
        lock (_gate)
        {
            var existing = LoadForMutationNoLock();
            var prior = existing?.Interfaces ?? Array.Empty<InterfaceDnsBackup>();
            var captured = prior.Select(s => Guid.Parse(s.InterfaceGuid)).ToHashSet();
            var added = eligible.Where(a => captured.Add(a.Guid)).Select(capture).ToArray();
            if (added.Length != 0)
                SaveNoLock(Merge(existing) with { Interfaces = prior.Concat(added).ToArray() });
        }
    }

    internal DnsBackupState? LoadForMutation()
    {
        lock (_gate) { return LoadForMutationNoLock(); }
    }

    internal void CompleteInterfaceRestores(HashSet<Guid> restored)
    {
        if (restored.Count == 0) return;
        lock (_gate)
        {
            var state = LoadForMutationNoLock();
            if (state is null) throw new InvalidDataException("DNS backup disappeared during restore.");
            var remaining = state.Interfaces.Where(s => !restored.Contains(Guid.Parse(s.InterfaceGuid))).ToArray();
            PersistRestoredNoLock(state with { Interfaces = remaining });
        }
    }

    // Display reads may report no usable backup. Every slice mutation must distinguish a
    // genuinely absent file from a damaged or inaccessible backup of earlier system settings.
    private DnsBackupState? LoadForMutationNoLock()
    {
        var state = LoadNoLock();
        if (state is not null)
        {
            ValidateBackup(state);
            return state;
        }
        try { File.GetAttributes(_backupFilePath); }
        catch (FileNotFoundException) { return null; }
        catch (DirectoryNotFoundException) { return null; }
        throw new InvalidDataException("Existing DNS backup could not be read.");
    }

    private static void ValidateBackup(DnsBackupState state)
    {
        if (state.SchemaVersion != DnsBackupState.CurrentSchemaVersion || state.Interfaces is null ||
            state.RegistryValues is null || state.BrowserPolicyValues is null || state.AddedFirewallRuleNames is null)
            throw new InvalidDataException("Unsupported or incomplete DNS backup.");
        if (!state.RegistryValues.All(ValidRegistryValue) || !state.BrowserPolicyValues.All(ValidRegistryValue) ||
            state.AddedFirewallRuleNames.Any(string.IsNullOrWhiteSpace))
            throw new InvalidDataException("Incomplete registry or firewall entries in DNS backup.");
        var seen = new HashSet<Guid>();
        foreach (var slice in state.Interfaces)
        {
            if (slice is null || !Guid.TryParse(slice.InterfaceGuid, out var id) || !seen.Add(id) ||
                !ValidPrior(slice.WasIpv4Static, slice.Ipv4Servers, AddressFamily.InterNetwork) ||
                !ValidPrior(slice.WasIpv6Static, slice.Ipv6Servers, AddressFamily.InterNetworkV6))
                throw new InvalidDataException("Invalid interface entry in DNS backup.");
        }
    }

    private static bool ValidPrior(bool wasStatic, IReadOnlyList<string>? servers, AddressFamily family) =>
        wasStatic == (servers is { Count: > 0 }) &&
        (servers is null || servers.All(s => IPAddress.TryParse(s, out var ip) && ip.AddressFamily == family));

    private static bool ValidRegistryValue(RegistryValueBackup? value) =>
        value is not null && !string.IsNullOrWhiteSpace(value.Hive) && !string.IsNullOrWhiteSpace(value.SubKey) &&
        value.ValueName is not null && (!value.Existed || value.ValueName.Length == 0 || value.Kind switch
        {
            RegistryValueKind.DWord => int.TryParse(value.Data, NumberStyles.Integer, CultureInfo.InvariantCulture, out _),
            RegistryValueKind.QWord => long.TryParse(value.Data, NumberStyles.Integer, CultureInfo.InvariantCulture, out _),
            RegistryValueKind.String or RegistryValueKind.ExpandString => value.Data is not null,
            _ => false
        });

    /// <summary>Capture the SMHNR registry slice ONLY if not already present.</summary>
    public void CaptureRegistryValuesIfAbsent(Func<IReadOnlyList<RegistryValueBackup>> capture)
    {
        ArgumentNullException.ThrowIfNull(capture);
        lock (_gate)
        {
            var existing = LoadForMutationNoLock();
            if (existing is not null && existing.RegistryValues.Count > 0) return;
            var slice = capture();
            SaveNoLock(Merge(existing) with { RegistryValues = slice });
        }
    }

    /// <summary>Capture the added-firewall-rule-names slice ONLY if not already present.</summary>
    public void CaptureFirewallRulesIfAbsent(Func<IReadOnlyList<string>> capture)
    {
        ArgumentNullException.ThrowIfNull(capture);
        lock (_gate)
        {
            var existing = LoadForMutationNoLock();
            if (existing is not null && existing.AddedFirewallRuleNames.Count > 0) return;
            var slice = capture();
            SaveNoLock(Merge(existing) with { AddedFirewallRuleNames = slice });
        }
    }

    /// <summary>Capture the browser-policy slice ONLY if not already present.</summary>
    public void CaptureBrowserPolicyIfAbsent(Func<IReadOnlyList<RegistryValueBackup>> capture)
    {
        ArgumentNullException.ThrowIfNull(capture);
        lock (_gate)
        {
            var existing = LoadForMutationNoLock();
            if (existing is not null && existing.BrowserPolicyValues.Count > 0) return;
            var slice = capture();
            SaveNoLock(Merge(existing) with { BrowserPolicyValues = slice });
        }
    }

    private static DnsBackupState Merge(DnsBackupState? existing) => existing ?? new DnsBackupState
    {
        SchemaVersion = DnsBackupState.CurrentSchemaVersion,
        CreatedUtc = DateTimeOffset.UtcNow.ToString("O"),
        Interfaces = Array.Empty<InterfaceDnsBackup>(),
        RegistryValues = Array.Empty<RegistryValueBackup>(),
        AddedFirewallRuleNames = Array.Empty<string>(),
        BrowserPolicyValues = Array.Empty<RegistryValueBackup>(),
    };

}
