namespace DnsCryptControl.Platform;

/// <summary>Sets every eligible network interface's DNS to the loopback proxy (IPv4 127.0.0.1 +
/// IPv6 ::1), statically, and restores prior per-interface DNS from the backup. Impl runs as SYSTEM.</summary>
public interface IDnsAdapterConfigurator
{
    /// <summary>Synchronizes protection transitions with the watcher's intent check and reassert.</summary>
    object ProtectionTransitionLock => this;

    /// <summary>Read-only check before publishing enable intent. Preserve conflicting prior backups.</summary>
    PlatformResult ValidateBeforeEnable() => PlatformResult.Ok();

    /// <summary>Capture prior per-interface DNS into the backup (idempotent), then set loopback DNS
    /// (v4+v6) statically on every eligible adapter. First call writes the backup; later calls do not
    /// overwrite an existing un-restored backup.</summary>
    PlatformResult ApplyLoopbackToAllAdapters();

    /// <summary>Re-assert loopback DNS after preserving any newly seen adapter's configured DNS.
    /// Existing captures remain intact. Used by the network-change watcher and boot reconciler.</summary>
    PlatformResult ReassertLoopback();

    /// <summary>Restore every modified interface from the backup (prior static servers, or revert to
    /// DHCP/automatic if it was DHCP), then clear the interface slice of the backup. Idempotent.</summary>
    PlatformResult RestoreDns();

    /// <summary>True if at least one interface is currently recorded as loopback-locked in the backup.</summary>
    bool IsLoopbackApplied();
}
