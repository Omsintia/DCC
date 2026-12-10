using DnsCryptControl.Core.Sources;

namespace DnsCryptControl.UI.Services;

/// <summary>
/// Reads the configured resolver for display using saved settings and local lists.
/// </summary>
public interface IActiveResolverReader
{
    /// <summary>The sole eligible configured catalog entry, or <c>null</c> when it cannot be identified.</summary>
    ResolverListEntry? ReadPrimaryEntry();
}
