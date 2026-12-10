using DnsCryptControl.Core.Sources;
using DnsCryptControl.Ipc;
using DnsCryptControl.Platform;
using DnsCryptControl.UI.ViewModels;

namespace DnsCryptControl.UI.Tests;

public partial class ResolversViewModelTests
{
    private static ResolverListEntry PqEntry(string name, string? provider = null, ulong props = 7)
    {
        var key = System.Security.Cryptography.SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(name));
        return Entry(name, DnsCryptStamp($"8.{key[0]}.{key[1]}.{key[2]}", props: props) with
            { ProviderName = "2.dnscrypt-cert." + (provider ?? name + ".test"), PublicKey = key })
            with { StampStrings = ["sdns://" + name] };
    }

    private static void SignPq(Harness h) =>
        h.Helper.PostQuantumHandler = (names, _) => Task.FromResult<Result<PostQuantumServerResult[]>?>(
            Result<PostQuantumServerResult[]>.Ok(names.Select(n => new PostQuantumServerResult(n,
                PostQuantumState.UsesPostQuantum, "sdns://" + n, DateTimeOffset.UtcNow.AddHours(2))).ToArray()));

    [Fact]
    public async Task Dnscrypt_name_with_multiple_endpoints_explains_why_it_cannot_be_checked()
    {
        var one = PqEntry("quad9");
        var multi = one with
        {
            StampStrings = [one.StampStrings[0], "sdns://quad9-alternative"],
            Stamps = [one.Stamps[0], one.Stamps[0] with { AddressIp = "9.9.9.11" }],
        };
        var h = await LoadedAsync("server_names=['quad9']", [Snapshot("public-resolvers", "", [multi])]);
        var row = Row(h.Vm, "quad9");
        Assert.Equal(PostQuantumState.NotChecked, row.PqState);
        Assert.Contains("multiple endpoint stamps", row.PostQuantumBadge, StringComparison.OrdinalIgnoreCase);
        Assert.Null(h.Vm.RequestPostQuantum(PostQuantumCheckScope.Visible));
        Assert.Contains("one endpoint", h.Vm.PostQuantumStatus, StringComparison.OrdinalIgnoreCase);
        Assert.Null(h.Vm.RequestPostQuantum(PostQuantumCheckScope.Pool));
        Assert.Empty(h.Helper.PostQuantumCalls);
    }

    [Fact]
    public async Task Pool_checks_match_pin_case_and_adding_picks_preserves_the_existing_names_and_order()
    {
        var h = await LoadedAsync("server_names=['QuAd9','OnE','QUAD9']\n", [
            Snapshot("public-resolvers", "", [PqEntry("one"), PqEntry("two"), Entry("quad9", DohStamp())])]);
        SignPq(h);
        var poolCheck = Assert.IsType<PostQuantumCheckRequest>(h.Vm.RequestPostQuantum(PostQuantumCheckScope.Pool));
        await h.Vm.ConfirmPostQuantumAsync(poolCheck);
        Assert.Equal(new[] { "one" }, Assert.Single(h.Helper.PostQuantumCalls));

        await h.Vm.ConfirmPostQuantumAsync(h.Vm.RequestPostQuantum(PostQuantumCheckScope.Discovery)!);
        await h.Vm.StagePostQuantumAsync(replace: false);
        h.File.SaveHandler = (_, _, _) => Task.FromResult(new DnsCryptControl.UI.Services.ConfigSaveOutcome(
            DnsCryptControl.UI.Services.ConfigSaveOutcomeKind.Applied, null));
        await h.Vm.SaveAndApplyCommand.ExecuteAsync(null);
        var saved = DnsCryptControl.Core.Toml.TomlConfigDocument.Parse(Assert.Single(h.File.SaveCalls).Text);
        Assert.True(saved.TryGetStringArray("server_names", out var pins));
        Assert.Equal(new[] { "QuAd9", "OnE", "QUAD9", "two" }, pins);
    }

    [Fact]
    public async Task Missing_configuration_or_signed_list_clears_prior_badges_and_identifies_what_to_check()
    {
        var h = await LoadedAsync("", [Snapshot("public-resolvers", "", [PqEntry("one")])]);
        SignPq(h);
        await h.Vm.ConfirmPostQuantumAsync(h.Vm.RequestPostQuantum(PostQuantumCheckScope.Visible)!);
        Assert.Equal(PostQuantumState.UsesPostQuantum, Row(h.Vm, "one").PqState);
        h.Helper.PostQuantumHandler = (_, _) => Task.FromResult<Result<PostQuantumServerResult[]>?>(
            Result<PostQuantumServerResult[]>.Fail(IpcErrorCode.NotFound, "internal detail"));
        await h.Vm.ConfirmPostQuantumAsync(h.Vm.RequestPostQuantum(PostQuantumCheckScope.Visible)!);
        Assert.Equal(PostQuantumState.NotChecked, Row(h.Vm, "one").PqState);
        Assert.Equal("The saved configuration or a signed resolver list is missing. Check Configuration and the resolver sources before requesting another certificate check.",
            h.Vm.PostQuantumStatus);
    }

    [Fact]
    public async Task Discovery_requires_consent_caps_direct_contacts_and_stages_diverse_eligible_names_without_saving()
    {
        var entries = Enumerable.Range(0, 50).Select(i => PqEntry("alpha-" + i, "alpha.test"))
            .Append(PqEntry("zeta", "zeta.test")).Append(PqEntry("fast", "fast.test"))
            .Append(PqEntry("no-dnssec", props: 6)).Append(Entry("quad9", DohStamp()));
        var h = await LoadedAsync("server_names=['quad9']\nrequire_dnssec=true\n", [Snapshot("public-resolvers", "", entries)]);
        SignPq(h);
        Row(h.Vm, "alpha-9").LatencyMs = 4;
        var offer = Assert.IsType<PostQuantumCheckRequest>(h.Vm.RequestPostQuantum(PostQuantumCheckScope.Discovery));
        Assert.Equal(40, offer.Count);
        Assert.Empty(h.Helper.PostQuantumCalls);
        await h.Vm.ConfirmPostQuantumAsync(offer);
        var contacted = Assert.Single(h.Helper.PostQuantumCalls);
        Assert.DoesNotContain("no-dnssec", contacted);
        Assert.DoesNotContain("quad9", contacted);
        Assert.Equal(3, h.Vm.PostQuantumPicks.Count);
        Assert.Contains("zeta", h.Vm.PostQuantumPicks);
        Assert.Contains("fast", h.Vm.PostQuantumPicks);
        Assert.Contains("alpha-9", h.Vm.PostQuantumPicks);
        Assert.False(h.Vm.IsDirty);
        await h.Vm.StagePostQuantumAsync(replace: false);
        Assert.True(h.Vm.IsDirty);
        Assert.Empty(h.File.SaveCalls);
        h.File.SaveHandler = (_, _, _) => Task.FromResult(new DnsCryptControl.UI.Services.ConfigSaveOutcome(
            DnsCryptControl.UI.Services.ConfigSaveOutcomeKind.Applied, null));
        await h.Vm.SaveAndApplyCommand.ExecuteAsync(null);
        var saved = DnsCryptControl.Core.Toml.TomlConfigDocument.Parse(Assert.Single(h.File.SaveCalls).Text);
        Assert.True(saved.TryGetStringArray("server_names", out var pool));
        Assert.Contains("quad9", pool);
        Assert.Equal(4, pool.Count);
    }

    [Fact]
    public async Task Routed_targets_never_enter_the_consent_or_wire_request_and_hide_discovery()
    {
        var h = await LoadedAsync("[anonymized_dns]\nroutes=[{server_name='routed',via=['relay']}]\n",
            [Snapshot("public-resolvers", "", [PqEntry("routed"), PqEntry("direct")])]);
        Assert.False(h.Vm.CanDiscoverPostQuantum);
        Assert.Null(h.Vm.RequestPostQuantum(PostQuantumCheckScope.Discovery));
        var request = Assert.IsType<PostQuantumCheckRequest>(h.Vm.RequestPostQuantum(PostQuantumCheckScope.Visible));
        Assert.Equal(1, request.Count);
        SignPq(h);
        await h.Vm.ConfirmPostQuantumAsync(request);
        Assert.Equal(new[] { "direct" }, Assert.Single(h.Helper.PostQuantumCalls));
        h.Vm.FilterPostQuantum = true;
        Assert.Equal("direct", Assert.Single(h.Vm.Rows).Name);
    }

    [Fact]
    public async Task Automatic_mode_only_allows_replace_and_changed_stamp_invalidates_a_picker()
    {
        var h = await LoadedAsync("", [Snapshot("public-resolvers", "", [PqEntry("a"), PqEntry("b")])]);
        Assert.Null(h.Vm.RequestPostQuantum(PostQuantumCheckScope.Pool));
        SignPq(h);
        var request = Assert.IsType<PostQuantumCheckRequest>(h.Vm.RequestPostQuantum(PostQuantumCheckScope.Discovery));
        await h.Vm.ConfirmPostQuantumAsync(request);
        await h.Vm.StagePostQuantumAsync(replace: false);
        Assert.False(h.Vm.IsDirty);
        h.Lists.Snapshots.Clear();
        h.Lists.Snapshots.Add(Snapshot("public-resolvers", "", [PqEntry("a") with { StampStrings = ["sdns://changed"] }, PqEntry("b")]));
        await h.Vm.StagePostQuantumAsync(replace: true);
        Assert.False(h.Vm.IsDirty);
        Assert.Empty(h.Vm.PostQuantumPicks);
    }

    [Theory]
    [InlineData("pqdnscrypt=false")]
    [InlineData("[anonymized_dns]\nroutes=[{server_name='*',via=['relay']}]")]
    [InlineData("[anonymized_dns]\nroutes='malformed'")]
    public async Task Disabled_or_fully_relayed_setups_do_not_request_network_checks(string config)
    {
        var h = await LoadedAsync(config, [Snapshot("public-resolvers", "", [PqEntry("one")])]);
        Assert.False(h.Vm.CanDiscoverPostQuantum);
        Assert.Null(h.Vm.RequestPostQuantum(PostQuantumCheckScope.Visible));
        Assert.NotNull(h.Vm.PostQuantumSetupExplanation);
        Assert.Empty(h.Helper.PostQuantumCalls);
    }

    [Fact]
    public async Task Odoh_pool_hides_discovery_and_does_not_label_a_DoH_server_as_post_quantum()
    {
        var h = await LoadedAsync("server_names=['odoh']\nodoh_servers=true",
            [Snapshot("public-resolvers", "", [Entry("odoh", OdohTargetStamp()), Entry("doh", DohStamp()), PqEntry("one")])]);
        Assert.False(h.Vm.CanDiscoverPostQuantum);
        Assert.Null(h.Vm.RequestPostQuantum(PostQuantumCheckScope.Discovery));
        Assert.Null(h.Vm.RequestPostQuantum(PostQuantumCheckScope.Visible));
        Assert.Equal("—", Row(h.Vm, "doh").PostQuantumBadge);
        Assert.Empty(h.Helper.PostQuantumCalls);
    }

    [Fact]
    public async Task Turning_on_a_route_hides_previous_evidence_for_its_alias_and_excludes_it_from_consent()
    {
        var routed = PqEntry("routed");
        var alias = PqEntry("alias") with { Stamps = routed.Stamps };
        var list = Snapshot("public-resolvers", "", [routed, alias, PqEntry("independent")]);
        var h = await LoadedAsync("", [list]);
        SignPq(h);
        await h.Vm.ConfirmPostQuantumAsync(h.Vm.RequestPostQuantum(PostQuantumCheckScope.Visible)!);
        Assert.Equal(PostQuantumState.UsesPostQuantum, Row(h.Vm, "alias").PqState);
        h.File.NextLoad = DnsCryptControl.UI.Services.ConfigLoadResult.Ok(
            "[anonymized_dns]\nroutes=[{server_name='routed',via=['relay']}]", Sha2);
        await h.Vm.LoadAsync(CancellationToken.None);
        Assert.Equal(PostQuantumState.BehindRelay, Row(h.Vm, "alias").PqState);
        var safe = Assert.IsType<PostQuantumCheckRequest>(h.Vm.RequestPostQuantum(PostQuantumCheckScope.Visible));
        Assert.Equal(1, safe.Count);
        await h.Vm.ConfirmPostQuantumAsync(safe);
        Assert.Equal(new[] { "independent" }, h.Helper.PostQuantumCalls[^1]);
    }

    [Fact]
    public async Task Pool_consent_is_single_use_and_remembered_permission_cannot_authorize_discovery_or_survive_revocation()
    {
        var h = await LoadedAsync("server_names=['one']\n", [Snapshot("public-resolvers", "", [PqEntry("one"), PqEntry("two")])]);
        SignPq(h);
        var first = Assert.IsType<PostQuantumCheckRequest>(h.Vm.RequestPostQuantum(PostQuantumCheckScope.Pool));
        Assert.False(first.Remembered);
        await h.Vm.ConfirmPostQuantumAsync(first, rememberPool: true);
        await h.Vm.ConfirmPostQuantumAsync(first);
        Assert.Single(h.Helper.PostQuantumCalls);
        Assert.False(h.Vm.RequestPostQuantum(PostQuantumCheckScope.Discovery)!.Remembered);
        var second = h.Vm.RequestPostQuantum(PostQuantumCheckScope.Pool)!;
        Assert.True(second.Remembered);
        h.Store.State.PostQuantumPoolConsent = null;
        await h.Vm.ConfirmPostQuantumAsync(second);
        Assert.Single(h.Helper.PostQuantumCalls);
        Assert.False(h.Vm.RequestPostQuantum(PostQuantumCheckScope.Pool)!.Remembered);
    }

    [Fact]
    public async Task Late_duplicate_expired_and_wrong_stamp_evidence_cannot_badge_or_stage_a_server()
    {
        var h = await LoadedAsync("", [Snapshot("public-resolvers", "", [PqEntry("duplicate"), PqEntry("outdated"), PqEntry("changed"), PqEntry("classic")])]);
        var now = DateTimeOffset.UtcNow;
        var duplicate = new PostQuantumServerResult("duplicate", PostQuantumState.UsesPostQuantum, "sdns://duplicate", now.AddHours(2));
        h.Helper.PostQuantumHandler = (_, _) => Task.FromResult<Result<PostQuantumServerResult[]>?>(Result<PostQuantumServerResult[]>.Ok(
            [duplicate, duplicate, new("outdated", PostQuantumState.UsesPostQuantum, "sdns://outdated", now.AddMinutes(-1)),
             new("changed", PostQuantumState.UsesPostQuantum, "sdns://CHANGED", now.AddHours(2)),
             new("classic", PostQuantumState.OffersButNotSelected, "sdns://classic", now.AddHours(2))]));
        await h.Vm.ConfirmPostQuantumAsync(h.Vm.RequestPostQuantum(PostQuantumCheckScope.Discovery)!);
        Assert.Equal("Prefers classic", Row(h.Vm, "classic").PostQuantumBadge);
        Assert.Empty(h.Vm.PostQuantumPicks);
        h.Vm.FilterPostQuantum = true;
        Assert.Empty(h.Vm.Rows);
    }

    [Fact]
    public async Task Changing_a_filter_retires_a_consent_and_changing_a_stamp_after_staging_blocks_save()
    {
        var h = await LoadedAsync("", [Snapshot("public-resolvers", "", [PqEntry("one")])]);
        SignPq(h);
        var old = h.Vm.RequestPostQuantum(PostQuantumCheckScope.Discovery)!;
        h.Vm.FilterDnssec = true;
        await h.Vm.ConfirmPostQuantumAsync(old);
        Assert.Empty(h.Helper.PostQuantumCalls);
        await h.Vm.ConfirmPostQuantumAsync(h.Vm.RequestPostQuantum(PostQuantumCheckScope.Discovery)!);
        await h.Vm.StagePostQuantumAsync(replace: true);
        Assert.True(h.Vm.IsDirty);
        h.Lists.Snapshots.Clear();
        h.Lists.Snapshots.Add(Snapshot("public-resolvers", "", [PqEntry("one") with { StampStrings = ["sdns://another"] }]));
        await h.Vm.SaveAndApplyCommand.ExecuteAsync(null);
        Assert.Empty(h.File.SaveCalls);
        Assert.NotNull(h.Vm.ConflictMessage);
    }

    [Theory]
    [InlineData("pqdnscrypt=false", PostQuantumState.Disabled)]
    [InlineData("[anonymized_dns]\nroutes=[{server_name='one',via=['relay']}]", PostQuantumState.BehindRelay)]
    public async Task Dirty_activation_rechecks_PQ_privacy_and_drops_the_old_proposal_without_discarding_staged_edits(
        string externalConfig, PostQuantumState expected)
    {
        var h = await LoadedAsync("", [Snapshot("public-resolvers", "", [PqEntry("one"), PqEntry("two")])]);
        h.Vm.UseOnlyThisServer(Row(h.Vm, "one"));
        SignPq(h);
        await h.Vm.ConfirmPostQuantumAsync(h.Vm.RequestPostQuantum(PostQuantumCheckScope.Discovery)!);
        Assert.Equal(PostQuantumState.UsesPostQuantum, Row(h.Vm, "one").PqState);
        Assert.NotEmpty(h.Vm.PostQuantumPicks);
        h.File.NextLoad = DnsCryptControl.UI.Services.ConfigLoadResult.Ok(externalConfig, Sha2);
        await h.Vm.OnTabActivatedAsync();
        Assert.Equal(expected, Row(h.Vm, "one").PqState);
        Assert.False(h.Vm.CanDiscoverPostQuantum);
        Assert.Empty(h.Vm.PostQuantumPicks);
        Assert.Null(h.Vm.RequestPostQuantum(PostQuantumCheckScope.Discovery));
        Assert.Equal(Sha, h.Vm.BaseSha256);
        Assert.True(h.Vm.IsDirty);
        Assert.Empty(h.File.SaveCalls);
        Assert.Single(h.Helper.PostQuantumCalls);
    }

    [Fact]
    public async Task Dirty_activation_with_a_changed_stamp_clears_cached_claims_without_a_network_check()
    {
        var h = await LoadedAsync("", [Snapshot("public-resolvers", "", [PqEntry("one")])]);
        SignPq(h);
        await h.Vm.ConfirmPostQuantumAsync(h.Vm.RequestPostQuantum(PostQuantumCheckScope.Visible)!);
        h.Vm.UseOnlyThisServer(Row(h.Vm, "one"));
        h.Lists.Snapshots.Clear();
        h.Lists.Snapshots.Add(Snapshot("public-resolvers", "", [PqEntry("one") with { StampStrings = ["sdns://replacement"] }]));
        await h.Vm.OnTabActivatedAsync();
        Assert.Equal(PostQuantumState.NotChecked, Row(h.Vm, "one").PqState);
        Assert.False(h.Vm.CanDiscoverPostQuantum);
        Assert.True(h.Vm.IsDirty);
        Assert.Single(h.Helper.PostQuantumCalls);
    }
}
