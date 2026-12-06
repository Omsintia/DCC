using System.Reflection;
using Xunit.Sdk;

namespace DnsCryptControl.Service.Tests;

public sealed class DisposableVmDiscoveryTests
{
    [Fact]
    public void Every_service_manual_fact_uses_the_disposable_VM_guard()
    {
        var facts = typeof(DisposableVmDiscoveryTests).Assembly.GetTypes()
            .SelectMany(t => t.GetMethods(BindingFlags.Instance | BindingFlags.Static | BindingFlags.Public | BindingFlags.DeclaredOnly))
            .Where(m => IsManual(m) || IsManual(m.DeclaringType!))
            .Select(m => (Method: m, Fact: m.CustomAttributes.SingleOrDefault(a => typeof(FactAttribute).IsAssignableFrom(a.AttributeType))))
            .Where(item => item.Fact is not null)
            .ToArray();
        Assert.NotEmpty(facts);
        var unguarded = facts.Where(x => x.Fact!.AttributeType != typeof(DisposableVmFactAttribute))
            .Select(x => $"{x.Method.DeclaringType!.Name}.{x.Method.Name}");
        Assert.Empty(unguarded);
        if (Environment.GetEnvironmentVariable(DisposableVmFactAttribute.RunVariable) != "1")
            Assert.All(facts, item => Assert.False(string.IsNullOrEmpty(
                new ReflectionAttributeInfo(item.Fact!).GetNamedArgument<string>(nameof(FactAttribute.Skip)))));
    }

    [Theory]
    [InlineData(null)]
    [InlineData("0")]
    [InlineData("true")]
    public void Without_exact_per_run_confirmation_discovery_skips_before_reading_the_machine_or_marker(string? optIn)
    {
        var fact = new DisposableVmFactAttribute(optIn,
            () => throw new InvalidOperationException("unexpected OS check"),
            () => throw new InvalidOperationException("unexpected marker lookup"),
            () => throw new InvalidOperationException("unexpected guest check"));
        Assert.NotNull(fact.Skip);
    }

    [Theory]
    [InlineData(false, true)]
    [InlineData(true, false)]
    public void Without_Windows_and_the_disposability_marker_discovery_does_not_read_guest_identity(bool windows, bool marker)
    {
        var fact = new DisposableVmFactAttribute("1", () => windows, () => marker,
            () => throw new InvalidOperationException("unexpected guest check"));
        Assert.NotNull(fact.Skip);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void A_confirmed_Windows_run_with_a_marker_requires_positive_HyperV_guest_identity(bool hyperVGuest)
    {
        var fact = new DisposableVmFactAttribute("1", () => true, () => true, () => hyperVGuest);
        Assert.Equal(hyperVGuest, fact.Skip is null);
    }

    private static bool IsManual(MemberInfo member) => member.CustomAttributes.Any(a =>
        a.AttributeType == typeof(TraitAttribute) && a.ConstructorArguments.Count == 2 &&
        Equals(a.ConstructorArguments[0].Value, "Category") && Equals(a.ConstructorArguments[1].Value, "ManualIntegration"));
}
