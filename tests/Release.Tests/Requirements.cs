using Xunit.Abstractions;
using Xunit.Sdk;

namespace Release.Tests;

// What a test needs from the machine. A test whose needs aren't met is reported as skipped, not passed.
// CI lists the shells each runner must have in AZOPS_TEST_REQUIRE (for example "sh,pwsh"); a listed shell
// that's missing isn't skipped, so its tests fail.
public static class Requirements
{
    public const string RealBuild = "real-build";
    public const string RealOfflinePackage = "real-offline-package";

    public static string? Missing(IEnumerable<string> needs) => needs.Select(Missing).FirstOrDefault(reason => reason is not null);

    private static string? Missing(string need) => need switch
    {
        "sh" or "pwsh" or "powershell" => Installer.Create(need) is not null || Required(need) ? null : $"{need} isn't on this machine",
        "wget" => Tools.Find("wget") is not null ? null : "wget isn't on this machine",
        "macOS" => OperatingSystem.IsMacOS() ? null : "this machine isn't running macOS",
        "xattr" => Tools.Find("xattr") is not null ? null : "xattr isn't on this machine",
        RealBuild => string.IsNullOrEmpty(Environment.GetEnvironmentVariable("AZOPS_TEST_PUBLISH_DIR")) && string.IsNullOrEmpty(Environment.GetEnvironmentVariable("AZOPS_TEST_RELEASE_DIR"))
            ? "AZOPS_TEST_PUBLISH_DIR and AZOPS_TEST_RELEASE_DIR aren't set, so there's no published azops to install" : null,
        RealOfflinePackage => new[] { "AZOPS_TEST_OFFLINE_DIR", "AZOPS_TEST_RELEASE_VERSION" }.Any(v => string.IsNullOrWhiteSpace(Environment.GetEnvironmentVariable(v)))
            ? "AZOPS_TEST_OFFLINE_DIR and AZOPS_TEST_RELEASE_VERSION must both be set to install a real offline package" : null,
        _ => throw new ArgumentException($"Unknown requirement {need}")
    };

    private static bool Required(string shell) => (Environment.GetEnvironmentVariable("AZOPS_TEST_REQUIRE") ?? "")
        .Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).Contains(shell);
}

// A fact that's skipped unless the machine has everything it names.
public sealed class NeedsFactAttribute : FactAttribute
{
    public NeedsFactAttribute(params string[] needs) => Skip = Requirements.Missing(needs);
}

public sealed class NeedsTheoryAttribute : TheoryAttribute
{
    public NeedsTheoryAttribute(params string[] needs) => Skip = Requirements.Missing(needs);
}

// The installer that a scenario class runs.
[AttributeUsage(AttributeTargets.Class)]
public sealed class InstallerAttribute(string name) : Attribute
{
    public string Name { get; } = name;
}

// A fact in a scenario base class. Its needs depend on the [Installer] of the concrete class,
// which a FactAttribute can't see, so a discoverer works out the skip reason.
[XunitTestCaseDiscoverer("Release.Tests.ScenarioFactDiscoverer", "Release.Tests")]
public sealed class ScenarioFactAttribute : FactAttribute
{
    // The test installs the build in AZOPS_TEST_PUBLISH_DIR, which runs only on this machine's OS.
    public bool RealBuild { get; set; }
    public bool RealOfflinePackage { get; set; }
    public bool WindowsOnly { get; set; }
    public bool UnixOnly { get; set; }
}

public sealed class ScenarioFactDiscoverer(IMessageSink sink) : IXunitTestCaseDiscoverer
{
    public IEnumerable<IXunitTestCase> Discover(ITestFrameworkDiscoveryOptions options, ITestMethod method, IAttributeInfo fact)
    {
        yield return new ScenarioTestCase(sink, options.MethodDisplayOrDefault(), options.MethodDisplayOptionsOrDefault(), method);
    }
}

public sealed class ScenarioTestCase : XunitTestCase
{
    [Obsolete("Called by the de-serializer; should only be called by deriving classes for de-serialization purposes")]
    public ScenarioTestCase() { }

    public ScenarioTestCase(IMessageSink sink, TestMethodDisplay display, TestMethodDisplayOptions displayOptions, ITestMethod method)
        : base(sink, display, displayOptions, method) { }

    protected override string? GetSkipReason(IAttributeInfo fact)
    {
        var installer = TestMethod.TestClass.Class.GetCustomAttributes(typeof(InstallerAttribute)).Single().GetConstructorArguments().Cast<string>().Single();
        if (Requirements.Missing([installer]) is { } reason)
            return reason;
        if (fact.GetNamedArgument<bool>(nameof(ScenarioFactAttribute.WindowsOnly)) && (!OperatingSystem.IsWindows() || installer == "sh"))
            return "this scenario needs a Windows installer on Windows";
        if (fact.GetNamedArgument<bool>(nameof(ScenarioFactAttribute.UnixOnly)) && OperatingSystem.IsWindows())
            return "this scenario sends a Unix signal to the installer";
        var offline = fact.GetNamedArgument<bool>(nameof(ScenarioFactAttribute.RealOfflinePackage));
        if (!offline && !fact.GetNamedArgument<bool>(nameof(ScenarioFactAttribute.RealBuild)))
            return null;
        if (Requirements.Missing([offline ? Requirements.RealOfflinePackage : Requirements.RealBuild]) is { } noBuild)
            return noBuild;
        return OperatingSystem.IsWindows() == (installer != "sh") ? null : $"the published azops for this OS doesn't install with {installer}";
    }
}
