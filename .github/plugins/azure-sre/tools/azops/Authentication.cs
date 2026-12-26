using System.ComponentModel;
using System.Diagnostics;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using Azure.Core;
using Azure.Identity;

namespace AzOps;

internal sealed record Identity(string Auth, string Name, string TenantId, string? AppId);

internal sealed class Authentication(TokenCredential credential, Identity? principal, string? subscription,
    X509Certificate2? certificate = null) : IDisposable
{
    public TokenCredential Credential { get; } = credential;

    public static async Task<Authentication> CreateAsync(Cli cli, CancellationToken ct)
    {
        if (cli.Auth == AuthMode.Cli)
        {
            // conn, check and run can leave the subscription out and use the Azure CLI's current one. The option refuses null.
            var options = new AzureCliCredentialOptions();
            if (cli.AuthSubscription is not null)
                options.Subscription = cli.AuthSubscription;
            return new(new AzureCliCredential(options), null, cli.AuthSubscription);
        }

        if (!OperatingSystem.IsMacOS())
            throw new UsageException(Platform.SpUnsupportedMessage(Platform.Name));
        var tenant = ReadGuidSetting("AZOPS_TENANT_ID");
        var appId = ReadGuidSetting("AZOPS_CLIENT_ID");
        var account = ReadSetting("AZOPS_KEYCHAIN_ACCOUNT");
        var service = ReadSetting("AZOPS_KEYCHAIN_CERT_SERVICE");
        var encoded = await ReadProcessAsync("/usr/bin/security", ["find-generic-password", "-a", account, "-s", service, "-w"],
            "Cannot read the configured macOS Keychain certificate item. Check access or use --auth cli.", ct);
        var cert = LoadCertificate(encoded);
        return new(new ClientCertificateCredential(tenant, appId, cert),
            new("sp", "service principal", tenant, appId), null, cert);
    }

    private static X509Certificate2 LoadCertificate(string encoded)
    {
        byte[]? pem = null;
        char[]? text = null;
        try
        {
            pem = Convert.FromBase64String(encoded);
            text = Encoding.UTF8.GetChars(pem);
            return X509Certificate2.CreateFromPem(text, text);
        }
        catch (Exception ex) when (ex is FormatException or CryptographicException or ArgumentException)
        {
            throw new UsageException("The Keychain SP certificate must be a base64 PEM with a matching private key.");
        }
        finally
        {
            if (pem is not null)
                CryptographicOperations.ZeroMemory(pem);
            if (text is not null)
                Array.Clear(text);
        }
    }

    private static string ReadSetting(string name)
    {
        var value = Environment.GetEnvironmentVariable(name);
        return !string.IsNullOrWhiteSpace(value) ? value.Trim()
            : throw new UsageException($"Set {name} for --auth sp or use --auth cli.");
    }

    private static string ReadGuidSetting(string name)
    {
        var value = ReadSetting(name);
        return Guid.TryParseExact(value, "D", out var id) && id != Guid.Empty ? value
            : throw new UsageException($"{name} must be a valid GUID for --auth sp.");
    }

    public async Task<Identity> GetIdentityAsync(CancellationToken ct)
    {
        if (principal is not null)
            return principal;
        var json = await ReadProcessAsync(Platform.ResolveExecutable("az"), ["account", "show", "--subscription", subscription!, "--output", "json"],
            "Cannot read the Azure CLI account. Check that az is installed and signed in to the intended subscription.", ct);
        using var doc = JsonDocument.Parse(json);
        var account = doc.RootElement;
        var tenant = ReadString(account, "tenantId");
        var name = account.ValueKind == JsonValueKind.Object && account.TryGetProperty("user", out var user)
            ? ReadString(user, "name") : null;
        if (string.IsNullOrWhiteSpace(tenant) || string.IsNullOrWhiteSpace(name))
            throw new UsageException("Azure CLI did not return an account name and tenant.");
        return new("cli", name, tenant, null);
    }

    private static string? ReadString(JsonElement element, string name) =>
        element.ValueKind == JsonValueKind.Object && element.TryGetProperty(name, out var value) &&
        value.ValueKind == JsonValueKind.String ? value.GetString() : null;

    private static async Task<string> ReadProcessAsync(string executable, string[] args, string error, CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();
        var info = new ProcessStartInfo(executable)
        {
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError = true
        };
        foreach (var arg in args)
            info.ArgumentList.Add(arg);
        using var process = new Process { StartInfo = info };
        try
        {
            if (!process.Start())
                throw new UsageException(error);
        }
        catch (Win32Exception)
        {
            throw new UsageException(error);
        }

        var stdout = process.StandardOutput.ReadToEndAsync(ct);
        var stderr = process.StandardError.ReadToEndAsync(ct);
        try
        {
            await process.WaitForExitAsync(ct);
            await Task.WhenAll(stdout, stderr);
            var result = (await stdout).Trim();
            if (process.ExitCode != 0 || result.Length == 0)
                throw new UsageException(error);
            return result;
        }
        catch (OperationCanceledException)
        {
            try { process.Kill(entireProcessTree: true); }
            catch (InvalidOperationException) when (process.HasExited) { }
            throw;
        }
    }

    public void Dispose() => certificate?.Dispose();
}
