using System.Diagnostics;
using System.Net;
using System.Text;
using System.Text.Json;
using Azure.Core;
using Azure.Core.Pipeline;
using Azure.ResourceManager;
using Azure.ResourceManager.Compute;
using Azure.ResourceManager.Compute.Models;

namespace AzOps.Tests;

public class ManagedRunCommandTests
{
    private const string Name = "azops-20261206085403-123456789abc";
    private const string VmId = "/subscriptions/12345678-1234-1234-1234-123456789abc/resourceGroups/example/providers/Microsoft.Compute/virtualMachines/vm1";
    private const string VmBody = $$$"""{"id":"{{{VmId}}}","name":"vm1","location":"eastus","properties":{"provisioningState":"Succeeded"}}""";
    private static readonly DateTimeOffset Start = new(2026, 12, 6, 16, 54, 3, TimeSpan.FromHours(8));

    [Fact]
    public void NameUsesUtcAndHasARandomSuffix()
    {
        var name = ManagedRunCommand.CreateName(Start);
        Assert.Matches("^azops-20261206085403-[a-f0-9]{12}$", name);
        Assert.NotEqual(name, ManagedRunCommand.CreateName(Start));
    }

    [Fact]
    public void CompleteResultPreservesStreamsAndRendersGuestTimestamps()
    {
        var view = ArmComputeModelFactory.VirtualMachineRunCommandInstanceView(
            executionState: ExecutionState.Succeeded, exitCode: 0,
            output: $"{Name}:stdout\r\none\r\ntwo\n", error: $"{Name}:stderr",
            startOn: Start, endOn: Start.AddSeconds(3));
        var result = ManagedRunCommand.Assemble("vm1", VmId, Name, view, 4.5);

        Assert.Equal("succeeded", result.Status);
        Assert.Equal("complete", result.OutputState);
        Assert.Equal("one\r\ntwo\n", result.Stdout);
        Assert.Empty(result.Stderr);
        Assert.Equal(0, result.ExitCode);
        using var json = new StringWriter();
        Output.Json(json, result);
        using var document = JsonDocument.Parse(json.ToString());
        Assert.Equal("2026-12-06T08:54:03+00:00", document.RootElement.GetProperty("executionStartTime").GetString());
        Assert.Equal("2026-12-06T08:54:06+00:00", document.RootElement.GetProperty("executionEndTime").GetString());
        using var text = new StringWriter();
        Output.Runs(text, [result], managed: true);
        Assert.Contains("START (UTC)", text.ToString());
        Assert.Contains("2026-12-06T08:54:06", text.ToString());
    }

    [Theory]
    [InlineData(true, 0, "truncated", "output-incomplete")]
    [InlineData(false, 7, "truncated", "script-failed")]
    public void TruncationIsDetectedPerStreamAndKeepsTheExitCode(bool stdoutTruncated, int exitCode, string state, string status)
    {
        // UTF-8 tail length is 4095 bytes although this contains only 1365 characters.
        var tail = new string('\u6e2c', 1365);
        var view = ArmComputeModelFactory.VirtualMachineRunCommandInstanceView(
            executionState: exitCode == 0 ? ExecutionState.Succeeded : ExecutionState.Failed, exitCode: exitCode,
            output: stdoutTruncated ? tail : $"{Name}:stdout\nok", error: stdoutTruncated ? $"{Name}:stderr\n" : tail,
            startOn: Start, endOn: Start.AddSeconds(3));
        var result = ManagedRunCommand.Assemble("vm1", VmId, Name, view, 4.5);

        Assert.Equal(state, result.OutputState);
        Assert.Equal(status, result.Status);
        Assert.Equal(exitCode, result.ExitCode);
        Assert.Equal(tail, stdoutTruncated ? result.Stdout : result.Stderr);
        Assert.Contains("4096", result.Error);
    }

    [Fact]
    public void MissingMarkerBelowLimitIsNotReportedAsComplete()
    {
        var view = ArmComputeModelFactory.VirtualMachineRunCommandInstanceView(
            executionState: ExecutionState.Succeeded, exitCode: 0, output: $"{Name}:stdout\n", error: "tail",
            startOn: Start, endOn: Start.AddSeconds(3));
        var result = ManagedRunCommand.Assemble("vm1", VmId, Name, view, 4.5);
        Assert.Equal("possibly-truncated", result.OutputState);
        Assert.Equal("output-incomplete", result.Status);
        Assert.Equal("tail", result.Stderr);
    }

    [Fact]
    public async Task FailedDeletionKeepsTheResultAndPrintsTheResourceIdInBothFormats()
    {
        string? commandId = null;
        var requests = new List<HttpMethod>();
        var client = CreateClient(async (request, token) =>
        {
            requests.Add(request.Method);
            var path = request.RequestUri!.AbsolutePath;
            if (path == VmId)
                return Reply(HttpStatusCode.OK, VmBody);
            var name = path.Split('/')[^1];
            Assert.Matches("^azops-[0-9]{14}-[a-f0-9]{12}$", name);
            var body = $$$"""{"id":"{{{path}}}","location":"eastus","properties":{"provisioningState":"Succeeded"}}""";
            if (request.Method == HttpMethod.Put)
            {
                commandId = path;
                using var data = JsonDocument.Parse(await request.Content!.ReadAsStringAsync(token));
                Assert.Equal("eastus", data.RootElement.GetProperty("location").GetString());
                var props = data.RootElement.GetProperty("properties");
                Assert.True(props.GetProperty("asyncExecution").GetBoolean());
                Assert.False(props.GetProperty("treatFailureAsDeploymentFailure").GetBoolean());
                Assert.Equal(120, props.GetProperty("timeoutInSeconds").GetInt32());
                var script = props.GetProperty("source").GetProperty("script").GetString()!;
                Assert.StartsWith($"#!/bin/sh\nprintf '%s\\n' '{name}:stdout'", script);
                Assert.EndsWith("\nhostname", script);
                return Reply(HttpStatusCode.OK, body);
            }
            if (request.Method == HttpMethod.Get)
            {
                Assert.Contains("$expand=instanceView", Uri.UnescapeDataString(request.RequestUri.Query));
                body = $$$$"""
                    {"id":"{{{{path}}}}","location":"eastus","properties":{"instanceView":{"executionState":"Succeeded",
                    "output":"{{{{name}}}}:stdout\nhost\n","error":"{{{{name}}}}:stderr\n","exitCode":0,
                    "startTime":"2026-12-06T08:54:03Z","endTime":"2026-12-06T08:54:04Z"}}}
                    """;
                return Reply(HttpStatusCode.OK, body);
            }
            Assert.Equal(HttpMethod.Delete, request.Method);
            Assert.Equal(commandId, path);
            return Reply(HttpStatusCode.Forbidden, """{"error":{"code":"AuthorizationFailed","message":"denied"}}""");
        });
        var cli = Cli.Parse(["runcmd", "vm1", "--auth", "sp", "--managed", "--sh", "hostname", "--timeout", "2m"])!;
        var result = await RunAsync(client, cli, CancellationToken.None);

        Assert.Equal([HttpMethod.Get, HttpMethod.Put, HttpMethod.Get, HttpMethod.Delete], requests);
        Assert.Equal("succeeded", result.Status);
        Assert.Equal("host\n", result.Stdout);
        Assert.Equal(Start, result.ExecutionStartTime);
        Assert.NotNull(result.Warning);
        Assert.Contains(commandId!, result.Warning);
        Assert.Contains("HTTP 403", result.Warning);
        Assert.Equal(ExitCode.Success, Program.RunExit([result]));
        using var text = new StringWriter();
        Output.Runs(text, [result], managed: true);
        Assert.Contains($"Warning: Could not confirm deletion of {commandId}", text.ToString());
        using var json = new StringWriter();
        Output.Json(json, result);
        using var document = JsonDocument.Parse(json.ToString());
        Assert.Equal(result.Warning, document.RootElement.GetProperty("warning").GetString());
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task CancellationStillDeletesWithAnIndependentToken(bool cancelDuringPut)
    {
        using var cancellation = new CancellationTokenSource();
        string? commandId = null;
        var deleted = false;
        var client = CreateClient(async (request, token) =>
        {
            var path = request.RequestUri!.AbsolutePath;
            if (path == VmId)
                return Reply(HttpStatusCode.OK, VmBody);
            if (request.Method == HttpMethod.Put)
            {
                commandId = path;
                using var data = JsonDocument.Parse(await request.Content!.ReadAsStringAsync(token));
                var script = data.RootElement.GetProperty("properties").GetProperty("source").GetProperty("script").GetString()!;
                Assert.Contains("[Console]::Error.WriteLine(", script);
                Assert.Contains("Get-Hostname", script);
                if (cancelDuringPut)
                {
                    cancellation.Cancel();
                    token.ThrowIfCancellationRequested();
                }
                return Reply(HttpStatusCode.OK, $$$"""{"id":"{{{path}}}","location":"eastus","properties":{"provisioningState":"Succeeded"}}""");
            }
            if (request.Method == HttpMethod.Get)
            {
                cancellation.Cancel();
                token.ThrowIfCancellationRequested();
            }
            Assert.Equal(HttpMethod.Delete, request.Method);
            Assert.Equal(commandId, path);
            Assert.False(token.IsCancellationRequested);
            deleted = true;
            return Reply(HttpStatusCode.NotFound, """{"error":{"code":"ResourceNotFound","message":"absent"}}""");
        });
        var cli = Cli.Parse(["runcmd", "vm1", "--auth", "sp", "--managed", "--ps", "Get-Hostname"])!;
        var result = await RunAsync(client, cli, cancellation.Token);

        Assert.Equal("cancelled", result.Status);
        Assert.True(deleted);
        Assert.Null(result.Warning);
    }

    [Fact]
    public async Task PollsTheNamedResourceForExecutionAndDeletionWithoutRegionalPermissions()
    {
        string? commandId = null;
        var puts = 0;
        var executionReads = 0;
        var deletionReads = 0;
        var client = CreateClient((request, _) =>
        {
            var path = request.RequestUri!.AbsolutePath;
            if (path == VmId)
                return Task.FromResult(Reply(HttpStatusCode.OK, VmBody));
            Assert.StartsWith($"{VmId}/runCommands/azops-", path, StringComparison.OrdinalIgnoreCase);
            commandId ??= path;
            Assert.Equal(commandId, path);
            var name = path.Split('/')[^1];
            HttpResponseMessage response;
            if (request.Method == HttpMethod.Put)
            {
                if (++puts == 1)
                    return Task.FromResult(Reply(HttpStatusCode.Conflict, """{"error":{"code":"Conflict","message":"retry"}}"""));
                response = Reply(HttpStatusCode.Created, CommandBody(path, new { provisioningState = "Creating" }));
                response.Headers.Location = new("https://management.azure.com/regions/operation/put");
            }
            else if (request.Method == HttpMethod.Delete)
            {
                Assert.Equal(2, executionReads);
                response = Reply(HttpStatusCode.Accepted, "");
                response.Headers.Location = new("https://management.azure.com/regions/operation/delete");
            }
            else
            {
                Assert.Equal(HttpMethod.Get, request.Method);
                if (Uri.UnescapeDataString(request.RequestUri.Query).Contains("$expand=instanceView"))
                {
                    response = Reply(HttpStatusCode.OK, CommandBody(path, new
                    {
                        instanceView = new
                        {
                            executionState = ++executionReads == 1 ? "Running" : "Succeeded",
                            output = $"{name}:stdout\n",
                            error = $"{name}:stderr\n",
                            exitCode = 0,
                            startTime = Start,
                            endTime = Start.AddSeconds(2)
                        }
                    }));
                }
                else
                {
                    response = ++deletionReads == 1
                        ? Reply(HttpStatusCode.OK, CommandBody(path, new { provisioningState = "Deleting" }))
                        : Reply(HttpStatusCode.NotFound, """{"error":{"code":"ResourceNotFound","message":"absent"}}""");
                }
            }
            return Task.FromResult(response);
        });
        var cli = Cli.Parse(["runcmd", "vm1", "--auth", "sp", "--managed", "--sh", "hostname"])!;
        var result = await RunAsync(client, cli, CancellationToken.None);

        Assert.Equal(2, puts);
        Assert.Equal(2, executionReads);
        Assert.Equal(2, deletionReads);
        Assert.Equal("succeeded", result.Status);
        Assert.Null(result.Warning);
        Assert.Equal(ExitCode.Success, Program.RunExit([result]));
    }

    [Fact]
    public async Task FullTransportSubmitsTheGuestScriptUnchangedAndKeepsTheRawFrame()
    {
        const string script = "#!/bin/bash\nprintf '%s\\n' 'frame'";
        const string frame = "AZOPS-FULL-BEGIN test\r\nCLEANED\r\nAZOPS-FULL-END test\r\n";
        var client = CreateClient(async (request, token) =>
        {
            var path = request.RequestUri!.AbsolutePath;
            if (path == VmId)
                return Reply(HttpStatusCode.OK, VmBody);
            if (request.Method == HttpMethod.Put)
            {
                using var data = JsonDocument.Parse(await request.Content!.ReadAsStringAsync(token));
                var source = data.RootElement.GetProperty("properties").GetProperty("source");
                Assert.Equal(script, source.GetProperty("script").GetString());
                return Reply(HttpStatusCode.OK, CommandBody(path, new { provisioningState = "Succeeded" }));
            }
            if (request.Method == HttpMethod.Get)
                return Reply(HttpStatusCode.OK, CommandBody(path, new
                {
                    instanceView = new { executionState = "Succeeded", exitCode = 0, output = frame, startTime = Start }
                }));
            Assert.Equal(HttpMethod.Delete, request.Method);
            return Reply(HttpStatusCode.NoContent, "");
        });
        var cli = Cli.Parse(["runcmd", "vm1", "--auth", "sp", "--managed", "--full", "--sh", script])!;

        var result = await RunAsync(client, cli, CancellationToken.None);

        Assert.Equal("succeeded", result.Status);
        Assert.Equal(frame, result.Stdout);
        Assert.Equal(Start, result.ExecutionStartTime);
        Assert.Null(result.Warning);
        Assert.Equal(ExitCode.Success, Program.RunExit([result]));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task DeletionConfirmationAfterSuccessfulExecutionIsIndependentAndTimeoutOnlyWarns(bool timeOut)
    {
        using var main = new CancellationTokenSource();
        var client = CreateClient(async (request, token) =>
        {
            var path = request.RequestUri!.AbsolutePath;
            if (path == VmId)
                return Reply(HttpStatusCode.OK, VmBody);
            if (request.Method == HttpMethod.Put)
                return Reply(HttpStatusCode.OK, CommandBody(path, new { provisioningState = "Succeeded" }));
            if (request.Method == HttpMethod.Delete)
            {
                main.Cancel();
                var accepted = Reply(HttpStatusCode.Accepted, "");
                accepted.Headers.Location = new("https://management.azure.com/regions/operation/delete");
                return accepted;
            }
            Assert.Equal(HttpMethod.Get, request.Method);
            if (Uri.UnescapeDataString(request.RequestUri.Query).Contains("$expand=instanceView"))
            {
                var name = path.Split('/')[^1];
                return Reply(HttpStatusCode.OK, CommandBody(path, new
                {
                    instanceView = new { executionState = "Succeeded", exitCode = 0, output = $"{name}:stdout\nok",
                        error = $"{name}:stderr", startTime = Start, endTime = Start.AddSeconds(1) }
                }));
            }
            Assert.True(main.IsCancellationRequested);
            Assert.False(token.IsCancellationRequested);
            if (timeOut)
                await Task.Delay(Timeout.InfiniteTimeSpan, token);
            return Reply(HttpStatusCode.NotFound, """{"error":{"code":"ResourceNotFound","message":"absent"}}""");
        });
        var cli = Cli.Parse(["runcmd", "vm1", "--auth", "sp", "--managed", "--sh", "hostname"])!;
        var result = await RunAsync(client, cli, main.Token, timeOut ? TimeSpan.FromSeconds(1) : null);

        Assert.Equal("succeeded", result.Status);
        Assert.Equal("ok", result.Stdout);
        Assert.Equal(ExitCode.Success, Program.RunExit([result]));
        if (timeOut)
            Assert.Contains("Deletion confirmation timed out.", result.Warning);
        else
            Assert.Null(result.Warning);
    }

    private static string CommandBody(string id, object properties) =>
        JsonSerializer.Serialize(new { id, location = "eastus", properties });

    private static Task<RunResult> RunAsync(ArmClient client, Cli cli, CancellationToken token, TimeSpan? deletionTimeout = null) =>
        ManagedRunCommand.RunAsync(client, client.GetVirtualMachineResource(new ResourceIdentifier(VmId)), "vm1",
            cli.Script!, cli, Stopwatch.StartNew(), token, (_, ct) =>
            {
                ct.ThrowIfCancellationRequested();
                return Task.CompletedTask;
            }, deletionTimeout);

    private static ArmClient CreateClient(Func<HttpRequestMessage, CancellationToken, Task<HttpResponseMessage>> send) =>
        new(new FakeCredential(), defaultSubscriptionId: null, options: new ArmClientOptions
        {
            Transport = new HttpClientTransport(new HttpClient(new FakeHandler(send))),
            Retry = { MaxRetries = 0 }
        });

    private static HttpResponseMessage Reply(HttpStatusCode status, string body) =>
        new(status) { Content = new StringContent(body, Encoding.UTF8, "application/json") };

    private sealed class FakeHandler(Func<HttpRequestMessage, CancellationToken, Task<HttpResponseMessage>> send) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            send(request, cancellationToken);
    }

    private sealed class FakeCredential : TokenCredential
    {
        public override AccessToken GetToken(TokenRequestContext requestContext, CancellationToken cancellationToken) =>
            new("local-test-token", DateTimeOffset.UtcNow.AddHours(1));

        public override ValueTask<AccessToken> GetTokenAsync(TokenRequestContext requestContext, CancellationToken cancellationToken) =>
            ValueTask.FromResult(GetToken(requestContext, cancellationToken));
    }
}
