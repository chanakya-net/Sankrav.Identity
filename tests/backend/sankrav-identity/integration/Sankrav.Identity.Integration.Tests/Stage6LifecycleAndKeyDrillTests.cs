using System.Net;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Npgsql;
using Sankrav.Identity.Application.Common.Interfaces;
using Sankrav.Identity.Application.Events;
using Sankrav.Identity.Application.Portal;
using Sankrav.Identity.Contracts;
using Sankrav.Identity.Domain.Enums;
using Sankrav.Identity.Host.Authentication;
using Sankrav.Identity.Host.Controllers;
using Sankrav.Identity.Infrastructure.Secrets;

namespace Sankrav.Identity.Integration.Tests;

[Collection(PostgresIntegrationGroup.Name)]
public sealed class Stage6LifecycleAndKeyDrillTests(SharedPostgresFixture fixture) : IDisposable
{
    private readonly string _tempDir = Directory.CreateTempSubdirectory().FullName;

    public void Dispose()
    {
        if (Directory.Exists(_tempDir))
        {
            Directory.Delete(_tempDir, recursive: true);
        }
    }

    [Fact]
    public async Task EventSigningKeyRotationAndCompromiseDenial_DropsDeniedKeyAndRedeliversUnderReplacement()
    {
        var (db, host, workerSecrets, adminKey) = await CreateAdminStackAsync();
        await using var hostLease = host;
        using var http = host.CreateClient();

        var jwk2 = await ProvisionReplacementEventKeyAsync(workerSecrets, "ekid-local-2026-02");
        Assert.Equal(HttpStatusCode.OK, (await SendAdminAsync(
            http, HttpMethod.Post, "/internal/platform/event-keys/ekid-local-2026-02/register-next", adminKey,
            new RegisterEventKeyRequest(jwk2))).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await SendAdminAsync(
            http, HttpMethod.Post, "/internal/platform/event-keys/ekid-local-2026-01/deny", adminKey,
            new DenyKeyRequest("ekid-local-2026-02"))).StatusCode);

        var jwks = await http.GetStringAsync("/.well-known/event-jwks");
        Assert.DoesNotContain("ekid-local-2026-01", jwks, StringComparison.Ordinal);
        Assert.Contains("ekid-local-2026-02", jwks, StringComparison.Ordinal);

        var actorId = Guid.Parse("20000000-0000-0000-0000-000000000001");
        await Stage6SessionsEventsLogoutIntegrationTests.InsertOutboxRowAsync(
            db.DeployerConnectionString,
            new(actorId, "retail", 1, LifecycleEventTypes.SecurityRevisionChanged, "{\"revision\":2}", 1, DateTimeOffset.UtcNow));

        await using var worker = await Stage6SessionsEventsLogoutIntegrationTests.CreateWorkerPipelineAsync(db, http, workerSecrets);
        Assert.Equal(1, await worker.Processor.ProcessBatchAsync(default));
        var delivered = Assert.Single(worker.Retail.Envelopes);
        Assert.Equal("ekid-local-2026-02", delivered.Kid);

        await AssertDeniedEventKeyImmutableAsync(db.DeployerConnectionString, "ekid-local-2026-01");
    }

    [Fact]
    public async Task SnapshotReconciliation_ReplayAndDeliveryControls_WorkEndToEndIncludingCli()
    {
        var (db, host, workerSecrets, adminKey) = await CreateAdminStackAsync();
        await using var hostLease = host;
        using var http = host.CreateClient();
        var creds = host.Services.GetRequiredService<IServiceCredentialProvider>();
        var retailStatusKey = (await creds.GetCredentialAsync(ServiceCredentialPurpose.StatusQuery, "retail", default)).Value;

        var actorId = Guid.Parse("20000000-0000-0000-0000-000000000001");
        await SeedAndSignOutTwoSessionsAsync(db.DeployerConnectionString, host, actorId);

        Assert.Equal(HttpStatusCode.OK, (await SendAdminAsync(
            http, HttpMethod.Put, "/internal/platform/delivery-controls/product_events/retail", adminKey,
            new UpdateDeliveryControlRequest(false, "Consumer incident"))).StatusCode);

        await using var worker = await Stage6SessionsEventsLogoutIntegrationTests.CreateWorkerPipelineAsync(db, http, workerSecrets);
        Assert.Equal(0, await worker.Processor.ProcessBatchAsync(default));
        Assert.Empty(worker.Retail.Envelopes);

        Assert.Equal(HttpStatusCode.OK, (await SendAdminAsync(
            http, HttpMethod.Put, "/internal/platform/delivery-controls/product_events/retail", adminKey,
            new UpdateDeliveryControlRequest(true, "Incident resolved"))).StatusCode);
        Assert.Equal(2, await worker.Processor.ProcessBatchAsync(default));
        var deliveredBatch = Assert.Single(worker.Retail.Envelopes);
        Assert.Equal(2, deliveredBatch.Events.Length);

        var page1 = await GetSnapshotAsync(http, "/api/v1/snapshot?after=0&limit=1", retailStatusKey);
        var item1 = Assert.Single(page1.Items);
        Assert.Equal("sid-snap-1", item1.RevokedSid);
        Assert.Equal(1L, page1.NextKey);

        var page2 = await GetSnapshotAsync(http, $"/api/v1/snapshot?after={page1.NextKey}&limit=1", retailStatusKey);
        var item2 = Assert.Single(page2.Items);
        Assert.Equal("sid-snap-2", item2.RevokedSid);
        Assert.Null(page2.NextKey);

        Assert.Equal(HttpStatusCode.OK, (await SendAdminAsync(
            http, HttpMethod.Post, "/internal/platform/events/replay", adminKey,
            new ReplayEventsRequest("retail", 1))).StatusCode);
        Assert.Equal(2, await worker.Processor.ProcessBatchAsync(default));
        Assert.Equal(2, worker.Retail.Envelopes.Count);

        await ExerciseCliReplayAndControlsAsync(db.HostRuntimeConnectionString);
    }

    [Fact]
    public async Task AccountDisableEnableCloseAndTombstoneCleanup_EnforceLifecycleInvariants()
    {
        var clock = new Stage6SessionsEventsLogoutIntegrationTests.MutableTimeProvider(DateTimeOffset.UtcNow.AddMinutes(5));
        var (db, host, workerSecrets, adminKey) = await CreateAdminStackAsync();
        await using var hostLease = host;
        using var http = host.CreateClient();
        var creds = host.Services.GetRequiredService<IServiceCredentialProvider>();
        var retailStatusKey = (await creds.GetCredentialAsync(ServiceCredentialPurpose.StatusQuery, "retail", default)).Value;

        var actorId = Guid.Parse("20000000-0000-0000-0000-000000000001");
        await Stage6StatusAndSignalsIntegrationTests.SeedSessionAndBindingAsync(
            db.DeployerConnectionString, new(actorId, "sid-life-1", "retail-web-local", "retail", 1));

        Assert.Equal(HttpStatusCode.OK, (await SendAdminAsync(
            http, HttpMethod.Post, $"/internal/platform/accounts/{actorId:D}/disable", adminKey,
            new AccountTransitionRequest("Fraud investigation"))).StatusCode);

        var statusBody = JsonSerializer.Serialize(
            new StatusRequest([new Binding(actorId.ToString("D"), "sid-life-1")]),
            ContractJson.Default.StatusRequest);
        var disabledStatus = JsonSerializer.Deserialize(
            await (await Stage6StatusAndSignalsIntegrationTests.PostJsonAsync(http, "/api/v1/status", statusBody, retailStatusKey))
                .Content.ReadAsStringAsync(),
            ContractJson.Default.StatusResponse)!;
        Assert.False(disabledStatus.Items[0].Active);

        Assert.Equal(HttpStatusCode.OK, (await SendAdminAsync(
            http, HttpMethod.Post, $"/internal/platform/accounts/{actorId:D}/enable", adminKey,
            new AccountTransitionRequest("Cleared"))).StatusCode);
        var afterEnableStatus = JsonSerializer.Deserialize(
            await (await Stage6StatusAndSignalsIntegrationTests.PostJsonAsync(http, "/api/v1/status", statusBody, retailStatusKey))
                .Content.ReadAsStringAsync(),
            ContractJson.Default.StatusResponse)!;
        Assert.False(afterEnableStatus.Items[0].Active);

        Assert.Equal(HttpStatusCode.OK, (await SendAdminAsync(
            http, HttpMethod.Post, $"/internal/platform/accounts/{actorId:D}/deletion-review", adminKey,
            new DeletionReviewRequest("case-900"))).StatusCode);
        Assert.Equal(HttpStatusCode.Conflict, (await SendAdminAsync(
            http, HttpMethod.Post, $"/internal/platform/accounts/{actorId:D}/close", adminKey,
            new AccountTransitionRequest("Approved closure"))).StatusCode);

        await using var worker = await Stage6SessionsEventsLogoutIntegrationTests.CreateWorkerPipelineAsync(
            db, http, workerSecrets, clock);
        clock.Advance(TimeSpan.FromDays(36));
        Assert.Equal(0, (await worker.Processor.CleanupExpiredAsync(default)).DeletedTombstones);

        clock.Advance(TimeSpan.FromDays(2));
        Assert.True((await worker.Processor.CleanupExpiredAsync(default)).DeletedTombstones >= 1);
    }

    [Fact]
    public async Task EventKeyNormalRotation_PromoteRetireListAndAdminValidation_CoverAllPaths()
    {
        var (db, host, workerSecrets, adminKey) = await CreateAdminStackAsync();
        await using var hostLease = host;
        using var http = host.CreateClient();

        Assert.Equal(HttpStatusCode.OK, (await SendAdminAsync(
            http, HttpMethod.Get, "/internal/platform/event-keys", adminKey)).StatusCode);

        var jwk2 = await ProvisionReplacementEventKeyAsync(workerSecrets, "ekid-rot-2026-02");
        Assert.Equal(HttpStatusCode.OK, (await SendAdminAsync(
            http, HttpMethod.Post, "/internal/platform/event-keys/ekid-rot-2026-02/register-next", adminKey,
            new RegisterEventKeyRequest(jwk2))).StatusCode);
        Assert.Equal(HttpStatusCode.Conflict, (await SendAdminAsync(
            http, HttpMethod.Post, "/internal/platform/event-keys/ekid-rot-2026-02/register-next", adminKey,
            new RegisterEventKeyRequest(jwk2))).StatusCode);

        Assert.Equal(HttpStatusCode.Conflict, (await SendAdminAsync(
            http, HttpMethod.Post, "/internal/platform/event-keys/ekid-rot-2026-02/promote", adminKey)).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await SendAdminAsync(
            http, HttpMethod.Post, "/internal/platform/event-keys/ekid-rot-2026-02/promote?force=true", adminKey)).StatusCode);
        Assert.Equal(HttpStatusCode.Conflict, (await SendAdminAsync(
            http, HttpMethod.Post, "/internal/platform/event-keys/ekid-local-2026-01/retire", adminKey)).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await SendAdminAsync(
            http, HttpMethod.Post, "/internal/platform/event-keys/ekid-local-2026-01/retire?force=true", adminKey)).StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, (await SendAdminAsync(
            http, HttpMethod.Post, "/internal/platform/event-keys/missing-kid/deny", adminKey,
            new DenyKeyRequest(null))).StatusCode);

        Assert.Equal(HttpStatusCode.OK, (await SendAdminAsync(
            http, HttpMethod.Get, "/internal/platform/delivery-controls", adminKey)).StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, (await SendAdminAsync(
            http, HttpMethod.Put, "/internal/platform/delivery-controls/bad_scope/retail", adminKey,
            new UpdateDeliveryControlRequest(false, "invalid"))).StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, (await SendAdminAsync(
            http, HttpMethod.Post, "/internal/platform/events/replay", adminKey,
            new ReplayEventsRequest("retail", 0))).StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, (await SendAdminAsync(
            http, HttpMethod.Post, "/internal/platform/events/replay", adminKey,
            new ReplayEventsRequest("retail", 10, 5))).StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, (await SendAdminAsync(
            http, HttpMethod.Post, "/internal/platform/events/replay", adminKey,
            new ReplayEventsRequest("retail", 1, 10))).StatusCode);

        var missingActor = Guid.NewGuid();
        Assert.Equal(HttpStatusCode.Conflict, (await SendAdminAsync(
            http, HttpMethod.Post, $"/internal/platform/accounts/{missingActor:D}/disable", adminKey,
            new AccountTransitionRequest("missing"))).StatusCode);
        Assert.Equal(HttpStatusCode.Conflict, (await SendAdminAsync(
            http, HttpMethod.Post, $"/internal/platform/accounts/{missingActor:D}/enable", adminKey,
            new AccountTransitionRequest("missing"))).StatusCode);
        Assert.Equal(HttpStatusCode.Conflict, (await SendAdminAsync(
            http, HttpMethod.Post, $"/internal/platform/accounts/{missingActor:D}/close", adminKey,
            new AccountTransitionRequest("missing"))).StatusCode);
        Assert.NotNull(db.HostRuntimeConnectionString);
    }

    private async Task<(ProvisionedDatabase Db, IdentityHostFactory Host, string WorkerSecrets, string AdminKey)> CreateAdminStackAsync()
    {
        var hostSecrets = Path.Combine(_tempDir, $"h-{Guid.NewGuid():N}.json");
        var workerSecrets = Path.Combine(_tempDir, $"w-{Guid.NewGuid():N}.json");
        var db = await fixture.CreateMigratedDatabaseAsync(
            seedFixtures: true, hostSecretsPath: hostSecrets, workerSecretsPath: workerSecrets);
        var host = new IdentityHostFactory(
            db.HostRuntimeConnectionString, hostSecrets, db.LatestMigrationId, new QueryCountInterceptor());
        var creds = host.Services.GetRequiredService<IServiceCredentialProvider>();
        var adminKey = (await creds.GetCredentialAsync(ServiceCredentialPurpose.PlatformAdmin, "host", default)).Value;
        return (db, host, workerSecrets, adminKey);
    }

    private static async Task<string> ProvisionReplacementEventKeyAsync(string workerSecretsPath, string keyId)
    {
        var (der, jwk) = SecretStoreKeyMaterialProvider.GenerateEventSigningKeyPair(keyId);
        var store = new LocalFileSecretStore(Options.Create(new SecretStoreOptions
        {
            Provider = "LocalFile",
            LocalStorePath = workerSecretsPath,
        }));
        await store.SetSecretAsync($"{SecretStoreKeyMaterialProvider.EventSigningKeyPrefix}{keyId}", der, default);
        return jwk;
    }

    private static async Task AssertDeniedEventKeyImmutableAsync(string cs, string keyId)
    {
        await using var conn = new NpgsqlConnection(cs);
        await conn.OpenAsync();
        var ex = await Assert.ThrowsAsync<PostgresException>(async () =>
        {
            await using var cmd = new NpgsqlCommand(
                "UPDATE public.identity_event_key_references SET state='Current' WHERE key_id=@id", conn);
            cmd.Parameters.AddWithValue("id", keyId);
            await cmd.ExecuteNonQueryAsync();
        });
        Assert.Equal("23514", ex.SqlState);
    }

    private static async Task SeedAndSignOutTwoSessionsAsync(string cs, IdentityHostFactory host, Guid actorId)
    {
        await Stage6StatusAndSignalsIntegrationTests.SeedSessionAndBindingAsync(
            cs, new(actorId, "sid-snap-1", "retail-web-local", "retail", 1));
        await Stage6StatusAndSignalsIntegrationTests.SeedSessionAndBindingAsync(
            cs, new(actorId, "sid-snap-2", "retail-web-local", "retail", 1));
        using var scope = host.Services.CreateScope();
        var sessions = scope.ServiceProvider.GetRequiredService<ISessionService>();
        Assert.False((await sessions.SignOutSessionAsync(actorId, "sid-snap-1", "sign_out_here", default)).IsError);
        Assert.False((await sessions.SignOutSessionAsync(actorId, "sid-snap-2", "sign_out_other_device", default)).IsError);
    }

    private static async Task ExerciseCliReplayAndControlsAsync(string hostCs)
    {
        Environment.SetEnvironmentVariable("IDENTITY_MIGRATIONS_CONNECTION", hostCs);
        try
        {
            Assert.Equal(0, await Migrations.Program.Main(["replay-events", "--product", "retail", "--from-position", "1"]));
            Assert.Equal(0, await Migrations.Program.Main([
                "set-delivery-control", "client_logout", "retail-web-local", "false", "--reason", "CLI drill",
            ]));
        }
        finally
        {
            Environment.SetEnvironmentVariable("IDENTITY_MIGRATIONS_CONNECTION", null);
        }
    }

    private static async Task<HttpResponseMessage> SendAdminAsync(
        HttpClient client,
        HttpMethod method,
        string path,
        string adminKey,
        object? body = null)
    {
        using var req = new HttpRequestMessage(method, path);
        req.Headers.Add(InternalServiceAuthenticationHandler.KeyHeaderName, adminKey);
        req.Headers.Add(InternalServiceAuthenticationHandler.ScopeHeaderName, InternalServiceAuthenticationHandler.PlatformAdminScope);
        if (body is not null)
        {
            req.Content = new StringContent(JsonSerializer.Serialize(body), Encoding.UTF8, "application/json");
        }

        return await client.SendAsync(req);
    }

    private static async Task<Snapshot> GetSnapshotAsync(HttpClient client, string path, string token)
    {
        using var req = new HttpRequestMessage(HttpMethod.Get, path);
        req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        var resp = await client.SendAsync(req);
        Assert.Equal(HttpStatusCode.OK, resp.StatusCode);
        return JsonSerializer.Deserialize(await resp.Content.ReadAsStringAsync(), ContractJson.Default.Snapshot)!;
    }
}
