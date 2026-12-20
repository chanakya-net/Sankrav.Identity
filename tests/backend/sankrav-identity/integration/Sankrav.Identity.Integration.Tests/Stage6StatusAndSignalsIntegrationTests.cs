using System.Net;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.Hosting;
using Microsoft.Extensions.DependencyInjection;
using Npgsql;
using Sankrav.Identity.Application.Common.Interfaces;
using Sankrav.Identity.Application.Events;
using Sankrav.Identity.Application.Portal;
using Sankrav.Identity.Contracts;
using Sankrav.Identity.Domain.Enums;
namespace Sankrav.Identity.Integration.Tests;

[Collection(PostgresIntegrationGroup.Name)]
public sealed class Stage6StatusAndSignalsIntegrationTests(SharedPostgresFixture fixture) : IDisposable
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
    public async Task StatusApi_EnforcesPerProductAuthCrossClientDenialUniformInactiveAndBatchLimits()
    {
        var secretsPath = Path.Combine(_tempDir, $"st-{Guid.NewGuid():N}.json");
        var db = await fixture.CreateMigratedDatabaseAsync(seedFixtures: true, hostSecretsPath: secretsPath);
        await using var host = new IdentityHostFactory(
            db.HostRuntimeConnectionString, secretsPath, db.LatestMigrationId, new QueryCountInterceptor());
        using var client = host.CreateClient();

        var creds = host.Services.GetRequiredService<IServiceCredentialProvider>();
        var retailStatusKey = (await creds.GetCredentialAsync(ServiceCredentialPurpose.StatusQuery, "retail", default)).Value;
        var garageStatusKey = (await creds.GetCredentialAsync(ServiceCredentialPurpose.StatusQuery, "garage", default)).Value;
        var retailSignalKey = (await creds.GetCredentialAsync(ServiceCredentialPurpose.ProductSignal, "retail", default)).Value;

        var actorId = Guid.Parse("20000000-0000-0000-0000-000000000001");
        await SeedSessionAndBindingAsync(
            db.DeployerConnectionString, new SessionSeed(actorId, "sid-retail-1", "retail-web-local", "retail", 1));
        await SeedSessionAndBindingAsync(
            db.DeployerConnectionString, new SessionSeed(actorId, "sid-garage-1", "garage-web-local", "garage", 1));
        await SeedSessionAndBindingAsync(
            db.DeployerConnectionString, new SessionSeed(actorId, "sid-revoked-1", "retail-web-local", "retail", 1, Revoked: true));

        // Wrong purpose credential (ProductSignal on /api/v1/status) and invalid credential are rejected with invalid_client.
        var reqBody = JsonSerializer.Serialize(
            new StatusRequest([new Binding(actorId.ToString("D"), "sid-retail-1")]),
            ContractJson.Default.StatusRequest);
        var wrongPurpose = await PostJsonAsync(client, "/api/v1/status", reqBody, retailSignalKey);
        Assert.Equal(HttpStatusCode.Unauthorized, wrongPurpose.StatusCode);
        var problem = JsonSerializer.Deserialize(await wrongPurpose.Content.ReadAsStringAsync(), ContractJson.Default.Problem)!;
        Assert.Equal("invalid_client", problem.Code);

        var unknownCred = await PostJsonAsync(client, "/api/v1/status", reqBody, "invalid-secret-xyz");
        Assert.Equal(HttpStatusCode.Unauthorized, unknownCred.StatusCode);

        // Retail sees its own active session, while foreign (garage), revoked, and unknown are IDENTICAL {active:false}.
        var batchReq = new StatusRequest(
        [
            new Binding(actorId.ToString("D"), "sid-retail-1"),
            new Binding(actorId.ToString("D"), "sid-garage-1"),
            new Binding(actorId.ToString("D"), "sid-revoked-1"),
            new Binding(actorId.ToString("D"), "sid-does-not-exist"),
            new Binding("not-a-guid-sub", "sid-retail-1"),
        ]);
        var retailResp = await PostJsonAsync(
            client, "/api/v1/status", JsonSerializer.Serialize(batchReq, ContractJson.Default.StatusRequest), retailStatusKey);
        Assert.Equal(HttpStatusCode.OK, retailResp.StatusCode);
        Assert.True(retailResp.Headers.Contains("X-Identity-Evaluated-At"));

        var rawJson = await retailResp.Content.ReadAsStringAsync();
        using var doc = JsonDocument.Parse(rawJson);
        var items = doc.RootElement.GetProperty("items");
        Assert.Equal(5, items.GetArrayLength());
        Assert.True(items[0].GetProperty("active").GetBoolean());
        Assert.Equal(1L, items[0].GetProperty("revision").GetInt64());
        Assert.True(items[0].GetProperty("expiresAt").GetInt64() > 0);
        Assert.Equal(0L, items[0].GetProperty("contactVersion").GetInt64());

        // Cross-client (garage), revoked, unknown, and non-guid all serialize to the exact same JSON object.
        for (var i = 1; i < 5; i++)
        {
            Assert.Equal("{\"active\":false}", items[i].GetRawText());
        }

        // Garage sees sid-garage-1 active and sid-retail-1 inactive.
        var garageResp = await PostJsonAsync(
            client, "/api/v1/status", JsonSerializer.Serialize(batchReq, ContractJson.Default.StatusRequest), garageStatusKey);
        var garageParsed = JsonSerializer.Deserialize(await garageResp.Content.ReadAsStringAsync(), ContractJson.Default.StatusResponse)!;
        Assert.False(garageParsed.Items[0].Active);
        Assert.True(garageParsed.Items[1].Active);

        // Batch over limit (201) -> 400 over_limit.
        var overLimit = new StatusRequest(Enumerable.Range(0, Profile.StatusLimit + 1)
            .Select(i => new Binding(actorId.ToString("D"), $"sid-{i}")).ToArray());
        var overResp = await PostJsonAsync(
            client, "/api/v1/status", JsonSerializer.Serialize(overLimit, ContractJson.Default.StatusRequest), retailStatusKey);
        Assert.Equal(HttpStatusCode.BadRequest, overResp.StatusCode);
        var overProblem = JsonSerializer.Deserialize(
            await overResp.Content.ReadAsStringAsync(), ContractJson.Default.Problem)!;
        Assert.Equal("over_limit", overProblem.Code);
    }

    [Fact]
    public async Task StatusApi_ShedsOverloadWithRetryableUnavailableNeverFalseActive()
    {
        var secretsPath = Path.Combine(_tempDir, $"shed-{Guid.NewGuid():N}.json");
        var db = await fixture.CreateMigratedDatabaseAsync(seedFixtures: true, hostSecretsPath: secretsPath);
        await using var root = new IdentityHostFactory(
            db.HostRuntimeConnectionString, secretsPath, db.LatestMigrationId, new QueryCountInterceptor());
        using var app = CreateSheddingHost(root);
        using var client = app.CreateClient();
        var creds = app.Services.GetRequiredService<IServiceCredentialProvider>();
        var retailStatusKey = (await creds.GetCredentialAsync(ServiceCredentialPurpose.StatusQuery, "retail", default)).Value;
        var body = JsonSerializer.Serialize(
            new StatusRequest([new Binding("20000000-0000-0000-0000-000000000001", "sid-1")]),
            ContractJson.Default.StatusRequest);

        var tasks = Enumerable.Range(0, 6)
            .Select(_ => PostJsonAsync(client, "/api/v1/status", body, retailStatusKey))
            .ToArray();
        var responses = await Task.WhenAll(tasks);

        var shed = responses.FirstOrDefault(r => r.StatusCode == HttpStatusCode.ServiceUnavailable);
        Assert.NotNull(shed);
        Assert.Equal("1", shed.Headers.RetryAfter?.Delta?.TotalSeconds.ToString(System.Globalization.CultureInfo.InvariantCulture));
        var problem = JsonSerializer.Deserialize(await shed.Content.ReadAsStringAsync(), ContractJson.Default.Problem)!;
        Assert.Equal("unavailable", problem.Code);
    }

    private static Microsoft.AspNetCore.Mvc.Testing.WebApplicationFactory<Host.Program> CreateSheddingHost(
        IdentityHostFactory root) =>
        root.WithWebHostBuilder(b =>
        {
            b.UseSetting("SessionsEvents:StatusMaxConcurrency", "1");
            b.UseSetting("SessionsEvents:StatusQueueLimit", "0");
            b.ConfigureServices(s => s.AddScoped<IStatusQueryService>(_ => new SlowStatusStub()));
        });

    [Fact]
    public async Task SignalsApi_HandlesMonotonicProtectionIdempotencyConflictsDisconnectAndCrossProductIsolation()
    {
        var secretsPath = Path.Combine(_tempDir, $"sig-{Guid.NewGuid():N}.json");
        var db = await fixture.CreateMigratedDatabaseAsync(seedFixtures: true, hostSecretsPath: secretsPath);
        await using var host = new IdentityHostFactory(
            db.HostRuntimeConnectionString, secretsPath, db.LatestMigrationId, new QueryCountInterceptor());
        using var client = host.CreateClient();

        var creds = host.Services.GetRequiredService<IServiceCredentialProvider>();
        var retailSigKey = (await creds.GetCredentialAsync(ServiceCredentialPurpose.ProductSignal, "retail", default)).Value;
        var garageSigKey = (await creds.GetCredentialAsync(ServiceCredentialPurpose.ProductSignal, "garage", default)).Value;
        var retailStatusKey = (await creds.GetCredentialAsync(ServiceCredentialPurpose.StatusQuery, "retail", default)).Value;
        var garageStatusKey = (await creds.GetCredentialAsync(ServiceCredentialPurpose.StatusQuery, "garage", default)).Value;
        var actorId = Guid.Parse("20000000-0000-0000-0000-000000000001");
        var sub = actorId.ToString("D");
        Assert.Equal(HttpStatusCode.Unauthorized,
            (await PostSignalAsync(client, new Signal("sig-wrong", sub, SignalTypes.LinkEstablished), retailStatusKey)).StatusCode);
        var unlinkedResp = await PostSignalAsync(
            client, new Signal("sig-prot-unlinked", sub, SignalTypes.ProtectedBusinessHistoryEstablished), retailSigKey);
        Assert.Equal(HttpStatusCode.Forbidden, unlinkedResp.StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden,
            (await PostSignalAsync(client, new Signal("sig-link-unbound", sub, SignalTypes.LinkEstablished), retailSigKey)).StatusCode);

        await SeedSessionAndBindingAsync(
            db.DeployerConnectionString, new SessionSeed(actorId, "sid-sig-r", "retail-web-local", "retail", 1));
        await SeedSessionAndBindingAsync(
            db.DeployerConnectionString, new SessionSeed(actorId, "sid-sig-g", "garage-web-local", "garage", 1));

        var linkRetail = await PostSignalAsync(client, new Signal("sig-link-r", sub, SignalTypes.LinkEstablished), retailSigKey);
        Assert.Equal(HttpStatusCode.OK, linkRetail.StatusCode);
        Assert.True(JsonSerializer.Deserialize(await linkRetail.Content.ReadAsStringAsync(), ContractJson.Default.Receipt)!.Committed);
        Assert.Equal(HttpStatusCode.OK,
            (await PostSignalAsync(client, new Signal("sig-link-g", sub, SignalTypes.LinkEstablished), garageSigKey)).StatusCode);

        var protectSignal = new Signal("sig-prot-1", sub, SignalTypes.ProtectedBusinessHistoryEstablished);
        var receipt1 = await ReadReceiptAsync(await PostSignalAsync(client, protectSignal, retailSigKey));
        var receiptRetry = await ReadReceiptAsync(await PostSignalAsync(client, protectSignal, retailSigKey));
        Assert.Equal("sig-prot-1", receipt1.Id);
        Assert.True(receipt1.Committed);
        Assert.Equal(receipt1, receiptRetry);

        Assert.Equal(HttpStatusCode.Conflict,
            (await PostSignalAsync(client, new Signal("sig-prot-1", sub, SignalTypes.ApplicationDisconnect), retailSigKey)).StatusCode);
        await VerifyReviewResponsesAsync(db.DeployerConnectionString, client, actorId, retailSigKey, garageSigKey);

        await SeedSessionAndBindingAsync(
            db.DeployerConnectionString, new SessionSeed(actorId, "sid-shared-disc", "retail-web-local", "retail", 1));
        await SeedSessionAndBindingAsync(
            db.DeployerConnectionString, new SessionSeed(actorId, "sid-shared-disc", "garage-web-local", "garage", 1));

        Assert.Equal(HttpStatusCode.OK,
            (await PostSignalAsync(client, new Signal("sig-disc-r", sub, SignalTypes.ApplicationDisconnect), retailSigKey)).StatusCode);

        var statusReq = JsonSerializer.Serialize(
            new StatusRequest([new Binding(sub, "sid-shared-disc")]), ContractJson.Default.StatusRequest);
        var retailAfter = JsonSerializer.Deserialize(
            await (await PostJsonAsync(client, "/api/v1/status", statusReq, retailStatusKey)).Content.ReadAsStringAsync(),
            ContractJson.Default.StatusResponse)!;
        var garageAfter = JsonSerializer.Deserialize(
            await (await PostJsonAsync(client, "/api/v1/status", statusReq, garageStatusKey)).Content.ReadAsStringAsync(),
            ContractJson.Default.StatusResponse)!;
        Assert.False(retailAfter.Items[0].Active);
        Assert.True(garageAfter.Items[0].Active);

        await AssertProtectionCannotBeClearedAsync(db.DeployerConnectionString, actorId);
    }

    private static async Task VerifyReviewResponsesAsync(
        string owner, HttpClient client, Guid actorId, string retailSigKey, string garageSigKey)
    {
        var sub = actorId.ToString("D");
        var caseId = Guid.NewGuid();
        var reviewSignal = new Signal("sig-rev-1", sub, SignalTypes.ReviewStatus, caseId.ToString("D").ToUpperInvariant(), "Ready");
        Assert.Equal(HttpStatusCode.Forbidden, (await PostSignalAsync(client, reviewSignal, retailSigKey)).StatusCode);
        await SeedReviewCaseAsync(owner, actorId, caseId);
        var waiting = reviewSignal with { Id = "sig-wait", Status = "Pending" };
        Assert.Equal(HttpStatusCode.OK, (await PostSignalAsync(client, waiting, retailSigKey)).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await PostSignalAsync(client, reviewSignal, garageSigKey)).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await PostSignalAsync(client, reviewSignal, retailSigKey)).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await PostSignalAsync(client, reviewSignal, retailSigKey)).StatusCode);
        var hold = new ProductReviewResponse("sig-rev-2", sub, caseId.ToString("D"), "Blocked", 2);
        Assert.Equal(HttpStatusCode.OK, (await PostReviewAsync(client, hold, retailSigKey)).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await PostReviewAsync(client, hold, retailSigKey)).StatusCode);
        Assert.Equal(HttpStatusCode.Conflict,
            (await PostReviewAsync(client, hold with { Id = "sig-rev-3", Status = "Ready", Revision = 1 }, retailSigKey)).StatusCode);
        Assert.Equal(HttpStatusCode.Conflict,
            (await PostSignalAsync(client, reviewSignal with { Id = "legacy-ready" }, retailSigKey)).StatusCode);
        Assert.Equal(HttpStatusCode.Conflict,
            (await PostReviewAsync(client, hold with { Status = "Ready" }, retailSigKey)).StatusCode);
        Assert.Equal(HttpStatusCode.OK,
            (await PostReviewAsync(client, hold with { Id = "sig-rev-4", Status = "Ready", Revision = 3 }, retailSigKey)).StatusCode);
    }

    private static async Task SeedReviewCaseAsync(string cs, Guid actor, Guid id)
    {
        await using var connection = new NpgsqlConnection(cs);
        await connection.OpenAsync();
        await using var cmd = connection.CreateCommand();
        cmd.CommandText = """
            WITH created AS (
                INSERT INTO identity_cases(id,actor,kind,state,security_revision,created_at,updated_at)
                VALUES ($1,$2,'closure','pending',1,now(),now()) RETURNING id
            )
            INSERT INTO identity_case_dependencies(case_id,product,status) SELECT id,'retail','Pending' FROM created

            """;
        cmd.Parameters.AddWithValue(id);
        cmd.Parameters.AddWithValue(actor);
        await cmd.ExecuteNonQueryAsync();
    }

    private static async Task AssertProtectionCannotBeClearedAsync(string cs, Guid actorId)
    {
        await using var conn = new NpgsqlConnection(cs);
        await conn.OpenAsync();
        await using (var check = new NpgsqlCommand(
            "SELECT protected_history FROM public.identity_product_links WHERE product='retail' AND actor=@a", conn))
        {
            check.Parameters.AddWithValue("a", actorId);
            Assert.True((bool)(await check.ExecuteScalarAsync())!);
        }

        var ex = await Assert.ThrowsAsync<PostgresException>(async () =>
        {
            await using var clear = new NpgsqlCommand(
                "UPDATE public.identity_product_links SET protected_history = false WHERE product='retail' AND actor=@a", conn);
            clear.Parameters.AddWithValue("a", actorId);
            await clear.ExecuteNonQueryAsync();
        });
        Assert.Equal("23514", ex.SqlState);
    }

    private static async Task<Receipt> ReadReceiptAsync(HttpResponseMessage resp)
    {
        Assert.Equal(HttpStatusCode.OK, resp.StatusCode);
        return JsonSerializer.Deserialize(await resp.Content.ReadAsStringAsync(), ContractJson.Default.Receipt)!;
    }

    [Fact]
    public async Task BackendSessionTerminate_ScopesToCallerBindingAndEmitsOnlyToOtherBoundProducts()
    {
        var secretsPath = Path.Combine(_tempDir, $"term-{Guid.NewGuid():N}.json");
        var db = await fixture.CreateMigratedDatabaseAsync(seedFixtures: true, hostSecretsPath: secretsPath);
        await using var host = new IdentityHostFactory(
            db.HostRuntimeConnectionString, secretsPath, db.LatestMigrationId, new QueryCountInterceptor());
        using var client = host.CreateClient();

        var creds = host.Services.GetRequiredService<IServiceCredentialProvider>();
        var retailKey = (await creds.GetCredentialAsync(ServiceCredentialPurpose.StatusQuery, "retail", default)).Value;
        var garageKey = (await creds.GetCredentialAsync(ServiceCredentialPurpose.StatusQuery, "garage", default)).Value;
        var stubKey = (await creds.GetCredentialAsync(ServiceCredentialPurpose.StatusQuery, "stub", default)).Value;

        var actorId = Guid.Parse("20000000-0000-0000-0000-000000000001");
        await SeedSessionAndBindingAsync(
            db.DeployerConnectionString, new SessionSeed(actorId, "sid-native-1", "retail-android-local", "retail", 1));
        await SeedSessionAndBindingAsync(
            db.DeployerConnectionString, new SessionSeed(actorId, "sid-native-1", "garage-web-local", "garage", 1));

        var body = JsonSerializer.Serialize(new Binding(actorId.ToString("D"), "sid-native-1"), ContractJson.Default.Binding);

        // Cross-product: stub is NOT bound to sid-native-1 -> forbidden.
        var foreignAttempt = await PostJsonAsync(client, "/api/v1/sessions/terminate", body, stubKey);
        Assert.Equal(HttpStatusCode.Forbidden, foreignAttempt.StatusCode);

        // Retail IS bound -> succeeds, revokes central session, writes tombstone, emits SessionRevoked ONLY to garage.
        var retailAttempt = await PostJsonAsync(client, "/api/v1/sessions/terminate", body, retailKey);
        Assert.Equal(HttpStatusCode.OK, retailAttempt.StatusCode);
        var receipt = JsonSerializer.Deserialize(await retailAttempt.Content.ReadAsStringAsync(), ContractJson.Default.Receipt)!;
        Assert.True(receipt.Committed);

        // Both products now see the session inactive via Status API.
        var statusBody = JsonSerializer.Serialize(
            new StatusRequest([new Binding(actorId.ToString("D"), "sid-native-1")]),
            ContractJson.Default.StatusRequest);
        var garageStatus = JsonSerializer.Deserialize(
            await (await PostJsonAsync(client, "/api/v1/status", statusBody, garageKey)).Content.ReadAsStringAsync(),
            ContractJson.Default.StatusResponse)!;
        Assert.False(garageStatus.Items[0].Active);

        // Verify outbox contains pending SessionRevoked for garage ONLY (no echo loop to retail) and a
        // pre-settled origin_excluded cursor row for retail so snapshots always use real persisted positions.
        await using var conn = new NpgsqlConnection(db.DeployerConnectionString);
        await conn.OpenAsync();
        await using (var cmd = new NpgsqlCommand(
            "SELECT product, event_type, origin_product, logout_scope, logout_sid, status, last_error_code, stream_position " +
            "FROM public.identity_event_outbox WHERE actor=@a ORDER BY product", conn))
        {
            cmd.Parameters.AddWithValue("a", actorId);
            await using var reader = await cmd.ExecuteReaderAsync();
            Assert.True(await reader.ReadAsync());
            Assert.Equal("garage", reader.GetString(0));
            Assert.Equal("SessionRevoked", reader.GetString(1));
            Assert.Equal("retail", reader.GetString(2));
            Assert.Equal("session", reader.GetString(3));
            Assert.Equal("sid-native-1", reader.GetString(4));
            Assert.Equal("pending", reader.GetString(5));
            Assert.True(reader.GetInt64(7) >= 1);

            Assert.True(await reader.ReadAsync());
            Assert.Equal("retail", reader.GetString(0));
            Assert.Equal("SessionRevoked", reader.GetString(1));
            Assert.Equal("retail", reader.GetString(2));
            Assert.True(reader.IsDBNull(3));
            Assert.Equal("delivered", reader.GetString(5));
            Assert.Equal("origin_excluded", reader.GetString(6));
            Assert.True(reader.GetInt64(7) >= 1);
            Assert.False(await reader.ReadAsync());
        }

        await using (var tomb = new NpgsqlCommand(
            "SELECT count(*) FROM public.identity_session_tombstones WHERE session_id='sid-native-1'", conn))
        {
            Assert.Equal(1L, Convert.ToInt64(await tomb.ExecuteScalarAsync(), System.Globalization.CultureInfo.InvariantCulture));
        }
    }

    internal sealed record SessionSeed(
        Guid ActorId,
        string SessionId,
        string ClientId,
        string Product,
        long Revision,
        bool Revoked = false,
        string Mode = SessionModes.Remembered);

    internal static async Task SeedSessionAndBindingAsync(string connectionString, SessionSeed seed)
    {
        var now = DateTimeOffset.UtcNow;
        await using var conn = new NpgsqlConnection(connectionString);
        await conn.OpenAsync();
        const string sql = """
            INSERT INTO public.identity_provider_sessions
              (session_id, actor, auth_time_utc, amr, mode, device_label, created_at_utc, last_seen_at_utc,
               idle_expires_at_utc, absolute_expires_at_utc, security_revision, revoked_at_utc, revocation_reason)
            VALUES
              (@sid, @actor, @now, ARRAY['password']::text[], @mode, 'Test device', @now, @now,
               @now + interval '14 days', @now + interval '90 days', @rev, @revoked_at, @reason)
            ON CONFLICT (session_id) DO NOTHING;

            INSERT INTO public.identity_session_client_bindings
              (session_id, client_id, product, subject, auth_time_utc, amr, security_revision,
               logout_delivery_needed, created_at_utc, last_issued_at_utc, revoked_at_utc)
            VALUES
              (@sid, @cid, @product, @actor, @now, 'password', @rev, true, @now, @now, @revoked_at)
            ON CONFLICT (session_id, client_id) DO NOTHING;
            """;
        await using var cmd = new NpgsqlCommand(sql, conn);
        cmd.Parameters.AddWithValue("sid", seed.SessionId);
        cmd.Parameters.AddWithValue("actor", seed.ActorId);
        cmd.Parameters.AddWithValue("now", now);
        cmd.Parameters.AddWithValue("mode", seed.Mode);
        cmd.Parameters.AddWithValue("rev", seed.Revision);
        cmd.Parameters.AddWithValue("revoked_at", seed.Revoked ? now : DBNull.Value);
        cmd.Parameters.AddWithValue("reason", seed.Revoked ? "test_revoked" : DBNull.Value);
        cmd.Parameters.AddWithValue("cid", seed.ClientId);
        cmd.Parameters.AddWithValue("product", seed.Product);
        await cmd.ExecuteNonQueryAsync();
    }

    internal static async Task<HttpResponseMessage> PostJsonAsync(
        HttpClient client,
        string path,
        string json,
        string bearerToken)
    {
        using var req = new HttpRequestMessage(HttpMethod.Post, path)
        {
            Content = new StringContent(json, Encoding.UTF8, "application/json"),
        };
        req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", bearerToken);
        return await client.SendAsync(req);
    }

    private static Task<HttpResponseMessage> PostReviewAsync(HttpClient client, ProductReviewResponse review, string token) =>
        PostJsonAsync(client, "/api/v2/review-responses", JsonSerializer.Serialize(review, JsonSerializerOptions.Web), token);

    private static Task<HttpResponseMessage> PostSignalAsync(HttpClient client, Signal signal, string token) =>
        PostJsonAsync(client, "/api/v1/signals", JsonSerializer.Serialize(signal, ContractJson.Default.Signal), token);

    [Fact]
    public async Task StatusSnapshotTerminateAndAuth_RejectMalformedInputsAndWrongScopes()
    {
        var secretsPath = Path.Combine(_tempDir, $"val-{Guid.NewGuid():N}.json");
        var db = await fixture.CreateMigratedDatabaseAsync(seedFixtures: true, hostSecretsPath: secretsPath);
        await using var host = new IdentityHostFactory(
            db.HostRuntimeConnectionString, secretsPath, db.LatestMigrationId, new QueryCountInterceptor());
        using var client = host.CreateClient();

        var creds = host.Services.GetRequiredService<IServiceCredentialProvider>();
        var statusKey = (await creds.GetCredentialAsync(ServiceCredentialPurpose.StatusQuery, "retail", default)).Value;
        var signalKey = (await creds.GetCredentialAsync(ServiceCredentialPurpose.ProductSignal, "retail", default)).Value;

        // Auth edge cases: missing header, non-Bearer, empty token, wrong scope.
        using (var noAuth = new HttpRequestMessage(HttpMethod.Post, "/api/v1/status")
        {
            Content = new StringContent("{\"items\":[]}", Encoding.UTF8, "application/json"),
        })
        {
            Assert.Equal(HttpStatusCode.Unauthorized, (await client.SendAsync(noAuth)).StatusCode);
        }

        using (var basic = new HttpRequestMessage(HttpMethod.Get, "/api/v1/snapshot"))
        {
            basic.Headers.Authorization = new AuthenticationHeaderValue("Basic", "dGVzdA==");
            Assert.Equal(HttpStatusCode.Unauthorized, (await client.SendAsync(basic)).StatusCode);
        }

        Assert.Equal(HttpStatusCode.Unauthorized, (await PostJsonAsync(client, "/api/v1/status", "{}", " ")).StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, (await PostJsonAsync(client, "/api/v1/status", "{\"items\":[]}", signalKey)).StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, (await PostJsonAsync(client, "/api/v1/signals", "{}", statusKey)).StatusCode);

        // Status validation errors: invalid JSON, empty batch, > 50 batch, invalid binding fields.
        Assert.Equal(HttpStatusCode.BadRequest, (await PostJsonAsync(client, "/api/v1/status", "{bad", statusKey)).StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, (await PostJsonAsync(client, "/api/v1/status", "{\"items\":[]}", statusKey)).StatusCode);
        var tooMany = Enumerable.Range(0, Profile.StatusLimit + 1)
            .Select(i => new Binding("20000000-0000-0000-0000-000000000001", $"s-{i}")).ToArray();
        var tooManyJson = JsonSerializer.Serialize(new StatusRequest(tooMany), ContractJson.Default.StatusRequest);
        Assert.Equal(HttpStatusCode.BadRequest, (await PostJsonAsync(client, "/api/v1/status", tooManyJson, statusKey)).StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, (await PostJsonAsync(
            client, "/api/v1/status", "{\"items\":[{\"sub\":\"\",\"sid\":\"s1\"}]}", statusKey)).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await PostJsonAsync(
            client, "/api/v1/status", "{\"items\":[{\"sub\":\"not-guid\",\"sid\":\"s1\"}]}", statusKey)).StatusCode);

        // Snapshot & Terminate validation errors.
        using (var badSnap1 = new HttpRequestMessage(HttpMethod.Get, "/api/v1/snapshot?after=-1&limit=10"))
        {
            badSnap1.Headers.Authorization = new AuthenticationHeaderValue("Bearer", statusKey);
            Assert.Equal(HttpStatusCode.BadRequest, (await client.SendAsync(badSnap1)).StatusCode);
        }

        using (var badSnap2 = new HttpRequestMessage(HttpMethod.Get, "/api/v1/snapshot?after=0&limit=501"))
        {
            badSnap2.Headers.Authorization = new AuthenticationHeaderValue("Bearer", statusKey);
            Assert.Equal(HttpStatusCode.BadRequest, (await client.SendAsync(badSnap2)).StatusCode);
        }

        Assert.Equal(HttpStatusCode.BadRequest, (await PostJsonAsync(client, "/api/v1/sessions/terminate", "{bad", statusKey)).StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, (await PostJsonAsync(
            client, "/api/v1/sessions/terminate", "{\"sub\":\"\",\"sid\":\"\"}", statusKey)).StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, (await PostJsonAsync(client, "/api/v1/signals", "{bad", signalKey)).StatusCode);
    }

    private sealed class SlowStatusStub : IStatusQueryService
    {
        public async Task<ErrorOr.ErrorOr<StatusBatchEvaluation>> QueryAsync(
            string product,
            IReadOnlyList<Binding> items,
            CancellationToken cancellationToken)
        {
            await Task.Delay(250, cancellationToken);
            var active = new Status(Active: true, Revision: 1, ExpiresAt: 2000000000, ContactVersion: 0);
            return new StatusBatchEvaluation([active], DateTimeOffset.UtcNow, []);
        }
    }
}
