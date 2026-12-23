using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Logging.Abstractions;
using Npgsql;
using Sankrav.Identity.Admin;
using Sankrav.Identity.Application.Publishing;
using Sankrav.Identity.Publisher;
using static Sankrav.Identity.Integration.Tests.PublisherTests;

namespace Sankrav.Identity.Integration.Tests;

/// <summary>Takes one application from review to live, as the operators, its server and Publisher would.</summary>
internal sealed class PublicationHarness(
    OperatorAdminTests.OperatorHost host, HttpClient browser, IConfiguration config, NpgsqlDataSource source)
{
    private readonly BindingChanges _changes = new();
    private readonly ReleaseQueue _queue = new(config);
    private readonly CredentialBroker _broker = new(new ProductStores(config["Publishing:Store"]!, null, null));

    private PublishingService Service => new(source, _queue, _broker,
        new PublicationChecks(config, new Network()), _changes, NullLogger<PublishingService>.Instance);

    internal async Task PublishAsync(Guid draft, bool alreadyChecked = false)
    {
        await using var db = await source.OpenConnectionAsync();
        var digest = await DigestAsync(draft);
        await DecideAsync(draft, digest, "approve", "applications.approve");
        if (alreadyChecked)
        {
            await RecordEarlierCheckAsync(draft);
        }
        await DecideAsync(draft, digest, "publish", "applications.publish");
        await ProtectRetryAsync(db);
        await RunAsync(db, "queued");
        var http = new DefaultHttpContext();
        http.Items["fingerprint"] = Certificate;
        await using var cmd = db.CreateCommand();
        cmd.CommandText = "SELECT versions::text FROM identity_bindings WHERE candidate_id=$1";
        cmd.Parameters.AddWithValue(draft);
        var versions = JsonSerializer.Deserialize<Dictionary<string, string>>((string)(await cmd.ExecuteScalarAsync())!)!;
        var wrong = new DefaultHttpContext();
        wrong.Items["fingerprint"] = OtherCertificate;
        Assert.IsType<Microsoft.AspNetCore.Http.HttpResults.NotFound>(
            await Bindings.SecretAsync(wrong, source, _broker, draft, versions.First().Key));
        await CheckProfileAsync(http, draft, versions);
        await Bindings.AcknowledgeAsync(http, source, draft, new Receipt(0, versions, null));
        await host.SqlAsync($"""
            INSERT INTO identity_reader_proofs SELECT '{draft:D}',kind,instance,now() FROM identity_registry_observations;
            UPDATE identity_application_operations SET retry_at=now() WHERE draft_id='{draft:D}';
            """);
        if (alreadyChecked)
        {
            await RecordEarlierCheckAsync(draft);
        }
        await RunAsync(db, "completed");
        await CheckLockedVersionAsync(db, draft);
        cmd.CommandText = """
            SELECT count(*) FROM identity_client_registrations r JOIN identity_registration_drafts d ON d.client_id=r.client_id
            WHERE d.id=$1
            """;
        Assert.Equal(0L, await cmd.ExecuteScalarAsync());
        await DecideAsync(draft, digest, "activate", "applications.publish");
        await ActivateWhileServerWaitsAsync(db, draft, versions);
        await CheckActivationAsync(db, draft, versions);
        await CheckTestOpensApplicationAsync(db, draft);
    }

    // The state left by a separate check that finished before checks became part of publishing.
    private Task RecordEarlierCheckAsync(Guid draft) => host.SqlAsync($"""
        INSERT INTO identity_registration_verifications(draft_id,candidate_digest,verified_at,verified_by,evidence_ref)
          SELECT id,digest,now()-interval '1 minute','identity_publisher',digest FROM identity_registration_drafts WHERE id='{draft:D}'
          ON CONFLICT DO NOTHING;
        UPDATE identity_registration_drafts SET state='verified',evidence_expires=now()+interval '1 hour' WHERE id='{draft:D}';
        """);

    private static async Task CheckLockedVersionAsync(NpgsqlConnection db, Guid draft)
    {
        await using var cmd = new NpgsqlCommand("""
            SELECT d.state||'|'||(d.evidence_expires>now())::text||'|'||(v.candidate_digest=s.digest)::text
            FROM identity_registration_drafts d JOIN identity_registration_verifications v ON v.draft_id=d.id
            JOIN identity_publication_stage s ON s.draft_id=d.id WHERE d.id=$1
            """, db);
        cmd.Parameters.AddWithValue(draft);
        Assert.Equal("published|true|true", await cmd.ExecuteScalarAsync());
    }

    private async Task CheckActivationAsync(NpgsqlConnection db, Guid draft, Dictionary<string, string> versions)
    {
        var http = new DefaultHttpContext();
        http.Items["fingerprint"] = Certificate;
        await using var cmd = db.CreateCommand();
        cmd.Parameters.AddWithValue(draft);
        cmd.CommandText = "SELECT generation FROM identity_bindings WHERE candidate_id=$1 AND active";
        var generation = (long)(await cmd.ExecuteScalarAsync())!;
        var active = await Bindings.GetAsync(http, source, _changes);
        var result = Assert.IsType<Microsoft.AspNetCore.Http.HttpResults.Ok<List<Profile>>>(active);
        foreach (var profile in result.Value!.Where(p => p.Active && p.CandidateId != draft))
        {
            Assert.EndsWith("/new-events", profile.EventEndpoint, StringComparison.Ordinal);
            Assert.Equal(generation, profile.Generation);
            await Bindings.AcknowledgeAsync(http, source, draft, new Receipt(generation, versions, null));
            await host.SqlAsync("UPDATE identity_registry_observations SET generation=generation+1,observed_at=now()");
            await Service.ObserveAsync(db, Token);
            cmd.CommandText = "SELECT failure FROM identity_registration_drafts WHERE id=$1";
            Assert.Equal("Waiting for the product server.", await cmd.ExecuteScalarAsync());
            await host.SqlAsync("UPDATE identity_registry_observations SET generation=generation-1");
            await Bindings.AcknowledgeAsync(http, source, profile.CandidateId, new Receipt(generation, profile.Versions, null));
        }
        await Bindings.AcknowledgeAsync(http, source, draft, new Receipt(generation, versions, null));
        await VerifyWaitReasonAsync(db, draft);
        await Bindings.AcknowledgeAsync(http, source, draft, new Receipt(generation, versions, true));
        await Service.ObserveAsync(db, Token);
        cmd.CommandText = "SELECT state FROM identity_registration_drafts WHERE id=$1";
        Assert.Equal("applying", await cmd.ExecuteScalarAsync());
        await host.SqlAsync("UPDATE identity_registry_observations SET generation=generation+1,observed_at=now()");
        await Service.ObserveAsync(db, Token);
        Assert.Equal("applying", await cmd.ExecuteScalarAsync());
    }

    private async Task CheckTestOpensApplicationAsync(NpgsqlConnection db, Guid draft)
    {
        await CheckFailedTestAsync(db, draft);
        await FinishTestAsync(db, draft, null);
        await using var cmd = new NpgsqlCommand("SELECT state FROM identity_registration_drafts WHERE id=$1", db);
        cmd.Parameters.AddWithValue(draft);
        Assert.Equal("live", await cmd.ExecuteScalarAsync());
        cmd.CommandText = """
            SELECT bool_or(r.admission_testing) FROM identity_client_registrations r
            JOIN identity_registration_drafts d ON d.client_id=r.client_id WHERE d.id=$1
            """;
        Assert.Equal(false, await cmd.ExecuteScalarAsync());
        using var repeated = await browser.PostAsync($"registration-drafts/{draft:D}/test-sign-in", null);
        Assert.Equal(HttpStatusCode.Conflict, repeated.StatusCode);
    }

    private async Task VerifyWaitReasonAsync(NpgsqlConnection db, Guid draft)
    {
        await host.SqlAsync("UPDATE identity_registry_observations SET generation=generation+1,observed_at=now()");
        await Service.ObserveAsync(db, Token);
        await using var cmd = new NpgsqlCommand("SELECT failure FROM identity_registration_drafts WHERE id=$1", db);
        cmd.Parameters.AddWithValue(draft);
        Assert.Equal("Waiting for the test sign-in.", await cmd.ExecuteScalarAsync());
        cmd.CommandText = "SELECT xmin::text FROM identity_registration_drafts WHERE id=$1";
        var version = await cmd.ExecuteScalarAsync();
        await Service.ObserveAsync(db, Token);
        Assert.Equal(version, await cmd.ExecuteScalarAsync());
        await host.SqlAsync("UPDATE identity_registry_observations SET generation=generation-1");
        await Service.ObserveAsync(db, Token);
        cmd.CommandText = "SELECT failure FROM identity_registration_drafts WHERE id=$1";
        Assert.Equal("Waiting for Identity Host or delivery worker.", await cmd.ExecuteScalarAsync());
    }

    private async Task ProtectRetryAsync(NpgsqlConnection db)
    {
        const string secret = "identity--code-redemption--pending";
        await host.SqlAsync($"""
            INSERT INTO identity_provisioning(name,workload,recorded_at)
            VALUES ('{secret}','product-workload',now()-interval '3 minutes') ON CONFLICT DO NOTHING;
            """);
        await Service.CleanAsync(db, Token);
        await using var cmd = new NpgsqlCommand("SELECT count(*) FROM identity_provisioning WHERE name=$1", db);
        cmd.Parameters.AddWithValue(secret);
        Assert.Equal(1L, await cmd.ExecuteScalarAsync());
    }

    private async Task ActivateWhileServerWaitsAsync(NpgsqlConnection db, Guid draft, Dictionary<string, string> versions)
    {
        var http = new DefaultHttpContext();
        http.Items["fingerprint"] = Certificate;
        await Bindings.AcknowledgeAsync(http, source, draft, new Receipt(0, versions, null));
        await Bindings.GetAsync(http, source, _changes);
        http.Request.Headers.IfNoneMatch = http.Response.Headers.ETag;
        http.Request.Headers["Prefer"] = "wait=60";
        var waiting = Bindings.GetAsync(http, source, _changes);
        await Task.Delay(200);
        Assert.False(waiting.IsCompleted);
        await RunAsync(db, "completed");
        _changes.Signal();
        var changed = await waiting.WaitAsync(TimeSpan.FromSeconds(5));
        Assert.IsType<Microsoft.AspNetCore.Http.HttpResults.Ok<List<Profile>>>(changed);
    }

    private async Task CheckProfileAsync(DefaultHttpContext http, Guid draft, Dictionary<string, string> versions)
    {
        var result = await Bindings.GetAsync(http, source, _changes);
        var profiles = Assert.IsType<Microsoft.AspNetCore.Http.HttpResults.Ok<List<Profile>>>(result).Value!;
        var profile = Assert.Single(profiles, p => p.CandidateId == draft);
        Assert.False(profile.Active);
        http.Request.Headers.IfNoneMatch = http.Response.Headers.ETag;
        var unchanged = await Bindings.GetAsync(http, source, _changes);
        Assert.Equal(304, Assert.IsType<IStatusCodeHttpResult>(unchanged, exactMatch: false).StatusCode);
        var premature = await Bindings.AcknowledgeAsync(http, source, draft, new Receipt(0, versions, null));
        Assert.Equal(409, Assert.IsType<IStatusCodeHttpResult>(premature, exactMatch: false).StatusCode);
        foreach (var (name, digest) in versions)
        {
            var value = await Bindings.SecretAsync(http, source, _broker, draft, name);
            var text = Assert.IsType<Microsoft.AspNetCore.Http.HttpResults.ContentHttpResult>(value).ResponseContent!;
            Assert.Equal(digest, CredentialBroker.Hash(text));
        }
        var stale = await Bindings.AcknowledgeAsync(http, source, draft, new Receipt(10, versions, null));
        Assert.Equal(409, Assert.IsType<IStatusCodeHttpResult>(stale, exactMatch: false).StatusCode);
    }

    private async Task FinishTestAsync(NpgsqlConnection db, Guid draft, string? failure)
    {
        var url = $"registration-drafts/{draft:D}/test-sign-in";
        using var started = await browser.PostAsync(url, null);
        started.EnsureSuccessStatusCode();
        var link = (await started.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("url").GetString()!;
        Assert.StartsWith(Issuer + "/Account/ApplicationTest?ticket=", link, StringComparison.Ordinal);
        await Service.ObserveAsync(db, Token);
        var (passed, reason) = failure is null ? ("true", "NULL") : ("false", $"'{failure}'");
        await host.SqlAsync($"""
            UPDATE identity_application_tests SET passed={passed},failure={reason},finished_at=now()
            WHERE draft_id='{draft:D}' AND finished_at IS NULL
            """);
        await Service.ObserveAsync(db, Token);
    }

    private async Task CheckFailedTestAsync(NpgsqlConnection db, Guid draft)
    {
        await using var cmd = new NpgsqlCommand("""
            SELECT d.state||'|'||d.failure||'|'||r.admission_testing::text FROM identity_registration_drafts d
            JOIN identity_client_registrations r ON r.client_id=d.client_id WHERE d.id=$1
            """, db);
        cmd.Parameters.AddWithValue(draft);
        await FinishTestAsync(db, draft, "The account did not sign in.");
        Assert.Equal("held|The account did not sign in.|true", await cmd.ExecuteScalarAsync());
    }

    internal async Task RejectRevokedPublisherAsync(Guid draft)
    {
        var digest = await DigestAsync(draft);
        await DecideAsync(draft, digest, "approve", "applications.approve");
        await RejectSeparateCheckAsync(draft, digest);
        await DecideAsync(draft, digest, "publish", "applications.publish");
        await host.SqlAsync("UPDATE admin.operator_account SET version=gen_random_uuid() WHERE name='reviewer'");
        await using var db = await source.OpenConnectionAsync();
        await RunAsync(db, "failed");
    }

    private async Task RejectSeparateCheckAsync(Guid draft, string digest)
    {
        var operation = await DecideAsync(draft, digest, "publish", "applications.publish");
        await host.SqlAsync($"UPDATE identity_application_operations SET action='verify' WHERE id='{operation:D}'");
        await using var db = await source.OpenConnectionAsync();
        await RunAsync(db, "failed");
        await using var cmd = new NpgsqlCommand("SELECT failure FROM identity_application_operations WHERE id=$1", db);
        cmd.Parameters.AddWithValue(operation);
        Assert.Contains("No new review is needed", (string)(await cmd.ExecuteScalarAsync())!, StringComparison.Ordinal);
    }

    private async Task<string> DigestAsync(Guid draft)
    {
        await using var cmd = source.CreateCommand("SELECT digest FROM identity_registration_drafts WHERE id=$1");
        cmd.Parameters.AddWithValue(draft);
        return (string)(await cmd.ExecuteScalarAsync())!;
    }

    private async Task<Guid> DecideAsync(Guid draft, string digest, string action, string grant)
    {
        var decision = new Decision(Guid.NewGuid(), digest, "Reviewed evidence");
        await RegistryAdminPolicyTests.ProveAsync(host, browser, host.Credentials() with { Name = "reviewer" }, grant,
            decision.OperationId, RegistrationDrafts.Intent(draft, action, decision));
        var url = $"registration-drafts/{draft:D}/{action}";
        (await browser.PostAsJsonAsync(url, decision)).EnsureSuccessStatusCode();
        (await browser.PostAsJsonAsync(url, decision)).EnsureSuccessStatusCode();
        return decision.OperationId;
    }

    private async Task RunAsync(NpgsqlConnection db, string expected)
    {
        var job = await _queue.ClaimAsync(db, Token);
        Assert.NotNull(job);
        if (expected != "failed")
        {
            await using var tx = await db.BeginTransactionAsync();
            var approved = await _queue.LockAndValidateAsync(db, job, Token);
            Assert.Equal("192.0.2.1|192.0.2.2", string.Join("|", approved.Target.OriginIps));
            var swapped = approved.Target with { OriginIps = ["192.0.2.2", "192.0.2.1"] };
            var checks = new PublicationChecks(config, new Network());
            await Assert.ThrowsAsync<Blocked>(() => checks.ProbeAsync(approved with { Target = swapped }, [], Token));
            await tx.CommitAsync();
        }
        await Service.RunAsync(db, job, Token);
        await using var cmd = new NpgsqlCommand("SELECT status, failure FROM identity_application_operations WHERE id=$1", db);
        cmd.Parameters.AddWithValue(job.Id);
        await using var r = await cmd.ExecuteReaderAsync();
        Assert.True(await r.ReadAsync());
        Assert.True(r.GetString(0) == expected, $"{job.Action} expected {expected}, got {r.GetString(0)} {r.GetValue(1)}");
    }
}
