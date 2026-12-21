using Sankrav.Identity.Application.Publishing;
using System.Security.Cryptography;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Npgsql;
using Sankrav.Identity.Domain.Entities;
using Sankrav.Identity.Infrastructure.Persistence;

namespace Sankrav.Identity.Integration.Tests.LegacyVerifier;

internal static class RegistrationVerifier
{
    private sealed record VerificationAttempt(Guid DraftId, string Digest, string Actor, string Evidence, Guid AttemptId);
    private static readonly JsonSerializerOptions ManifestJson = new() { PropertyNameCaseInsensitive = true };
    internal static async Task<int> VerifyAsync(IdentityDbContext db, string[] args, IRegistrationNetworkTransport transport)
    {
        if (args.Length != 4 || !Guid.TryParse(args[1], out var id)
            || args[3].Length is < 4 or > 120 || args[3].Any(char.IsControl)
            || args[3].Contains('@') || args[3].Contains("://", StringComparison.Ordinal))
        {
            Console.Error.WriteLine("Usage: verify-client-draft <id> <deployment-approved manifest file> <synthetic test evidence ref>");
            return 2;
        }
        using var budget = new CancellationTokenSource(TimeSpan.FromSeconds(60));
        try
        {
            return await VerifyCoreAsync(db, id, args[2], args[3], transport, budget.Token);
        }
        catch (Exception e) when (e is IOException or HttpRequestException or SocketException or OperationCanceledException
            or JsonException or UnauthorizedAccessException)
        {
            Console.Error.WriteLine("Draft verifier could not complete approved DNS, TLS or credential checks.");
            return 1;
        }
    }

    private static async Task<int> VerifyCoreAsync(
        IdentityDbContext db, Guid id, string manifestPath, string evidence, IRegistrationNetworkTransport transport, CancellationToken ct)
    {
        var actor = await Migrations.DatabaseOperations.ResolveAuthenticatedCliActorAsync(db);
        var json = await db.Database.SqlQueryRaw<string>("""
            SELECT candidate::text AS "Value" FROM public.identity_registration_drafts
            WHERE id={0} AND approved_at > now()-interval '24 hours' AND published_at IS NULL
            """, id).SingleOrDefaultAsync(ct);
        if (json is null)
        {
            return 1;
        }

        var digest = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(json)));
        var attempt = new VerificationAttempt(id, digest, actor, evidence, Guid.NewGuid());
        if (!await StartVerificationAsync(db, attempt, ct)
            || new FileInfo(manifestPath).Length > 32_768)
        {
            return 1;
        }

        var manifest = JsonSerializer.Deserialize<RegistrationVerificationManifest>(
            await File.ReadAllTextAsync(manifestPath, ct), ManifestJson);
        var candidate = JsonSerializer.Deserialize<ClientRegistrationSpec>(json);
        var now = TimeProvider.System.GetUtcNow();
        if (candidate is null || manifest is null)
        {
            return 1;
        }
        var validated = ClientRegistration.Create(candidate, now);
        if (validated.IsError || !RegistrationProbe.IsApproved(validated.Value, manifest)
            || !await RegistrationCredentialReadiness.CheckAsync(validated.Value, ct)
            || !await RegistrationProbe.VerifyAsync(validated.Value, manifest, transport, ct))
        {
            Console.Error.WriteLine("Draft destination or independent credential readiness verification failed.");
            return 1;
        }

        var recorded = await db.Database.ExecuteSqlRawAsync("""
            UPDATE public.identity_registration_verifications SET verified_at=@now
            WHERE draft_id=@id AND attempt_id=@attempt AND candidate_digest=@digest
            """,
            new object[] { new NpgsqlParameter("id", id), new NpgsqlParameter("digest", digest),
                new NpgsqlParameter("attempt", attempt.AttemptId), new NpgsqlParameter("now", now) }, ct);
        if (recorded != 1)
        {
            return 1;
        }

        Console.WriteLine($"DNS/TLS and purpose credential checks complete. External synthetic-test evidence recorded. Digest {digest}");
        return 0;
    }
    private static async Task<bool> StartVerificationAsync(IdentityDbContext db, VerificationAttempt attempt, CancellationToken ct)
    {
        var changed = await db.Database.ExecuteSqlRawAsync("""
            INSERT INTO public.identity_registration_verifications
              (draft_id,candidate_digest,attempt_id,verified_at,verified_by,evidence_ref)
            SELECT id,@digest,@attempt,NULL,@actor,@evidence FROM public.identity_registration_drafts
            WHERE id=@id AND published_at IS NULL AND approved_at > now()-interval '24 hours'
            FOR UPDATE
            ON CONFLICT (draft_id) DO UPDATE SET candidate_digest=excluded.candidate_digest,
                attempt_id=excluded.attempt_id,verified_at=NULL,verified_by=excluded.verified_by,evidence_ref=excluded.evidence_ref
            """,
            new object[] { new NpgsqlParameter("id", attempt.DraftId), new NpgsqlParameter("digest", attempt.Digest),
                new NpgsqlParameter("attempt", attempt.AttemptId), new NpgsqlParameter("actor", attempt.Actor),
                new NpgsqlParameter("evidence", attempt.Evidence) }, ct);
        return changed == 1;
    }
}
