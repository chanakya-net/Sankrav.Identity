using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Threading.Channels;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Npgsql;
using Sankrav.Identity.Application.Common.Interfaces;
using Sankrav.Identity.Infrastructure.Events;
using Sankrav.Identity.Infrastructure.Observability;

namespace Sankrav.Identity.Infrastructure.Oidc;

public sealed class RegistryPulse
{
    internal Channel<bool> Changes { get; } = Channel.CreateBounded<bool>(1);
    public void Signal() => Changes.Writer.TryWrite(true);
}

public interface IRegistryCredentialCache
{
    void Clear();
}

internal sealed partial class RegistryObserver(
    IServiceProvider services,
    RegistryPulse pulse,
    ISecretStore secrets,
    ILogger<RegistryObserver> logger) : BackgroundService
{
    private long _generation = -1;

    [LoggerMessage(Level = LogLevel.Warning, Message = "Registry refresh delayed ({Failure}).")]
    private static partial void Delayed(ILogger logger, string failure);

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        var worker = services.GetRequiredService<IServiceProviderIsService>().IsService(typeof(ProductEndpointCache));
        var reader = pulse.Changes.Reader;
        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                var db = services.GetRequiredService<NpgsqlDataSource>();
                await ReconcileAsync(db, worker, reader.TryRead(out _), stoppingToken);
                await ProveAccessAsync(db, worker, stoppingToken);
            }
            catch (Exception ex) when (!stoppingToken.IsCancellationRequested)
            {
                Delayed(logger, ex.GetType().Name);
            }

            using var timer = CancellationTokenSource.CreateLinkedTokenSource(stoppingToken);
            timer.CancelAfter(TimeSpan.FromSeconds(10));
            try
            {
                await reader.WaitToReadAsync(timer.Token);
            }
            catch (OperationCanceledException) when (!stoppingToken.IsCancellationRequested)
            {
                // The durable generation poll is independent of delivery scans and listener availability.
            }
        }
    }

    private async Task ReconcileAsync(NpgsqlDataSource db, bool worker, bool changed, CancellationToken ct)
    {
        await using var check = db.CreateCommand("SELECT generation FROM identity_registry_generation WHERE singleton");
        var current = (long)(await check.ExecuteScalarAsync(ct) ?? throw new InvalidOperationException("Registry not initialized."));
        if (current != _generation || changed)
        {
            if (worker)
            {
                var endpoints = services.GetRequiredService<ProductEndpointCache>();
                services.GetRequiredService<EventHttpDispatcher>().ClearCredentialCache();
                endpoints.Invalidate();
                await endpoints.GetSnapshotAsync(ct);
            }
            else
            {
                services.GetRequiredService<ClientSecretCache>().Clear();
                services.GetRequiredService<IRegistryCredentialCache>().Clear();
                await services.GetRequiredService<ClientRegistryCache>().ReloadAsync(ct);
            }
            _generation = current;
        }
        await using var ack = db.CreateCommand("""
            INSERT INTO identity_registry_observations(kind,instance,generation,observed_at)
            SELECT $1,$2,generation,clock_timestamp() FROM identity_registry_generation WHERE generation=$3
            ON CONFLICT(kind,instance) DO UPDATE SET generation=excluded.generation, observed_at=excluded.observed_at
            """);
        ack.Parameters.AddWithValue(worker ? "worker" : "host");
        ack.Parameters.AddWithValue(ReplicaIdentity.Name(services));
        ack.Parameters.AddWithValue(current);
        await ack.ExecuteNonQueryAsync(ct);
    }

    // Every proof reads the vault. Publisher needs one only while it works on an operator's request, so prove access only then.
    private async Task ProveAccessAsync(NpgsqlDataSource db, bool worker, CancellationToken ct)
    {
        var pending = new List<(Guid Id, string Versions)>();
        await using (var cmd = db.CreateCommand("""
            SELECT b.candidate_id,b.versions::text
            FROM identity_bindings b LEFT JOIN identity_reader_proofs p
              ON p.candidate_id=b.candidate_id AND p.kind=$1 AND p.instance=$2
            WHERE NOT b.active AND b.generation=0 AND b.created_at>now()-interval '24 hours'
              AND EXISTS(SELECT FROM identity_application_operations o
                WHERE o.draft_id=b.candidate_id AND o.status IN ('queued','running') AND o.expires_at>now())
            ORDER BY p.observed_at NULLS FIRST, b.created_at LIMIT 64
            """))
        {
            cmd.Parameters.AddWithValue(worker ? "worker" : "host");
            cmd.Parameters.AddWithValue(ReplicaIdentity.Name(services));
            await using var reader = await cmd.ExecuteReaderAsync(ct);
            while (await reader.ReadAsync(ct))
            {
                pending.Add((reader.GetGuid(0), reader.GetString(1)));
            }
        }

        foreach (var item in pending)
        {
            if (await ReadVerifiedAsync(item.Versions, worker, ct))
            {
                await using var ack = db.CreateCommand("""
                    INSERT INTO identity_reader_proofs(candidate_id, kind, instance, observed_at)
                    SELECT candidate_id,$2,$3,clock_timestamp() FROM identity_bindings
                    WHERE candidate_id=$1 AND NOT active AND generation=0 AND versions=$4::jsonb
                    ON CONFLICT(candidate_id,kind,instance) DO UPDATE SET observed_at=excluded.observed_at
                    """);
                ack.Parameters.AddWithValue(item.Id);
                ack.Parameters.AddWithValue(worker ? "worker" : "host");
                ack.Parameters.AddWithValue(ReplicaIdentity.Name(services));
                ack.Parameters.AddWithValue(item.Versions);
                await ack.ExecuteNonQueryAsync(ct);
            }
        }
    }

    private async Task<bool> ReadVerifiedAsync(string json, bool worker, CancellationToken ct)
    {
        var versions = JsonSerializer.Deserialize<Dictionary<string, string>>(json);
        if (versions is not { Count: 4 or 5 })
        {
            return false;
        }
        var purposes = new HashSet<string>(StringComparer.Ordinal);
        foreach (var (name, digest) in versions)
        {
            if (name.Split("--", 3) is not ["identity", var purpose, { Length: > 0 and <= 90 } scope]
                || purpose is not ("event-delivery" or "status-query" or "product-signal" or "code-redemption" or "product-invitation")
                || scope.Any(c => !char.IsAsciiLetterOrDigit(c) && c != '-') || !purposes.Add(purpose))
            {
                return false;
            }
            if (worker != (purpose == "event-delivery"))
            {
                continue;
            }
            var value = await secrets.GetSecretAsync(name, ct);
            if (value.IsError || value.Value.Length < 32
                || digest != Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(value.Value))))
            {
                return false;
            }
        }
        return purposes.IsSupersetOf(["event-delivery", "status-query", "product-signal", "code-redemption"]);
    }
}
