using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using Azure;
using Azure.Identity;
using Azure.Security.KeyVault.Secrets;
using Npgsql;
using Sankrav.Identity.Application.Publishing;

namespace Sankrav.Identity.Publisher;

internal sealed record ProductStores(string Root, SecretClient? Host, SecretClient? Worker)
{
    internal static ManagedIdentityCredential Identity(IConfiguration config) =>
        new(ManagedIdentityId.FromUserAssignedClientId(config["AZURE_CLIENT_ID"]!));

    internal static ProductStores From(IConfiguration config)
    {
        if (config["Publishing:Environment"] == "local")
        {
            return new(config["Publishing:Store"] ?? "/credentials", null, null);
        }
        var credential = Identity(config);
        var host = new Uri(config["Publishing:HostVault"]!);
        var worker = new Uri(config["Publishing:WorkerVault"]!);
        if (host.Scheme != "https" || worker.Scheme != "https" || host.Host == worker.Host)
        {
            throw new InvalidOperationException("Distinct product vaults are required.");
        }
        return new("", new SecretClient(host, credential), new SecretClient(worker, credential));
    }
}

internal sealed partial class CredentialBroker(ProductStores stores)
{
    [GeneratedRegex("^identity--(code-redemption|product-invitation|status-query|product-signal|event-delivery)--[a-z0-9-]{1,90}\\z")]
    private static partial Regex NamePattern();

    private SecretClient? Vault(string name) =>
        name.StartsWith("identity--event-delivery--", StringComparison.Ordinal) ? stores.Worker : stores.Host;

    internal static string Hash(string value) => Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(value)));

    internal static IEnumerable<string> Names(PublishingCandidate candidate)
    {
        var app = candidate.Registration;
        yield return "identity--code-redemption--" + app.ClientId;
        if (candidate.Invitations)
        {
            yield return "identity--product-invitation--" + app.ClientId;
        }
        yield return "identity--status-query--" + app.Product;
        yield return "identity--product-signal--" + app.Product;
        yield return "identity--event-delivery--" + app.Product;
    }

    private string PathFor(string name)
    {
        if (!NamePattern().IsMatch(name))
        {
            throw new InvalidOperationException("Invalid purpose.");
        }
        return Path.Combine(stores.Root, name.StartsWith("identity--event-delivery--", StringComparison.Ordinal) ? "worker" : "host", name);
    }

    internal async Task<string?> ReadAsync(string name, CancellationToken ct)
    {
        var path = PathFor(name);
        if (Vault(name) is not { } vault)
        {
            return File.Exists(path) ? await File.ReadAllTextAsync(path, ct) : null;
        }
        try
        {
            return (await vault.GetSecretAsync(name, cancellationToken: ct)).Value.Value;
        }
        catch (RequestFailedException ex) when (ex.Status == 404)
        {
            return null;
        }
    }

    internal async Task<Dictionary<string, string>> PrepareAsync(
        NpgsqlConnection db, PublishingCandidate candidate, bool provision, CancellationToken ct)
    {
        var versions = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var name in Names(candidate))
        {
            await using var cmd = new NpgsqlCommand("SELECT digest FROM identity_provisioning WHERE name=$1 AND workload=$2", db);
            cmd.Parameters.AddWithValue(name);
            cmd.Parameters.AddWithValue(candidate.Workload);
            var recorded = await cmd.ExecuteScalarAsync(ct);
            if (recorded is null && provision)
            {
                cmd.CommandText = "INSERT INTO identity_provisioning(name,workload) VALUES ($1,$2) ON CONFLICT DO NOTHING";
                if (await cmd.ExecuteNonQueryAsync(ct) != 1)
                {
                    throw new Blocked("Another workload owns this credential. Wait for cleanup or contact the platform owner.");
                }
                recorded = DBNull.Value;
            }
            var value = provision && Vault(name) is { } vault
                ? await CurrentValueAsync(vault, name, ct) : await ReadAsync(name, ct);
            if (value is null && provision)
            {
                value = Convert.ToBase64String(RandomNumberGenerator.GetBytes(48));
                await CreateAsync(name, value, ct);
            }
            if (value is not { Length: >= 32 } || recorded is null || (!provision && recorded as string != Hash(value)))
            {
                throw new Blocked("Credential unavailable or changed. Ask the platform owner to reconcile the version.");
            }
            versions.Add(name, Hash(value));
            if (provision && recorded as string != versions[name])
            {
                // Only the independently approved workload can bind a replacement. The effective digest changes at activation.
                cmd.CommandText = """
                    UPDATE identity_provisioning SET digest=$3,recorded_at=now() WHERE name=$1 AND workload=$2
                    """;
                cmd.Parameters.AddWithValue(versions[name]);
                await cmd.ExecuteNonQueryAsync(ct);
            }
        }
        return versions;
    }

    // Resolve the latest version only. Never fall back to an older enabled key after a revocation.
    private static async Task<string?> CurrentValueAsync(SecretClient vault, string name, CancellationToken ct)
    {
        try
        {
            return (await vault.GetSecretAsync(name, cancellationToken: ct)).Value.Value;
        }
        catch (RequestFailedException ex) when (ex.Status == 404 || (ex.Status == 403 && ex.ErrorCode == "SecretDisabled"))
        {
            return null;
        }
        catch (RequestFailedException ex) when (ex.Status == 403)
        {
            // Some vaults return Forbidden for a disabled version. Require positive metadata before minting.
            SecretProperties? latest = null;
            await foreach (var version in vault.GetPropertiesOfSecretVersionsAsync(name, ct))
            {
                if (latest is null || version.CreatedOn > latest.CreatedOn)
                {
                    latest = version;
                }
                else if (version.CreatedOn == latest.CreatedOn && version.Enabled != latest.Enabled)
                {
                    throw new Blocked("Credential version ordering is ambiguous. Ask the vault owner to review it.");
                }
            }
            if (latest?.Enabled == false)
            {
                return null;
            }
            throw;
        }
    }

    private async Task CreateAsync(string name, string value, CancellationToken ct)
    {
        if (Vault(name) is { } vault)
        {
            await vault.SetSecretAsync(name, value, ct);
            return;
        }
        var path = PathFor(name);
        var temp = path + ".pending";
        File.Delete(temp);
        await File.WriteAllTextAsync(temp, value, ct);
        if (!OperatingSystem.IsWindows())
        {
            File.SetUnixFileMode(temp, UnixFileMode.UserRead);
        }
        File.Move(temp, path);
    }

    internal async Task RemoveAsync(string name, CancellationToken ct)
    {
        if (Vault(name) is not { } vault)
        {
            File.Delete(PathFor(name));
            return;
        }
        try
        {
            // Retire versions in place so a soft-deleted name never blocks a later reviewed setup.
            await foreach (var version in vault.GetPropertiesOfSecretVersionsAsync(name, ct))
            {
                if (version.Enabled != false)
                {
                    version.Enabled = false;
                    await vault.UpdateSecretPropertiesAsync(version, ct);
                }
            }
        }
        catch (RequestFailedException ex) when (ex.Status == 404)
        {
            // A previous pass already removed this version.
        }
    }
}

internal sealed class Blocked(string reason) : Exception(reason);
