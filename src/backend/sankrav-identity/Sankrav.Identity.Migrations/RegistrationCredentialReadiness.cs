using System.Security.Cryptography;
using System.Text;
using Microsoft.Extensions.Options;
using Sankrav.Identity.Application.Common.Interfaces;
using Sankrav.Identity.Domain.Entities;
using Sankrav.Identity.Domain.Enums;
using Sankrav.Identity.Infrastructure.Secrets;

namespace Sankrav.Identity.Migrations;

internal static class RegistrationCredentialReadiness
{
    internal static async Task<bool> CheckAsync(ClientRegistration client, CancellationToken ct)
    {
        var host = Provider(client.Environment, "HOST");
        var worker = Provider(client.Environment, "WORKER");
        if (host is null || worker is null)
        {
            return false;
        }
        var hashes = new HashSet<string>(StringComparer.Ordinal);
        foreach (var reference in client.KeyReferences)
        {
            if (!await CheckAsync(host, ServiceCredentialPurpose.CodeRedemption, reference, hashes, ct))
            {
                return false;
            }
        }
        return await CheckAsync(host, ServiceCredentialPurpose.StatusQuery, client.Product, hashes, ct)
            && await CheckAsync(host, ServiceCredentialPurpose.ProductSignal, client.Product, hashes, ct)
            && await CheckAsync(worker, ServiceCredentialPurpose.EventDelivery, client.Product, hashes, ct);
    }

    private static async Task<bool> CheckAsync(ServiceCredentialProvider provider, ServiceCredentialPurpose purpose,
        string scope, HashSet<string> hashes, CancellationToken ct)
    {
        var result = await provider.GetCredentialAsync(purpose, scope, ct);
        return !result.IsError && result.Value.Length >= 32
            && hashes.Add(Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(result.Value))));
    }

    private static ServiceCredentialProvider? Provider(string environment, string role)
    {
        var vault = Environment.GetEnvironmentVariable($"IDENTITY_REGISTRATION_{role}_VAULT_URI");
        if (!string.IsNullOrWhiteSpace(vault) && Uri.TryCreate(vault, UriKind.Absolute, out var uri)
            && uri.Scheme == Uri.UriSchemeHttps && uri.UserInfo.Length == 0)
        {
            return new ServiceCredentialProvider(AzureKeyVaultSecretStore.Create(vault, "identity--health-probe"));
        }
        if (environment != "local")
        {
            return null;
        }
        var local = Environment.GetEnvironmentVariable($"IDENTITY_{role}_SECRETS_PATH");
        return string.IsNullOrWhiteSpace(local) ? null : new ServiceCredentialProvider(
            new LocalFileSecretStore(Options.Create(new SecretStoreOptions { LocalStorePath = local })));
    }
}
