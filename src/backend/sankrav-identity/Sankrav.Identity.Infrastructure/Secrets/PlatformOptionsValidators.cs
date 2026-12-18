using System.Net;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Options;
using Npgsql;
using Sankrav.Identity.Application.Common.Options;
using Sankrav.Identity.Domain.ValueObjects;

namespace Sankrav.Identity.Infrastructure.Secrets;

public sealed class IdentityPlatformOptionsValidator(IHostEnvironment environment)
    : IValidateOptions<IdentityPlatformOptions>
{
    public ValidateOptionsResult Validate(string? name, IdentityPlatformOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        var errors = new List<string>();

        if (options.RequireSigningKeys)
        {
            var issuer = IssuerUri.Create(options.IssuerUri);
            if (issuer.IsError)
            {
                errors.Add(issuer.FirstError.Description);
            }
        }

        if (!Enum.TryParse<SslMode>(options.DatabaseSslMode, ignoreCase: true, out var sslMode))
        {
            errors.Add($"Invalid IdentityPlatform:DatabaseSslMode '{options.DatabaseSslMode}'.");
        }
        else if (environment.IsProduction() && sslMode is not (SslMode.VerifyCA or SslMode.VerifyFull))
        {
            errors.Add("DatabaseSslMode must be VerifyCA or VerifyFull in Production.");
        }

        foreach (var cidr in options.TrustedProxyCidrs)
        {
            if (string.IsNullOrWhiteSpace(cidr) || !IPNetwork.TryParse(cidr.Trim(), out _))
            {
                errors.Add($"Invalid CIDR in IdentityPlatform:TrustedProxyCidrs: '{cidr}'.");
            }
        }

        return errors.Count == 0
            ? ValidateOptionsResult.Success
            : ValidateOptionsResult.Fail(errors);
    }
}

public sealed class SecretStoreOptionsValidator(
    IHostEnvironment environment,
    IOptions<IdentityPlatformOptions> platformOptions) : IValidateOptions<SecretStoreOptions>
{
    public ValidateOptionsResult Validate(string? name, SecretStoreOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        var errors = new List<string>();

        var isVault = string.Equals(options.Provider, "AzureKeyVault", StringComparison.OrdinalIgnoreCase);
        var isLocal = string.Equals(options.Provider, "LocalFile", StringComparison.OrdinalIgnoreCase);

        if (!isVault && !isLocal)
        {
            errors.Add("SecretStore:Provider must be 'AzureKeyVault' or 'LocalFile'.");
        }

        if (isLocal && environment.IsProduction())
        {
            errors.Add("SecretStore:Provider 'LocalFile' is forbidden in Production.");
        }

        if (isVault && (string.IsNullOrWhiteSpace(options.KeyVaultUri)
            || !Uri.TryCreate(options.KeyVaultUri, UriKind.Absolute, out var vaultUri)
            || !string.Equals(vaultUri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase)))
        {
            errors.Add("SecretStore:KeyVaultUri must be an absolute HTTPS URI for AzureKeyVault.");
        }

        if (isLocal && string.IsNullOrWhiteSpace(options.LocalStorePath))
        {
            errors.Add("SecretStore:LocalStorePath is required for LocalFile.");
        }

        if (platformOptions.Value.RequireSigningKeys)
        {
            if (string.IsNullOrWhiteSpace(options.ActiveSigningKeyId))
            {
                errors.Add("SecretStore:ActiveSigningKeyId is required.");
            }

            if (string.IsNullOrWhiteSpace(options.ActiveEncryptionKeyId))
            {
                errors.Add("SecretStore:ActiveEncryptionKeyId is required.");
            }
        }

        if (platformOptions.Value.RequireKeyRing && string.IsNullOrWhiteSpace(options.ActiveDataProtectionKeyId))
        {
            errors.Add("SecretStore:ActiveDataProtectionKeyId is required when key ring is enabled.");
        }

        return errors.Count == 0
            ? ValidateOptionsResult.Success
            : ValidateOptionsResult.Fail(errors);
    }
}
