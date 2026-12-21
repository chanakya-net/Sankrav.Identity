using ErrorOr;
using Sankrav.Identity.Domain.Common.Errors;

namespace Sankrav.Identity.Domain.Entities;

public sealed record ClientRegistrationSpec(
    string ApplicationId,
    string ClientId,
    string Product,
    string Platform,
    string Environment,
    string ClientType,
    string DisplayName,
    IReadOnlyList<string> RedirectUris,
    IReadOnlyList<string> LogoutUris,
    string? BackchannelLogoutUri,
    string? EventEndpointUri,
    IReadOnlyList<string> Scopes,
    IReadOnlyList<string> KeyReferences,
    string Owner,
    bool Disabled,
    string UpdatedBy,
    bool SharedDeviceDefault = false);

public sealed class ClientRegistration
{
    public const int MaxInvitationDays = 30;
    public const string ConfidentialType = "confidential";
    public const string PublicType = "public";

    private static readonly HashSet<string> AllowedScopes =
    [
        with(StringComparer.Ordinal),
        "openid", "profile", "email", "phone",
    ];

    private static readonly HashSet<string> ForbiddenProducts =
    [
        with(StringComparer.OrdinalIgnoreCase),
        "licensing-admin", "licensing_admin", "licensing", "admin",
    ];

    private ClientRegistration()
    {
    }

    public string ApplicationId { get; private set; } = string.Empty;
    public string ClientId { get; private set; } = string.Empty;
    public string Product { get; private set; } = string.Empty;
    public string Platform { get; private set; } = string.Empty;
    public string Environment { get; private set; } = string.Empty;
    public string ClientType { get; private set; } = string.Empty;
    public string DisplayName { get; private set; } = string.Empty;
    public string[] RedirectUris { get; private set; } = [];
    public string[] LogoutUris { get; private set; } = [];
    public string? BackchannelLogoutUri { get; private set; }
    public string? EventEndpointUri { get; private set; }
    public string[] Scopes { get; private set; } = [];
    public string[] KeyReferences { get; private set; } = [];
    public string Owner { get; private set; } = string.Empty;
    public bool Disabled { get; private set; }
    public int InvitationDays { get; private set; }
    public bool SharedDeviceDefault { get; private set; }
    public string UpdatedBy { get; private set; } = string.Empty;
    public DateTimeOffset UpdatedAtUtc { get; private set; }

    public bool IsConfidential => string.Equals(ClientType, ConfidentialType, StringComparison.Ordinal);

    public string? PrimaryOrigin() =>
        RedirectUris.Length > 0 && Uri.TryCreate(RedirectUris[0], UriKind.Absolute, out var uri)
            ? uri.GetLeftPart(UriPartial.Authority)
            : null;

    public bool HasRedirectUri(string candidate) =>
        !string.IsNullOrEmpty(candidate) && Array.IndexOf(RedirectUris, candidate) >= 0;

    public bool HasLogoutUri(string candidate) =>
        !string.IsNullOrEmpty(candidate) && Array.IndexOf(LogoutUris, candidate) >= 0;

    public bool AllowsScope(string scope) =>
        !string.IsNullOrEmpty(scope) && Array.IndexOf(Scopes, scope) >= 0;

    public static ErrorOr<ClientRegistration> Create(ClientRegistrationSpec spec, DateTimeOffset nowUtc, int invitationDays = 1)
    {
        ArgumentNullException.ThrowIfNull(spec);
        if (invitationDays is < 1 or > MaxInvitationDays)
        {
            return Errors.Oidc.ClientMetadataInvalid;
        }
        var metadataError = ValidateMetadata(spec);
        if (metadataError.HasValue)
        {
            return metadataError.Value;
        }

        var uriError = ValidateUris(spec);
        if (uriError.HasValue)
        {
            return uriError.Value;
        }

        var normalizedScopes = spec.Scopes.Select(s => s.Trim()).Distinct(StringComparer.Ordinal).ToArray();
        if (normalizedScopes.Length == 0
            || Array.IndexOf(normalizedScopes, "openid") < 0
            || normalizedScopes.Any(s => !AllowedScopes.Contains(s)))
        {
            return Errors.Oidc.ClientMetadataInvalid;
        }

        var normalizedKeys = spec.KeyReferences.Select(k => k.Trim()).Distinct(StringComparer.Ordinal).ToArray();
        var type = spec.ClientType.Trim().ToLowerInvariant();
        if (type == ConfidentialType && (normalizedKeys.Length == 0 || normalizedKeys.Length > 4))
        {
            return Errors.Oidc.InvalidClientType;
        }

        if (type == PublicType && normalizedKeys.Length != 0)
        {
            return Errors.Oidc.InvalidClientType;
        }

        return new ClientRegistration
        {
            ApplicationId = spec.ApplicationId.Trim(),
            ClientId = spec.ClientId.Trim(),
            Product = spec.Product.Trim().ToLowerInvariant(),
            Platform = spec.Platform.Trim().ToLowerInvariant(),
            Environment = spec.Environment.Trim().ToLowerInvariant(),
            ClientType = type,
            DisplayName = spec.DisplayName.Trim(),
            RedirectUris = [.. spec.RedirectUris.Select(u => u.Trim()).Distinct(StringComparer.Ordinal)],
            LogoutUris = [.. spec.LogoutUris.Select(u => u.Trim()).Distinct(StringComparer.Ordinal)],
            BackchannelLogoutUri = string.IsNullOrWhiteSpace(spec.BackchannelLogoutUri) ? null : spec.BackchannelLogoutUri.Trim(),
            EventEndpointUri = string.IsNullOrWhiteSpace(spec.EventEndpointUri) ? null : spec.EventEndpointUri.Trim(),
            Scopes = normalizedScopes,
            KeyReferences = normalizedKeys,
            Owner = spec.Owner.Trim(),
            Disabled = spec.Disabled,
            InvitationDays = invitationDays,
            SharedDeviceDefault = spec.SharedDeviceDefault,
            UpdatedBy = spec.UpdatedBy.Trim(),
            UpdatedAtUtc = nowUtc,
        };
    }

    public ErrorOr<Success> SetDisabled(bool disabled, string actor, DateTimeOffset nowUtc)
    {
        if (string.IsNullOrWhiteSpace(actor))
        {
            return Errors.FeatureSwitch.ActorRequired;
        }

        Disabled = disabled;
        UpdatedBy = actor.Trim();
        UpdatedAtUtc = nowUtc;
        return Result.Success;
    }

    public static Error? ValidateExactHttpsUri(string? rawUri)
    {
        if (string.IsNullOrWhiteSpace(rawUri))
        {
            return Errors.Oidc.InvalidRedirectUri;
        }

        var trimmed = rawUri.Trim();
        if (trimmed.Contains('*', StringComparison.Ordinal))
        {
            return Errors.Oidc.WildcardUriForbidden;
        }

        if (trimmed.Length > 1024
            || trimmed.IndexOfAny(['?', '#', ' ']) >= 0
            || !Uri.TryCreate(trimmed, UriKind.Absolute, out var uri)
            || !string.Equals(uri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase)
            || string.IsNullOrWhiteSpace(uri.Host)
            || uri.IsLoopback)
        {
            return Errors.Oidc.InvalidRedirectUri;
        }

        return null;
    }

    private static Error? ValidateMetadata(ClientRegistrationSpec spec)
    {
        if (string.IsNullOrWhiteSpace(spec.ApplicationId)
            || !IsBoundedText(spec.ClientId, 128)
            || !IsBoundedText(spec.Product, 128)
            || !IsBoundedText(spec.Platform, 128)
            || !IsBoundedText(spec.Environment, 128)
            || !IsBoundedText(spec.DisplayName, 128)
            || !IsBoundedText(spec.Owner, 128)
            || !IsBoundedText(spec.UpdatedBy, 120))
        {
            return Errors.Oidc.ClientMetadataInvalid;
        }

        var product = spec.Product.Trim();
        var platform = spec.Platform.Trim();
        if (ForbiddenProducts.Contains(product)
            || (string.Equals(product, "garage", StringComparison.OrdinalIgnoreCase)
                && string.Equals(platform, "apple", StringComparison.OrdinalIgnoreCase)))
        {
            return Errors.Oidc.ForbiddenClientProduct;
        }

        var type = spec.ClientType?.Trim().ToLowerInvariant();
        if (type is not (ConfidentialType or PublicType))
        {
            return Errors.Oidc.InvalidClientType;
        }

        return null;
    }

    private static Error? ValidateUris(ClientRegistrationSpec spec)
    {
        if (spec.RedirectUris is null || spec.RedirectUris.Count is < 1 or > 10
            || spec.LogoutUris is null || spec.LogoutUris.Count is < 1 or > 10)
        {
            return Errors.Oidc.InvalidRedirectUri;
        }

        foreach (var uri in spec.RedirectUris)
        {
            if (ValidateExactHttpsUri(uri) is { } err)
            {
                return err;
            }
        }

        foreach (var uri in spec.LogoutUris)
        {
            if (ValidateExactHttpsUri(uri) is { } err)
            {
                return err;
            }
        }

        if (!string.IsNullOrWhiteSpace(spec.BackchannelLogoutUri)
            && ValidateExactHttpsUri(spec.BackchannelLogoutUri) is { } logoutErr)
        {
            return logoutErr;
        }

        if (!string.IsNullOrWhiteSpace(spec.EventEndpointUri)
            && ValidateExactHttpsUri(spec.EventEndpointUri) is { } eventErr)
        {
            return eventErr;
        }

        return null;
    }

    private static bool IsBoundedText(string? value, int maxLength) =>
        !string.IsNullOrWhiteSpace(value) && value.Trim().Length <= maxLength;
}
