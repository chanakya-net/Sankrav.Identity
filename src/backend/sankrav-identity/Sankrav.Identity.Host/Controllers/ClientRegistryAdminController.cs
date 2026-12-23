using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Options;
using Sankrav.Identity.Application.Common.Options;
using Sankrav.Identity.Application.Oidc;
using Sankrav.Identity.Domain.Entities;
using Sankrav.Identity.Host.Authentication;
using Sankrav.Identity.Host.Extensions;
using Sankrav.Identity.Host.Services;

namespace Sankrav.Identity.Host.Controllers;

public sealed record UpdateClientDisabledRequest(bool Disabled, string Reason);

public sealed record DenyKeyRequest(string? ReplacementKeyId = null);

public sealed record ClientRegistrationSummary(
    string ClientId,
    string Product,
    string Platform,
    string Environment,
    string ClientType,
    string DisplayName,
    string Owner,
    bool Disabled);

public sealed record SigningKeySummary(
    string KeyId,
    string Algorithm,
    string State,
    DateTimeOffset CreatedAtUtc,
    DateTimeOffset? ActivatedAtUtc,
    DateTimeOffset? RetiredAtUtc,
    DateTimeOffset? DeniedAtUtc,
    bool RotationDue = false);

[ApiController]
[IgnoreAntiforgeryToken]
[Authorize(
    AuthenticationSchemes = InternalServiceAuthenticationHandler.SchemeName,
    Policy = InternalServiceAuthenticationHandler.PlatformAdminPolicy)]
[Route("internal/platform")]
public sealed class ClientRegistryAdminController(
    IClientRegistryAdmin clientAdmin,
    ISigningKeyManager keyManager,
    ServerCredentials credentials,
    IOptions<IdentityPlatformOptions> platformOptions) : ControllerBase
{
    [HttpGet("clients")]
    public async Task<IActionResult> ListClients(CancellationToken cancellationToken)
    {
        if (!platformOptions.Value.ExposeInternalEndpoints)
        {
            return NotFound();
        }

        var items = await clientAdmin.ListAsync(cancellationToken);
        return Ok(items.Select(MapClient).ToList());
    }

    [HttpPut("clients/{clientId}/disabled")]
    public async Task<IActionResult> SetClientDisabled(
        string clientId,
        [FromBody] UpdateClientDisabledRequest request,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(request);
        if (!platformOptions.Value.ExposeInternalEndpoints)
        {
            return NotFound();
        }

        var actor = User.Identity?.Name;
        if (string.IsNullOrWhiteSpace(actor))
        {
            return Unauthorized();
        }

        var result = await clientAdmin.SetDisabledAsync(
            clientId,
            request.Disabled,
            actor,
            request.Reason,
            cancellationToken);
        return result.ToActionResult(HttpContext.TraceIdentifier, updated => Ok(MapClient(updated)));
    }

    [HttpGet("keys")]
    public async Task<IActionResult> ListKeys(CancellationToken cancellationToken)
    {
        if (!platformOptions.Value.ExposeInternalEndpoints)
        {
            return NotFound();
        }

        var items = await keyManager.ListKeysAsync(cancellationToken);
        return Ok(items.Select(MapKey).ToList());
    }

    [HttpPost("keys/{keyId}/register-next")]
    public async Task<IActionResult> RegisterNextKey(string keyId, CancellationToken cancellationToken)
    {
        if (!platformOptions.Value.ExposeInternalEndpoints)
        {
            return NotFound();
        }

        var result = await keyManager.RegisterNextKeyAsync(keyId, cancellationToken, User.Identity?.Name);
        if (!result.IsError)
        {
            await credentials.RefreshAsync(CredentialCheck.Registry, cancellationToken);
        }

        return result.ToActionResult(HttpContext.TraceIdentifier, rec => Ok(MapKey(rec)));
    }

    [HttpPost("keys/{keyId}/promote")]
    public async Task<IActionResult> PromoteKey(
        string keyId,
        [FromQuery] bool force = false,
        CancellationToken cancellationToken = default)
    {
        if (!platformOptions.Value.ExposeInternalEndpoints)
        {
            return NotFound();
        }

        var result = await keyManager.PromoteNextKeyAsync(keyId, cancellationToken, force, User.Identity?.Name);
        if (!result.IsError)
        {
            await credentials.RefreshAsync(CredentialCheck.Registry, cancellationToken);
        }

        return result.ToActionResult(HttpContext.TraceIdentifier, rec => Ok(MapKey(rec)));
    }

    [HttpPost("keys/{keyId}/retire")]
    public async Task<IActionResult> RetireKey(
        string keyId,
        [FromQuery] bool force = false,
        CancellationToken cancellationToken = default)
    {
        if (!platformOptions.Value.ExposeInternalEndpoints)
        {
            return NotFound();
        }

        var result = await keyManager.RemoveRetiringKeyAsync(keyId, cancellationToken, force, User.Identity?.Name);
        if (!result.IsError)
        {
            await credentials.RefreshAsync(CredentialCheck.Registry, cancellationToken);
        }

        return result.ToActionResult(HttpContext.TraceIdentifier, rec => Ok(MapKey(rec)));
    }

    [HttpPost("keys/{keyId}/deny")]
    public async Task<IActionResult> DenyKey(
        string keyId,
        [FromBody] DenyKeyRequest? request,
        CancellationToken cancellationToken)
    {
        if (!platformOptions.Value.ExposeInternalEndpoints)
        {
            return NotFound();
        }

        var result = await keyManager.DenyKeyAsync(
            keyId,
            request?.ReplacementKeyId,
            cancellationToken,
            User.Identity?.Name);
        if (!result.IsError)
        {
            await credentials.RefreshAsync(CredentialCheck.Registry, cancellationToken);
        }

        return result.ToActionResult(HttpContext.TraceIdentifier, rec => Ok(MapKey(rec)));
    }

    private static ClientRegistrationSummary MapClient(ClientRegistration c) =>
        new(c.ClientId, c.Product, c.Platform, c.Environment, c.ClientType, c.DisplayName, c.Owner, c.Disabled);

    private SigningKeySummary MapKey(KeyReferenceRecord k)
    {
        var due = keyManager is Infrastructure.Oidc.SigningKeyManager concrete && concrete.IsRotationDue(k);
        return new(
            k.KeyId,
            k.Algorithm,
            k.State.ToString(),
            k.CreatedAtUtc,
            k.ActivatedAtUtc,
            k.RetiredAtUtc,
            k.DeniedAtUtc,
            due);
    }
}
