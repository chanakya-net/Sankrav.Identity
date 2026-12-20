using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Sankrav.Identity.Application.Events;
using Sankrav.Identity.Host.Authentication;
using Sankrav.Identity.Host.Extensions;
using Sankrav.Identity.Host.Services;

namespace Sankrav.Identity.Host.Controllers;

public sealed record ReplayEventsRequest(string Product, long FromPosition, long? ToPosition = null);
public sealed record UpdateDeliveryControlRequest(bool Enabled, string Reason);
public sealed record RegisterEventKeyRequest(string PublicJwk);
public sealed record AccountTransitionRequest(string Reason);
public sealed record DeletionReviewRequest(string CaseId);
public sealed record WithdrawContactRequest(Guid ContactId, string Reason);

[ApiController]
[IgnoreAntiforgeryToken]
[Authorize(Policy = InternalServiceAuthenticationHandler.PlatformAdminPolicy)]
public sealed class EventsAdminController(
    IEventOutboxAdminService outboxAdmin,
    IEventSigningKeyManager eventKeys,
    IAccountLifecycleService lifecycle,
    EventJwksCache eventJwksCache) : ControllerBase
{
    [HttpPost("/internal/platform/events/replay")]
    public async Task<IActionResult> Replay(
        [FromBody] ReplayEventsRequest request,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(request);
        var actor = User.Identity?.Name ?? "service:platform-admin";
        var result = await outboxAdmin.ReplayAsync(
            request.Product,
            request.FromPosition,
            request.ToPosition,
            actor,
            cancellationToken);
        return result.Match<IActionResult>(Ok, errors => errors.ToProblemResult(HttpContext.TraceIdentifier));
    }

    [HttpGet("/internal/platform/delivery-controls")]
    public async Task<IActionResult> ListControls(CancellationToken cancellationToken)
    {
        var result = await outboxAdmin.ListDeliveryControlsAsync(cancellationToken);
        return result.Match<IActionResult>(Ok, errors => errors.ToProblemResult(HttpContext.TraceIdentifier));
    }

    [HttpPut("/internal/platform/delivery-controls/{scopeKind}/{scopeKey}")]
    public async Task<IActionResult> SetControl(
        string scopeKind,
        string scopeKey,
        [FromBody] UpdateDeliveryControlRequest request,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(request);
        var actor = User.Identity?.Name ?? "service:platform-admin";
        var result = await outboxAdmin.SetDeliveryControlAsync(
            scopeKind,
            scopeKey,
            request.Enabled,
            actor,
            request.Reason,
            cancellationToken);
        return result.Match<IActionResult>(Ok, errors => errors.ToProblemResult(HttpContext.TraceIdentifier));
    }

    [HttpGet("/internal/platform/event-keys")]
    public async Task<IActionResult> ListEventKeys(CancellationToken cancellationToken) =>
        Ok(await eventKeys.ListKeysAsync(cancellationToken));

    [HttpPost("/internal/platform/event-keys/{keyId}/register-next")]
    public async Task<IActionResult> RegisterNextEventKey(
        string keyId,
        [FromBody] RegisterEventKeyRequest request,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(request);
        var actor = User.Identity?.Name ?? "service:platform-admin";
        var result = await eventKeys.RegisterNextKeyAsync(keyId, request.PublicJwk, actor, cancellationToken);
        if (!result.IsError)
        {
            eventJwksCache.Invalidate();
        }

        return result.Match<IActionResult>(Ok, errors => errors.ToProblemResult(HttpContext.TraceIdentifier));
    }

    [HttpPost("/internal/platform/event-keys/{keyId}/promote")]
    public async Task<IActionResult> PromoteEventKey(
        string keyId,
        [FromQuery] bool force = false,
        CancellationToken cancellationToken = default)
    {
        var actor = User.Identity?.Name ?? "service:platform-admin";
        var result = await eventKeys.PromoteNextKeyAsync(keyId, actor, force, cancellationToken);
        if (!result.IsError)
        {
            eventJwksCache.Invalidate();
        }

        return result.Match<IActionResult>(Ok, errors => errors.ToProblemResult(HttpContext.TraceIdentifier));
    }

    [HttpPost("/internal/platform/event-keys/{keyId}/retire")]
    public async Task<IActionResult> RetireEventKey(
        string keyId,
        [FromQuery] bool force = false,
        CancellationToken cancellationToken = default)
    {
        var actor = User.Identity?.Name ?? "service:platform-admin";
        var result = await eventKeys.RetirePreviousKeyAsync(keyId, actor, force, cancellationToken);
        if (!result.IsError)
        {
            eventJwksCache.Invalidate();
        }

        return result.Match<IActionResult>(Ok, errors => errors.ToProblemResult(HttpContext.TraceIdentifier));
    }

    [HttpPost("/internal/platform/event-keys/{keyId}/deny")]
    public async Task<IActionResult> DenyEventKey(
        string keyId,
        [FromBody] DenyKeyRequest? request,
        CancellationToken cancellationToken)
    {
        var actor = User.Identity?.Name ?? "service:platform-admin";
        var result = await eventKeys.DenyKeyAsync(keyId, request?.ReplacementKeyId, actor, cancellationToken);
        if (!result.IsError)
        {
            eventJwksCache.Invalidate();
        }

        return result.Match<IActionResult>(Ok, errors => errors.ToProblemResult(HttpContext.TraceIdentifier));
    }

    [HttpPost("/internal/platform/accounts/{accountId:guid}/disable")]
    public async Task<IActionResult> DisableAccount(
        Guid accountId,
        [FromBody] AccountTransitionRequest request,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(request);
        var actor = User.Identity?.Name ?? "service:platform-admin";
        var result = await lifecycle.DisableAccountAsync(accountId, request.Reason, actor, cancellationToken);
        return result.Match<IActionResult>(Ok, errors => errors.ToProblemResult(HttpContext.TraceIdentifier));
    }

    [HttpPost("/internal/platform/accounts/{accountId:guid}/enable")]
    public async Task<IActionResult> EnableAccount(
        Guid accountId,
        [FromBody] AccountTransitionRequest request,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(request);
        var actor = User.Identity?.Name ?? "service:platform-admin";
        var result = await lifecycle.EnableAccountAsync(accountId, request.Reason, actor, cancellationToken);
        return result.Match<IActionResult>(Ok, errors => errors.ToProblemResult(HttpContext.TraceIdentifier));
    }

    [HttpPost("/internal/platform/accounts/{accountId:guid}/deletion-review")]
    public async Task<IActionResult> RequestDeletionReview(
        Guid accountId,
        [FromBody] DeletionReviewRequest request,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(request);
        var actor = User.Identity?.Name ?? "service:platform-admin";
        var result = await lifecycle.RequestDeletionReviewAsync(accountId, request.CaseId, actor, cancellationToken);
        return result.Match<IActionResult>(_ => Ok(), errors => errors.ToProblemResult(HttpContext.TraceIdentifier));
    }

    [HttpPost("/internal/platform/accounts/{accountId:guid}/withdraw-contact-verification")]
    public async Task<IActionResult> WithdrawContactVerification(
        Guid accountId,
        [FromBody] WithdrawContactRequest request,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(request);
        var actor = User.Identity?.Name ?? "service:platform-admin";
        var result = await lifecycle.WithdrawContactVerificationAsync(
            accountId, request.ContactId, request.Reason, actor, cancellationToken);
        return result.Match<IActionResult>(v => Ok(v), errors => errors.ToProblemResult(HttpContext.TraceIdentifier));
    }

    [HttpPost("/internal/platform/accounts/{accountId:guid}/close")]
    public async Task<IActionResult> CloseAccount(
        Guid accountId,
        [FromBody] AccountTransitionRequest request,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(request);
        var actor = User.Identity?.Name ?? "service:platform-admin";
        var result = await lifecycle.CloseAccountAsync(accountId, request.Reason, actor, cancellationToken);
        return result.Match<IActionResult>(Ok, errors => errors.ToProblemResult(HttpContext.TraceIdentifier));
    }
}
