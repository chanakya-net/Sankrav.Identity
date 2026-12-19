using ErrorOr;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Options;
using Sankrav.Identity.Application.Common.Interfaces;
using Sankrav.Identity.Application.Common.Options;
using Sankrav.Identity.Application.Features.Delivery.Commands.SendNotification;
using Sankrav.Identity.Domain.Enums;
using Sankrav.Identity.Host.Authentication;
using Sankrav.Identity.Host.Extensions;
using Sankrav.Identity.Infrastructure.Serialization;
using Wolverine;
using IdentityDeliveryOptions = Sankrav.Identity.Infrastructure.Delivery.DeliveryOptions;

namespace Sankrav.Identity.Host.Controllers;

public sealed record SendEmailRequest(string Recipient, string Subject, string Body);
public sealed record SendSmsRequest(string Recipient, string Body);
public sealed record SendMessageResponse(Guid Id);

[ApiController]
[IgnoreAntiforgeryToken]
[Authorize(
    AuthenticationSchemes = InternalServiceAuthenticationHandler.SchemeName,
    Policy = InternalServiceAuthenticationHandler.TestSinkPolicy)]
[Route("internal/test-sink")]
public sealed class TestDeliverySinkController(
    IMessageBus bus,
    ICapturedMessageReader reader,
    IHostEnvironment environment,
    IOptions<IdentityDeliveryOptions> deliveryOptions,
    IOptions<IdentityPlatformOptions> platformOptions) : ControllerBase
{
    [HttpPost("email")]
    public async Task<IActionResult> SendEmail(
        [FromBody] SendEmailRequest request,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(request);
        if (!IsAllowedEnvironment())
        {
            return NotFound();
        }

        var result = await bus.InvokeAsync<ErrorOr<Guid>>(
            new SendEmailCommand(
                request.Recipient,
                request.Subject,
                request.Body,
                HttpContext.TraceIdentifier),
            cancellationToken);

        return result.ToActionResult(
            HttpContext.TraceIdentifier,
            id => Accepted(new SendMessageResponse(id)));
    }

    [HttpPost("sms")]
    public async Task<IActionResult> SendSms(
        [FromBody] SendSmsRequest request,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(request);
        if (!IsAllowedEnvironment())
        {
            return NotFound();
        }

        var result = await bus.InvokeAsync<ErrorOr<Guid>>(
            new SendSmsCommand(request.Recipient, request.Body, HttpContext.TraceIdentifier),
            cancellationToken);

        return result.ToActionResult(
            HttpContext.TraceIdentifier,
            id => Accepted(new SendMessageResponse(id)));
    }

    [HttpGet("messages")]
    public async Task<IActionResult> ListMessages(
        [FromQuery] DeliveryChannel? channel,
        [FromQuery] int limit = 50,
        CancellationToken cancellationToken = default)
    {
        if (!IsAllowedEnvironment())
        {
            return NotFound();
        }

        var messages = await reader.ListAsync(channel, limit, cancellationToken);
        var payload = messages
            .Select(m => new DeliveryMessagePayload(
                m.Id,
                m.Channel.ToString(),
                m.Recipient,
                m.Subject,
                m.Body,
                m.Status.ToString(),
                m.AttemptCount,
                m.CorrelationId,
                m.CreatedAtUtc))
            .ToList();

        return Ok(payload);
    }

    private bool IsAllowedEnvironment() =>
        platformOptions.Value.ExposeInternalEndpoints
        && deliveryOptions.Value.EnableTestSinkApi
        && !environment.IsProduction()
        && (environment.IsDevelopment()
            || environment.IsEnvironment("Testing")
            || environment.IsEnvironment("Local"));
}
