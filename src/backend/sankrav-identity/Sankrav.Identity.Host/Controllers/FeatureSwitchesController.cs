using ErrorOr;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Options;
using Sankrav.Identity.Application.Common.Options;
using Sankrav.Identity.Application.Features.FeatureSwitches.Commands.UpdateFeatureSwitch;
using Sankrav.Identity.Application.Features.FeatureSwitches.Queries.ListFeatureSwitches;
using Sankrav.Identity.Host.Authentication;
using Sankrav.Identity.Host.Extensions;
using Wolverine;

namespace Sankrav.Identity.Host.Controllers;

public sealed record UpdateFeatureSwitchRequest(bool Enabled, string Reason);

[ApiController]
[IgnoreAntiforgeryToken]
[Authorize(
    AuthenticationSchemes = InternalServiceAuthenticationHandler.SchemeName,
    Policy = InternalServiceAuthenticationHandler.PlatformAdminPolicy)]
[Route("internal/platform/switches")]
public sealed class FeatureSwitchesController(
    IMessageBus bus,
    IOptions<IdentityPlatformOptions> platformOptions) : ControllerBase
{
    [HttpGet]
    public async Task<IActionResult> List(CancellationToken cancellationToken)
    {
        if (!platformOptions.Value.ExposeInternalEndpoints)
        {
            return NotFound();
        }

        var result = await bus.InvokeAsync<ErrorOr<IReadOnlyList<FeatureSwitchDto>>>(
            new ListFeatureSwitchesQuery(),
            cancellationToken);

        return result.ToActionResult(HttpContext.TraceIdentifier, switches => Ok(switches));
    }

    [HttpPut("{name}")]
    public async Task<IActionResult> Update(
        string name,
        [FromBody] UpdateFeatureSwitchRequest request,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(request);
        if (!platformOptions.Value.ExposeInternalEndpoints)
        {
            return NotFound();
        }

        var authenticatedActor = User.Identity?.Name;
        if (string.IsNullOrWhiteSpace(authenticatedActor))
        {
            return Unauthorized();
        }

        var result = await bus.InvokeAsync<ErrorOr<FeatureSwitchDto>>(
            new UpdateFeatureSwitchCommand(name, request.Enabled, authenticatedActor, request.Reason),
            cancellationToken);

        return result.ToActionResult(HttpContext.TraceIdentifier, updated => Ok(updated));
    }
}
