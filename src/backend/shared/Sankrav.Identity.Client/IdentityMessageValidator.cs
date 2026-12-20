using System.Text.Json;
using Microsoft.Extensions.Options;
using Sankrav.Identity.Contracts;

namespace Sankrav.Identity.Client;

internal sealed class IdentityMessageValidator(TokenValidation tokens, IOptions<IdentityClientOptions> options)
    : IIdentityMessageValidator
{
    public async Task<Delivery> ValidateEventsAsync(string compactJws, CancellationToken cancellationToken)
    {
        var cfg = options.Value;
        var delivery = await tokens.ValidateAsync(compactJws, "sankrav-events+jwt", cfg.Product,
            ContractJson.Default.Delivery, cancellationToken);
        if (delivery.Iss != cfg.Issuer || delivery.Aud != cfg.Product || !tokens.ValidTimes(delivery.Iat, delivery.Exp)
            || delivery.Events is not { Length: >= 1 and <= Profile.DeliveryLimit })
        {
            throw new IdentityClientException("invalid_token");
        }
        var ids = new HashSet<string>(StringComparer.Ordinal);
        var positions = new HashSet<long>();
        foreach (var item in delivery.Events)
        {
            if (item is null || !Guid.TryParseExact(item.Id, "D", out var eventId) || eventId == Guid.Empty
                || !ids.Add(item.Id)
                || item.Position <= 0 || !positions.Add(item.Position) || !TokenValidation.ValidText(item.Sub)
                || item.OccurredAt <= 0 || item.OccurredAt > delivery.Iat + 60)
            {
                throw new IdentityClientException("invalid_token");
            }
            try
            {
                _ = EventPayloads.Read(item);
            }
            catch (JsonException)
            {
                throw new IdentityClientException("invalid_token");
            }
        }
        return delivery;
    }

    public async Task<Logout> ValidateLogoutAsync(string compactJws, CancellationToken cancellationToken)
    {
        var cfg = options.Value;
        var logout = await tokens.ValidateAsync(compactJws, "logout+jwt", cfg.ClientId,
            ContractJson.Default.Logout, cancellationToken);
        if (logout.Iss != cfg.Issuer || logout.Aud != cfg.ClientId || !tokens.ValidTimes(logout.Iat, logout.Exp)
            || !TokenValidation.ValidText(logout.Jti) || logout.Events is not { Count: 1 }
            || !logout.Events.TryGetValue(Profile.LogoutEvent, out var marker)
            || marker.ValueKind != JsonValueKind.Object || marker.EnumerateObject().Any()
            || (logout.Sub is null && logout.Sid is null)
            || (logout.Sub is not null && !TokenValidation.ValidText(logout.Sub))
            || (logout.Sid is not null && !TokenValidation.ValidText(logout.Sid)))
        {
            throw new IdentityClientException("invalid_token");
        }
        return logout;
    }
}
