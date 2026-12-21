using Sankrav.Identity.Contracts;

namespace Sankrav.Identity.Application.Invitations;

public interface IProductInvitationService
{
    Task<InvitationStatus?> RegisterAsync(string product, string clientId, RegisterInvitation input, CancellationToken ct);
    Task<InvitationStatus?> CancelOfferAsync(string product, string clientId, InvitationReference offer, CancellationToken ct);
    Task<InvitationStatus?> CancelAsync(string product, string clientId, InvitationLookup input, CancellationToken ct);
    Task<InvitationStatus?> StatusAsync(string product, string clientId, InvitationLookup input, CancellationToken ct);
    Task<InvitationEvidence?> ResolveAsync(string product, string clientId, ResolveInvitation input, CancellationToken ct);
}
