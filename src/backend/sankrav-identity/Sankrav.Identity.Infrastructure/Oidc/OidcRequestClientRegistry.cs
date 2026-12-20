using Sankrav.Identity.Application.Oidc;
using Sankrav.Identity.Domain.Entities;

namespace Sankrav.Identity.Infrastructure.Oidc;

// The provider's authoritative admission snapshot is shared with the library's scoped application store.
public sealed class OidcRequestClientRegistry(IClientRegistryReader registry)
{
    public ClientRegistration? Accepted { get; set; }

    public ValueTask<ClientAdmission?> FindForAdmissionAsync(string clientId, CancellationToken cancellationToken) =>
        registry.FindForAdmissionAsync(clientId, cancellationToken);

    public ValueTask<ClientRegistration?> FindByClientIdAsync(string identifier, CancellationToken cancellationToken) =>
        Accepted is { } validated && string.Equals(validated.ClientId, identifier, StringComparison.Ordinal)
            ? ValueTask.FromResult<ClientRegistration?>(validated)
            : registry.FindByClientIdAsync(identifier, cancellationToken);

    public ValueTask<ClientRegistration?> FindByApplicationIdAsync(string identifier, CancellationToken cancellationToken) =>
        Accepted is { } validated && string.Equals(validated.ApplicationId, identifier, StringComparison.Ordinal)
            ? ValueTask.FromResult<ClientRegistration?>(validated)
            : registry.FindByApplicationIdAsync(identifier, cancellationToken);
}
