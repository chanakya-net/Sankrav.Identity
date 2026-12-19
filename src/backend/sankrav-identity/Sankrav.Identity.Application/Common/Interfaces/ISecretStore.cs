using ErrorOr;

namespace Sankrav.Identity.Application.Common.Interfaces;

public interface ISecretStore
{
    Task<ErrorOr<string>> GetSecretAsync(string secretName, CancellationToken cancellationToken);
    Task<ErrorOr<Success>> SetSecretAsync(string secretName, string value, CancellationToken cancellationToken);
    Task<bool> SecretExistsAsync(string secretName, CancellationToken cancellationToken);
    Task<bool> IsHealthyAsync(CancellationToken cancellationToken);
}
