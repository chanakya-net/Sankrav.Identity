using ErrorOr;
using Sankrav.Identity.Domain.Enums;

namespace Sankrav.Identity.Application.Common.Interfaces;

public sealed record DatabaseSchemaProbeResult(bool Connected, bool ExpectedMigrationPresent);

public interface IDatabaseReadinessProbe
{
    Task<DatabaseSchemaProbeResult> CheckAsync(
        string? expectedMigrationId,
        CancellationToken cancellationToken);
}

public interface IKeyRingHealthProbe
{
    bool IsHealthy { get; }

    Task<bool> CheckRuntimeHealthAsync(CancellationToken cancellationToken);
}

public interface IKeyMaterialHealthProbe
{
    bool IsHealthy { get; }
}

public interface IServiceCredentialProvider
{
    long RotationVersion { get; }

    Task<ErrorOr<string>> GetCredentialAsync(
        ServiceCredentialPurpose purpose,
        string scope,
        CancellationToken cancellationToken);

    Task<ErrorOr<Success>> RotateCredentialAsync(
        ServiceCredentialPurpose purpose,
        string scope,
        string newSecretValue,
        CancellationToken cancellationToken);
}
