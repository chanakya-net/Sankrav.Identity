using Microsoft.AspNetCore.Identity;

namespace Sankrav.Identity.Infrastructure.Persistence;

public sealed class IdentityApplicationUser : IdentityUser<Guid>
{
    public long SecurityRevision { get; private set; } = 1;
    public long ProfileVersion { get; private set; } = 1;
    public long ContactVersion { get; private set; }
    public string Status { get; private set; } = "pending";
    public string Language { get; private set; } = "en";
    public bool ProtectedRecovery { get; private set; }
    public int LockoutLevel { get; private set; }
    public DateTimeOffset UpdatedAtUtc { get; private set; }
    public DateTimeOffset? PasswordEnrolledAtUtc { get; private set; }
    public DateTimeOffset? PasswordRevokedAtUtc { get; private set; }
    public DateTimeOffset? PolicyAcceptedAtUtc { get; private set; }
    public string? DisplayName { get; set; }
    public string? GivenName { get; set; }
    public string? FamilyName { get; set; }
    public DateTimeOffset CreatedAtUtc { get; set; }
}
