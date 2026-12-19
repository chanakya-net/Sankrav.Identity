using Microsoft.AspNetCore.Identity;

namespace Sankrav.Identity.Infrastructure.Persistence;

public sealed class IdentityApplicationUser : IdentityUser<Guid>
{
    public long SecurityRevision { get; set; } = 1;
    public string? DisplayName { get; set; }
    public DateTimeOffset CreatedAtUtc { get; set; }
}
