namespace Sankrav.Identity.Domain.Entities;

public sealed class SessionClientBinding
{
    private SessionClientBinding()
    {
    }

    public string SessionId { get; private set; } = string.Empty;
    public string ClientId { get; private set; } = string.Empty;
    public string Product { get; private set; } = string.Empty;
    public Guid Subject { get; private set; }
    public DateTimeOffset AuthTimeUtc { get; private set; }
    public string Amr { get; private set; } = string.Empty;
    public long SecurityRevision { get; private set; }
    public bool LogoutDeliveryNeeded { get; private set; } = true;
    public DateTimeOffset CreatedAtUtc { get; private set; }
    public DateTimeOffset LastIssuedAtUtc { get; private set; }
    public DateTimeOffset? RevokedAtUtc { get; private set; }
}
