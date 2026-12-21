using System.Buffers.Text;
using System.Diagnostics.CodeAnalysis;
using System.Text.Json;

namespace Sankrav.Identity.Contracts;

public sealed record InvitationReference(Guid InvitationId, long Version, string Workspace)
{
    public bool IsValid() => InvitationId != Guid.Empty && Version > 0
        && Workspace is { Length: > 0 and <= 128 }
        && Workspace.All(c => char.IsAsciiLetterOrDigit(c) || c is '-' or ':' or '_' or '.');
}

public sealed record RegisterInvitation(InvitationReference Offer, string Email, DateTimeOffset Expires, string ReturnKey)
{
    public override string ToString() => nameof(RegisterInvitation);
}

public sealed record InvitationLookup(InvitationReference Offer, Guid ChallengeId)
{
    public bool IsValid() => Offer?.IsValid() == true && ChallengeId != Guid.Empty;
}

public sealed record InvitationStatus(InvitationReference Offer, Guid ChallengeId, string Delivery, string? MaskedEmail = null)
{
    public override string ToString() => nameof(InvitationStatus);
}

public sealed record InvitationHandoff(InvitationLookup Invitation, string Token)
{
    public override string ToString() => nameof(InvitationHandoff);

    public bool IsValid() => Invitation?.IsValid() == true
        && Token is { Length: 43 } && Token.All(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_');

    public string Encode()
    {
        if (!IsValid())
        {
            throw new InvalidOperationException("Invalid invitation handoff.");
        }
        return Base64Url.EncodeToString(JsonSerializer.SerializeToUtf8Bytes(this, ContractJson.Default.InvitationHandoff));
    }

    public static bool TryDecode(string? value, [NotNullWhen(true)] out InvitationHandoff? handoff)
    {
        handoff = null;
        if (value is not { Length: > 0 and <= 1024 } || !value.All(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_'))
        {
            return false;
        }
        try
        {
            var bytes = Base64Url.DecodeFromChars(value);
            var parsed = JsonSerializer.Deserialize(bytes, ContractJson.Default.InvitationHandoff);
            if (parsed?.IsValid() != true || Base64Url.EncodeToString(bytes) != value)
            {
                return false;
            }
            handoff = parsed;
            return true;
        }
        catch (Exception error) when (error is FormatException or JsonException)
        {
            return false;
        }
    }
}

public sealed record ResolveInvitation(InvitationHandoff Handoff, string Subject, string Sid, long SecurityRevision)
{
    public override string ToString() => nameof(ResolveInvitation);
}

public sealed record InvitationEvidence(
    InvitationLookup Invitation,
    string Issuer,
    string Subject,
    string Sid,
    long SecurityRevision,
    long ContactVersion,
    DateTimeOffset Expires)
{
    public override string ToString() => nameof(InvitationEvidence);
}
