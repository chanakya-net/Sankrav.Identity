using System.Security.Cryptography;
using System.Text.Json;
using Sankrav.Identity.Domain.Entities;

namespace Sankrav.Identity.Application.Publishing;

public sealed record PublishingCandidate(
    ClientRegistrationSpec Registration,
    string Issuer,
    string Workload,
    Guid DestinationVersion,
    bool Invitations,
    int InvitationDays,
    bool BoundEnrollment,
    bool SignInAfterSetup,
    bool EventConfirmation,
    string? RegistrationVersion,
    long ProductGeneration,
    Guid ProposerVersion,
    long BaseRevision,
    string Reason,
    string? Evidence = null)
{
    public string Digest() => Convert.ToHexString(SHA256.HashData(JsonSerializer.SerializeToUtf8Bytes(this)));
}
