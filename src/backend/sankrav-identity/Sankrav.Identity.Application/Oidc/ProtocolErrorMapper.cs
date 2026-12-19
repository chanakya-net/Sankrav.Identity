using Sankrav.Identity.Contracts;

namespace Sankrav.Identity.Application.Oidc;

public sealed record MappedProtocolError(int HttpStatusCode, string OAuthError, Problem Problem);

public static class ProtocolErrorMapper
{
    public const string InteractionRequired = "interaction_required";
    public const string ContactRequired = "contact_required";
    public const string Unavailable = "unavailable";
    public const string OverLimit = "over_limit";
    public const string InvalidProof = "invalid_proof";
    public const string StaleEvidence = "stale_evidence";
    public const string InvalidClient = "invalid_client";

    public static MappedProtocolError MapOAuthError(string? oauthError, string traceId)
    {
        var safeTrace = string.IsNullOrWhiteSpace(traceId) ? "unavailable" : traceId.Trim();
        return (oauthError ?? string.Empty).Trim().ToLowerInvariant() switch
        {
            "invalid_client" or "unauthorized_client" =>
                new MappedProtocolError(401, "invalid_client", new Problem(InvalidClient, safeTrace)),
            "temporarily_unavailable" or "server_error" or "client_disabled" or "unavailable" =>
                new MappedProtocolError(503, "temporarily_unavailable", new Problem(Unavailable, safeTrace)),
            "login_required" or "interaction_required" or "consent_required" =>
                new MappedProtocolError(400, "interaction_required", new Problem(InteractionRequired, safeTrace)),
            "unmet_authentication_requirements" =>
                new MappedProtocolError(400, "unmet_authentication_requirements", new Problem(InteractionRequired, safeTrace)),
            "contact_required" =>
                new MappedProtocolError(400, "contact_required", new Problem(ContactRequired, safeTrace)),
            "stale_evidence" =>
                new MappedProtocolError(400, "invalid_grant", new Problem(StaleEvidence, safeTrace)),
            "too_many_requests" or "over_limit" =>
                new MappedProtocolError(429, "temporarily_unavailable", new Problem(OverLimit, safeTrace)),
            "unsupported_grant_type" =>
                new MappedProtocolError(400, "unsupported_grant_type", new Problem(InvalidProof, safeTrace)),
            "invalid_grant" or "invalid_token" =>
                new MappedProtocolError(400, "invalid_grant", new Problem(InvalidProof, safeTrace)),
            _ =>
                new MappedProtocolError(400, "invalid_request", new Problem(InvalidProof, safeTrace)),
        };
    }
}
