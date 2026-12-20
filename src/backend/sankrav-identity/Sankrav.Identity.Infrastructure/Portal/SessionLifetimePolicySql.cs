namespace Sankrav.Identity.Infrastructure.Portal;

public static class SessionLifetimePolicySql
{
    // The strictest generation effective during this session is retained across subsequent loosening.
    // Queries using this fragment alias the provider session row as ps.
    public const string Expiry = """
        ps.created_at_utc + make_interval(hours => (
          SELECT min(p.max_age_hours) FROM public.identity_session_lifetime_policy p
          WHERE p.effective_at >= ps.created_at_utc OR p.generation = (
            SELECT generation FROM public.identity_session_lifetime_policy
            WHERE effective_at <= ps.created_at_utc ORDER BY effective_at DESC,generation DESC LIMIT 1)))
        """;
}
