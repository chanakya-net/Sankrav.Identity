using System.Text.Json;
using Sankrav.Identity.Application.Oidc;
using Sankrav.Identity.Contracts;
using Sankrav.Identity.Domain.Common.Errors;
using Sankrav.Identity.Domain.Entities;

namespace Sankrav.Identity.Application.Unit.Tests;

public sealed class OidcApplicationPolicyTests
{
    private static readonly DateTimeOffset Now = new(2026, 12, 19, 12, 0, 0, TimeSpan.Zero);

    private static ClientRegistration CreateClient(params string[] scopes) =>
        ClientRegistration.Create(
            new ClientRegistrationSpec(
                "10000000-0000-0000-0000-000000000001",
                "stub-web",
                "stub",
                "web",
                "local",
                ClientRegistration.ConfidentialType,
                "Sankrav Stub Web",
                ["https://stub.sankrav.test/signin-callback"],
                ["https://stub.sankrav.test/signout-callback"],
                null,
                null,
                scopes,
                ["stub-web"],
                "identity-platform",
                false,
                "system:seed"),
            Now).Value;

    [Theory]
    [InlineData(false, false, null, InteractionOutcome.RequireMfaEnrollment)]
    [InlineData(true, false, null, InteractionOutcome.RequireStepUp)]
    [InlineData(true, true, null, InteractionOutcome.AllowIssue)]
    [InlineData(false, false, "none", InteractionOutcome.RejectUnmetRequirements)]
    public void MandatoryCustomerMfaRequiresActualSecondFactor(
        bool enrolled,
        bool verified,
        string? prompt,
        InteractionOutcome expected)
    {
        var state = new AuthenticatedCookieState(Guid.NewGuid(), "sid", Now,
            verified ? ["password", "totp", "mfa"] : ["password"], 1, true, TwoFactorEnabled: enrolled);
        var request = new InteractionRequest(prompt, null, [], false, null, null, MandatoryMfa: true);
        Assert.Equal(expected, AuthorizationInteractionPolicy.Evaluate(request, state, Now));
    }

    [Fact]
    public void SubjectAndSessionProviders_ReturnStableSubjectsAndDistinctSessions()
    {
        var subjectProvider = new ImmutableSubjectProvider();
        var id = Guid.Parse("20000000-0000-0000-0000-000000000001");
        Assert.Equal("20000000-0000-0000-0000-000000000001", subjectProvider.GetSubject(id));
        Assert.Throws<ArgumentException>(() => subjectProvider.GetSubject(Guid.Empty));

        var sessionProvider = new MinimalSessionProvider();
        var s1 = sessionProvider.IssueOrResume(id, Now, ["Password", "password"]);
        var s2 = sessionProvider.IssueOrResume(id, Now, ["otp"]);
        var resumed = sessionProvider.IssueOrResume(id, Now, ["otp"], s1.SessionId);

        Assert.NotEqual(s1.SessionId, s2.SessionId);
        Assert.Equal(s1.SessionId, resumed.SessionId);
        Assert.Equal(["password"], s1.Amr);
        Assert.Throws<ArgumentException>(() => sessionProvider.IssueOrResume(Guid.Empty, Now, ["otp"]));
        Assert.Throws<ArgumentException>(() => sessionProvider.IssueOrResume(id, Now, []));
    }

    [Fact]
    public void ClaimsBuilder_EnforcesScopeGatingExplicitVerificationAndForbiddenClaimsGuard()
    {
        var builder = new OidcClaimsBuilder(new ImmutableSubjectProvider());
        var accountId = Guid.Parse("20000000-0000-0000-0000-000000000002");
        var session = new ProviderSession("sid-1", Now, ["otp"]);
        var client = CreateClient("openid", "profile", "email");

        // Unverified email and phone are NEVER emitted as verified; phone scope not permitted on client.
        var unverifiedAccount = new AccountClaimsSnapshot(
            accountId,
            3,
            "Bob",
            "bob@sankrav.test",
            EmailVerified: false,
            "+15550100002",
            PhoneNumberVerified: true);

        var onlyOpenId = builder.Build(
            unverifiedAccount,
            session,
            client,
            new HashSet<string>(["openid"], StringComparer.Ordinal));
        Assert.False(onlyOpenId.IsError);
        Assert.Equal(accountId.ToString("D"), onlyOpenId.Value.Subject);
        Assert.Equal("sid-1", onlyOpenId.Value.SessionId);
        Assert.Equal(3, onlyOpenId.Value.SecurityRevision);
        Assert.Null(onlyOpenId.Value.Name);
        Assert.Null(onlyOpenId.Value.Email);
        Assert.Null(onlyOpenId.Value.EmailVerified);
        Assert.Null(onlyOpenId.Value.PhoneNumber);

        var requestedAll = builder.Build(
            unverifiedAccount,
            session,
            client,
            new HashSet<string>(["openid", "profile", "email", "phone"], StringComparer.Ordinal));
        Assert.False(requestedAll.IsError);
        Assert.Equal("Bob", requestedAll.Value.Name);
        Assert.Null(requestedAll.Value.Email);
        Assert.Null(requestedAll.Value.EmailVerified);
        Assert.Null(requestedAll.Value.PhoneNumber);

        var verifiedAccount = unverifiedAccount with { EmailVerified = true };
        var fullClient = CreateClient("openid", "profile", "email", "phone");
        var verifiedResult = builder.Build(
            verifiedAccount,
            session,
            fullClient,
            new HashSet<string>(["openid", "profile", "email", "phone"], StringComparer.Ordinal));
        Assert.False(verifiedResult.IsError);
        Assert.Equal("bob@sankrav.test", verifiedResult.Value.Email);
        Assert.True(verifiedResult.Value.EmailVerified);
        Assert.Equal("+15550100002", verifiedResult.Value.PhoneNumber);
        Assert.True(verifiedResult.Value.PhoneNumberVerified);

        var badRev = builder.Build(
            verifiedAccount with { SecurityRevision = 0 },
            session,
            fullClient,
            new HashSet<string>(["openid"], StringComparer.Ordinal));
        Assert.Equal(Errors.Oidc.StaleRevisionCode, badRev.FirstError.Code);

        var missingOpenId = builder.Build(
            verifiedAccount,
            session,
            fullClient,
            new HashSet<string>(["profile"], StringComparer.Ordinal));
        Assert.Equal(Errors.Oidc.InvalidProtocolRequestCode, missingOpenId.FirstError.Code);
    }

    [Theory]
    [InlineData("tenant")]
    [InlineData("role")]
    [InlineData("roles")]
    [InlineData("membership")]
    [InlineData("subscription")]
    [InlineData("licence")]
    [InlineData("license")]
    [InlineData("admin")]
    [InlineData("shop_id")]
    [InlineData("workshop_id")]
    public void ForbiddenClaimsGuard_BlocksBusinessAndAdminClaims(string forbiddenClaim)
    {
        Assert.True(OidcClaimsBuilder.IsForbiddenClaim(forbiddenClaim));
        var guard = OidcClaimsBuilder.GuardClaimTypes(["sub", "sid", forbiddenClaim]);
        Assert.True(guard.IsError);
        Assert.Equal(Errors.Oidc.ForbiddenClaimAttemptCode, guard.FirstError.Code);
        Assert.False(OidcClaimsBuilder.GuardClaimTypes(["sub", "sid", "auth_time", "amr", "security_revision"]).IsError);
    }

    [Fact]
    public void AuthorizationInteractionPolicy_EnforcesPromptMaxAgeMethodAndVerifiedEmailHooks()
    {
        var cookie = new AuthenticatedCookieState(
            Guid.NewGuid(),
            "sid-1",
            Now.AddMinutes(-2),
            ["password"],
            1,
            EmailVerified: false);

        // No cookie
        Assert.Equal(
            InteractionOutcome.RequireFreshSignIn,
            AuthorizationInteractionPolicy.Evaluate(new InteractionRequest(null, null, [], false, null, null), null, Now));
        Assert.Equal(
            InteractionOutcome.RejectInteractionRequired,
            AuthorizationInteractionPolicy.Evaluate(new InteractionRequest("none", null, [], false, null, null), null, Now));

        // prompt=login forces fresh sign-in even with valid cookie
        Assert.Equal(
            InteractionOutcome.RequireFreshSignIn,
            AuthorizationInteractionPolicy.Evaluate(new InteractionRequest("login", null, [], false, null, null), cookie, Now));

        // max_age exceeded (enforced against real auth_time even if reauth marker is present)
        Assert.Equal(
            InteractionOutcome.RequireFreshSignIn,
            AuthorizationInteractionPolicy.Evaluate(new InteractionRequest(null, 60, [], false, null, null), cookie, Now));
        Assert.Equal(
            InteractionOutcome.RequireFreshSignIn,
            AuthorizationInteractionPolicy.Evaluate(
                new InteractionRequest(null, 60, [], false, null, null, ReauthenticatedAfterUtc: Now.AddMinutes(-3)),
                cookie,
                Now));
        Assert.Equal(
            InteractionOutcome.AllowIssue,
            AuthorizationInteractionPolicy.Evaluate(
                new InteractionRequest(null, 0, [], false, null, null, ReauthenticatedAfterUtc: Now.AddMinutes(-3)),
                cookie,
                Now));
        Assert.Equal(
            InteractionOutcome.AllowIssue,
            AuthorizationInteractionPolicy.Evaluate(new InteractionRequest(null, 300, [], false, null, null), cookie, Now));

        // Required method hook
        Assert.Equal(
            InteractionOutcome.RequireFreshSignIn,
            AuthorizationInteractionPolicy.Evaluate(new InteractionRequest(null, null, ["mfa"], false, null, null), cookie, Now));
        Assert.Equal(
            InteractionOutcome.AllowIssue,
            AuthorizationInteractionPolicy.Evaluate(new InteractionRequest(null, null, ["password"], false, null, null), cookie, Now));

        // Required verified email hook
        Assert.Equal(
            InteractionOutcome.RequireVerifiedEmail,
            AuthorizationInteractionPolicy.Evaluate(new InteractionRequest(null, null, [], true, "u@sankrav.test", "en"), cookie, Now));
        Assert.Equal(
            InteractionOutcome.RejectContactRequired,
            AuthorizationInteractionPolicy.Evaluate(new InteractionRequest("none", null, [], true, null, null), cookie, Now));
        Assert.Equal(
            InteractionOutcome.AllowIssue,
            AuthorizationInteractionPolicy.Evaluate(
                new InteractionRequest(null, null, [], true, null, null),
                cookie with { EmailVerified = true },
                Now));
    }

    [Theory]
    [InlineData("invalid_client", 401, ProtocolErrorMapper.InvalidClient)]
    [InlineData("client_disabled", 503, ProtocolErrorMapper.Unavailable)]
    [InlineData("temporarily_unavailable", 503, ProtocolErrorMapper.Unavailable)]
    [InlineData("login_required", 400, ProtocolErrorMapper.InteractionRequired)]
    [InlineData("contact_required", 400, ProtocolErrorMapper.ContactRequired)]
    [InlineData("stale_evidence", 400, ProtocolErrorMapper.StaleEvidence)]
    [InlineData("over_limit", 429, ProtocolErrorMapper.OverLimit)]
    [InlineData("unsupported_grant_type", 400, ProtocolErrorMapper.InvalidProof)]
    [InlineData("invalid_grant", 400, ProtocolErrorMapper.InvalidProof)]
    [InlineData("invalid_request", 400, ProtocolErrorMapper.InvalidProof)]
    public void ProtocolErrorMapper_ProducesStage1ProblemEnvelopes(string raw, int expectedStatus, string expectedCode)
    {
        var mapped = ProtocolErrorMapper.MapOAuthError(raw, "trace-123");
        Assert.Equal(expectedStatus, mapped.HttpStatusCode);
        Assert.Equal(expectedCode, mapped.Problem.Code);
        Assert.Equal("trace-123", mapped.Problem.TraceId);

        var json = JsonSerializer.Serialize(mapped.Problem, ContractJson.Default.Problem);
        var roundTrip = JsonSerializer.Deserialize(json, ContractJson.Default.Problem);
        Assert.Equal(expectedCode, roundTrip?.Code);
    }
}
