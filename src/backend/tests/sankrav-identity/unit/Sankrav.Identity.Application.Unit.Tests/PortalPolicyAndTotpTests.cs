using Microsoft.Extensions.Options;
using Sankrav.Identity.Application.Accounts;
using Sankrav.Identity.Application.Oidc;
using Sankrav.Identity.Application.Portal;
using Sankrav.Identity.Domain.Common.Errors;

namespace Sankrav.Identity.Application.Unit.Tests;

public sealed class PortalPolicyAndTotpTests
{
    private static readonly DateTimeOffset Now = new(2026, 12, 19, 12, 0, 0, TimeSpan.Zero);

    private static PortalLocalizer CreateLocalizer() => new(Options.Create(new PortalOptions()));

    [Fact]
    public void TotpAlgorithm_EnforcesDriftReplayAndFormatsKeysAndRecoveryCodes()
    {
        var secret = TotpAlgorithm.GenerateSecretBase32();
        Assert.True(secret.Length >= 32);
        Assert.True(TotpAlgorithm.TryBase32Decode(secret, out var keyBytes));
        Assert.Equal(20, keyBytes.Length);
        Assert.Contains(" ", TotpAlgorithm.FormatKeyForDisplay(secret), StringComparison.Ordinal);

        var uri = TotpAlgorithm.BuildOtpAuthUri("Sankrav Account", "a***e@sankrav.test", secret);
        Assert.StartsWith("otpauth://totp/", uri, StringComparison.Ordinal);
        Assert.Contains($"secret={secret}", uri, StringComparison.Ordinal);
        Assert.Contains("digits=6", uri, StringComparison.Ordinal);
        Assert.Contains("period=30", uri, StringComparison.Ordinal);

        var currentStep = Now.ToUnixTimeSeconds() / 30;
        var codeNow = TotpAlgorithm.ComputeCode(keyBytes, currentStep);
        var codePrev = TotpAlgorithm.ComputeCode(keyBytes, currentStep - 1);
        var codeNext = TotpAlgorithm.ComputeCode(keyBytes, currentStep + 1);
        var codeTooOld = TotpAlgorithm.ComputeCode(keyBytes, currentStep - 2);
        var codeTooNew = TotpAlgorithm.ComputeCode(keyBytes, currentStep + 2);

        Assert.True(TotpAlgorithm.TryVerifyCode(secret, codeNow, Now, null, out var matched));
        Assert.Equal(currentStep, matched);
        // Replay of the same step must be rejected.
        Assert.False(TotpAlgorithm.TryVerifyCode(secret, codeNow, Now, matched, out _));
        // One step drift either way accepted when newer than lastUsedStep.
        Assert.True(TotpAlgorithm.TryVerifyCode(secret, codePrev, Now, null, out var prevMatched));
        Assert.Equal(currentStep - 1, prevMatched);
        Assert.True(TotpAlgorithm.TryVerifyCode(secret, codeNext, Now, matched, out var nextMatched));
        Assert.Equal(currentStep + 1, nextMatched);
        // Outside +-1 drift rejected.
        Assert.False(TotpAlgorithm.TryVerifyCode(secret, codeTooOld, Now, null, out _));
        Assert.False(TotpAlgorithm.TryVerifyCode(secret, codeTooNew, Now, null, out _));
        Assert.False(TotpAlgorithm.TryVerifyCode(secret, "12ab56", Now, null, out _));
        Assert.False(TotpAlgorithm.TryVerifyCode("INVALID!!!", codeNow, Now, null, out _));

        var recovery = TotpAlgorithm.GenerateRecoveryCodes(10);
        Assert.Equal(10, recovery.Length);
        Assert.Equal(10, recovery.Distinct(StringComparer.Ordinal).Count());
        Assert.All(recovery, c => Assert.Equal(10, TotpAlgorithm.NormalizeRecoveryCode(c).Length));
    }

    [Fact]
    public void InlineQrSvgRenderer_ProducesDeterministicSelfContainedVectorMarkup()
    {
        var secret = TotpAlgorithm.GenerateSecretBase32();
        var uri = TotpAlgorithm.BuildOtpAuthUri("Sankrav Account", "alice@sankrav.test", secret);
        var svg1 = InlineQrSvgRenderer.RenderSvg(uri, "QR <test>");
        var svg2 = InlineQrSvgRenderer.RenderSvg(uri, "QR <test>");
        Assert.Equal(svg1, svg2);
        Assert.StartsWith("<svg ", svg1, StringComparison.Ordinal);
        Assert.EndsWith("</svg>", svg1, StringComparison.Ordinal);
        Assert.Contains("aria-label=\"QR &lt;test&gt;\"", svg1, StringComparison.Ordinal);
        Assert.DoesNotContain("<script", svg1, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("<image", svg1, StringComparison.OrdinalIgnoreCase);

        // Long payload (version 7+ with version info blocks) also renders cleanly.
        var longPayload = new string('A', 170);
        var longSvg = InlineQrSvgRenderer.RenderSvg(longPayload);
        Assert.StartsWith("<svg ", longSvg, StringComparison.Ordinal);
    }

    [Fact]
    public void FreshProofPolicy_EnforcesFiveMinuteBoundaryAndAssuranceMatrix()
    {
        var matrix = FreshProofPolicy.AssuranceMatrix(300);
        Assert.Equal(9, matrix.Count);

        var recentSession = new AuthenticatedCookieState(
            Guid.NewGuid(), "sid-1", Now.AddSeconds(-300), ["password"], 1, true, TwoFactorEnabled: false);
        Assert.False(FreshProofPolicy.Evaluate(SensitiveOperation.ChangePassword, recentSession, Now, 300).IsError);

        var staleSession = recentSession with { AuthTimeUtc = Now.AddSeconds(-301) };
        Assert.Equal(
            Errors.Portal.FreshProofRequired,
            FreshProofPolicy.Evaluate(SensitiveOperation.ChangePassword, staleSession, Now, 300).FirstError);

        Assert.Equal(
            Errors.Portal.FreshProofRequired,
            FreshProofPolicy.Evaluate(SensitiveOperation.ChangePassword, null, Now, 300).FirstError);

        // When MFA is enrolled, password-only session must step up for password/factor/contact removal.
        var mfaWithoutSecondFactor = recentSession with { TwoFactorEnabled = true, Amr = ["password"] };
        Assert.Equal(
            Errors.Portal.StrongerProofRequired,
            FreshProofPolicy.Evaluate(SensitiveOperation.RemoveAuthenticator, mfaWithoutSecondFactor, Now, 300).FirstError);
        Assert.False(
            FreshProofPolicy.Evaluate(SensitiveOperation.SignOutEverywhere, mfaWithoutSecondFactor, Now, 300).IsError);

        var mfaWithSecondFactor = mfaWithoutSecondFactor with { Amr = ["password", "totp", "mfa"] };
        Assert.False(
            FreshProofPolicy.Evaluate(SensitiveOperation.RemoveAuthenticator, mfaWithSecondFactor, Now, 300).IsError);
    }

    [Theory]
    [InlineData("phone", "Phone", "phone")]
    [InlineData("password", "password", "totp", "mfa", "password")]
    [InlineData("phone", "Phone", "mfa", "phone", "totp")]
    [InlineData("passkey", "password", "passkey")]
    [InlineData("password", "password", "password")]
    [InlineData("totp", "totp", "totp", "mfa")]
    [InlineData("", "")]
    public void RecentSignIn_UsesTheFirstFactorInAnyOrderAndNeverInventsOne(string factor, string method, params string[] methods)
    {
        var session = new AuthenticatedCookieState(Guid.NewGuid(), "sid-1", Now, methods, 4, true, AccountLanguage: "ta-IN");

        var recent = FreshProofPolicy.RecentSignIn(session);

        Assert.Equal(factor, FreshProofPolicy.FirstFactor(methods));
        Assert.Equal(new Authentication(session.AccountId, 4, method, Now, SessionId: "sid-1", Language: "ta-IN"), recent);
    }

    [Fact]
    public void PortalLocalizer_NegotiatesPriorityLoadsLazilyAndRendersAllNineLocales()
    {
        var localizer = CreateLocalizer();
        Assert.Equal(9, localizer.SupportedLocales.Count);
        Assert.Equal("en-IN", localizer.DefaultLocale);
        Assert.Equal(0, localizer.LoadedCultureCount);

        // Priority: request hint -> account language -> browser Accept-Language -> default.
        Assert.Equal("ta-IN", localizer.Negotiate("ta", "hi-IN", "te-IN,en;q=0.8"));
        Assert.Equal("hi-IN", localizer.Negotiate("fr-FR", "hi", "te-IN,en;q=0.8"));
        Assert.Equal("te-IN", localizer.Negotiate(null, null, "fr-FR;q=0.9, te-IN;q=0.8, hi-IN;q=0.5"));
        Assert.Equal("en-IN", localizer.Negotiate("xx-YY", "zz", "de-DE;q=0.9"));

        string[] criticalKeys =
        [
            "brand.name", "signin.title", "continue.title", "create.title", "verify.title",
            "forgot.title", "mfa.title", "addemail.title", "personal.title", "security.title",
            "devices.title", "review.title", "devices.unavailable", "security.passkeys.off",
        ];

        foreach (var opt in localizer.SupportedLocales)
        {
            Assert.True(localizer.IsSupported(opt.Code));
            Assert.False(localizer.IsRightToLeft(opt.Code));
            foreach (var key in criticalKeys)
            {
                var value = localizer.GetString(opt.Code, key);
                Assert.False(string.IsNullOrWhiteSpace(value), $"Missing {key} for {opt.Code}");
                Assert.NotEqual(key, value);
            }

            // SMS length check and link/code suffix invariants across all 9 locales.
            var sms = localizer.RenderNotification(opt.Code, NotificationTemplateKind.PhoneOtpSms, "123456");
            Assert.EndsWith("123456", sms, StringComparison.Ordinal);
            Assert.True(sms.Length <= 70, $"SMS too long ({sms.Length}) for {opt.Code}: {sms}");

            var enroll = localizer.RenderNotification(
                opt.Code,
                NotificationTemplateKind.EnrollmentEmail,
                "654321",
                "https://accounts.sankrav.test/Account/Verify#Enrollment.abc.def");
            var lines = enroll.Split('\n');
            Assert.Equal(2, lines.Length);
            Assert.EndsWith("654321", lines[0], StringComparison.Ordinal);
            Assert.EndsWith(".def", lines[1], StringComparison.Ordinal);

            foreach (var kind in Enum.GetValues<NotificationTemplateKind>())
            {
                var rendered = localizer.RenderNotification(opt.Code, kind, "123456", "https://accounts.sankrav.test/x");
                Assert.False(string.IsNullOrWhiteSpace(rendered));
            }
        }

        Assert.Equal(9, localizer.LoadedCultureCount);
    }

    [Fact]
    public void InteractionPolicy_EnforcesContinueAsSharedDeviceAndStepUp()
    {
        var baseCookie = new AuthenticatedCookieState(
            Guid.NewGuid(),
            "sid-1",
            Now.AddMinutes(-1),
            ["password"],
            1,
            EmailVerified: true,
            HasActiveClientBinding: false,
            TwoFactorEnabled: true);

        // New client without binding must prompt Continue As (never silent).
        Assert.Equal(
            InteractionOutcome.RequireContinueAs,
            AuthorizationInteractionPolicy.Evaluate(new InteractionRequest(null, null, [], false, null, null), baseCookie, Now));

        // Explicit Continue confirmation allows issuing code.
        Assert.Equal(
            InteractionOutcome.AllowIssue,
            AuthorizationInteractionPolicy.Evaluate(
                new InteractionRequest(null, null, [], false, null, null, ContinueConfirmed: true),
                baseCookie,
                Now));

        // Shared-device mode always forces fresh sign-in even if ContinueConfirmed is set.
        Assert.Equal(
            InteractionOutcome.RequireFreshSignIn,
            AuthorizationInteractionPolicy.Evaluate(
                new InteractionRequest(null, null, [], false, null, null, SharedDeviceMode: true, ContinueConfirmed: true),
                baseCookie with { HasActiveClientBinding = true },
                Now));

        // Stronger proof requested for MFA-enrolled user triggers RequireStepUp.
        Assert.Equal(
            InteractionOutcome.RequireStepUp,
            AuthorizationInteractionPolicy.Evaluate(
                new InteractionRequest(null, null, ["mfa"], false, null, null),
                baseCookie with { HasActiveClientBinding = true },
                Now));

        Assert.Equal("a***e@sankrav.test", ContactMasker.Mask("email", "alice@sankrav.test"));
        Assert.Equal("+91 ••••• 3210", ContactMasker.Mask("phone", "+919876543210"));
        Assert.Equal(SessionModes.Shared, SessionModes.Normalize("SHARED"));
        Assert.Equal(SessionModes.Remembered, SessionModes.Normalize("remembered"));
        Assert.Equal(SessionModes.Browser, SessionModes.Normalize("unknown"));
    }
}
