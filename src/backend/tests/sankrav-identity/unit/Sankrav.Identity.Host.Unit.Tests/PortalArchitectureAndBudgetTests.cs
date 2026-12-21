using System.IO.Compression;
using System.Xml.Linq;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Sankrav.Identity.Domain.Entities;
using Sankrav.Identity.Host.Authentication;
using Sankrav.Identity.Host.Oidc;

namespace Sankrav.Identity.Host.Unit.Tests;

public sealed class PortalArchitectureAndBudgetTests
{
    public const int MaxCompressedCssBytes = 20 * 1024;
    public const int MaxCompressedJsBytes = 30 * 1024;

    private static string FindRepoRoot()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null)
        {
            if (File.Exists(Path.Combine(dir.FullName, "src", "Sankrav.Identity.slnx")))
            {
                return dir.FullName;
            }

            dir = dir.Parent;
        }

        throw new InvalidOperationException("Could not locate Sankrav.Identity.slnx.");
    }

    [Fact]
    public void DefaultIdentityUiPackage_IsNotReferencedAnywhere()
    {
        var root = FindRepoRoot();
        var props = File.ReadAllText(Path.Combine(root, "src", "backend", "Directory.Packages.props"));
        Assert.DoesNotContain("Microsoft.AspNetCore.Identity.UI", props, StringComparison.OrdinalIgnoreCase);

        foreach (var csproj in Directory.EnumerateFiles(Path.Combine(root, "src"), "*.csproj", SearchOption.AllDirectories))
        {
            var doc = XDocument.Load(csproj);
            var refs = doc.Descendants("PackageReference").Select(e => e.Attribute("Include")?.Value ?? string.Empty);
            Assert.DoesNotContain(refs, r => r.Contains("Identity.UI", StringComparison.OrdinalIgnoreCase));
        }
    }

    [Fact]
    public void PageWeightBudget_StaysWithinCompressedStyleAndScriptLimitsWithNoThirdPartyAssets()
    {
        var root = FindRepoRoot();
        var wwwroot = Path.Combine(root, "src/backend/sankrav-identity/Sankrav.Identity.Host/wwwroot");
        var pagesDir = Path.Combine(root, "src/backend/sankrav-identity/Sankrav.Identity.Host/Pages");

        var cssCompressed = Directory.EnumerateFiles(wwwroot, "*.css", SearchOption.AllDirectories)
            .Sum(GzipLength);
        var jsCompressed = Directory.EnumerateFiles(wwwroot, "*.js", SearchOption.AllDirectories)
            .Sum(GzipLength);

        Assert.True(
            cssCompressed > 0 && cssCompressed <= MaxCompressedCssBytes,
            $"CSS gzip size {cssCompressed} > {MaxCompressedCssBytes}");
        Assert.True(
            jsCompressed > 0 && jsCompressed <= MaxCompressedJsBytes,
            $"JS gzip size {jsCompressed} > {MaxCompressedJsBytes}");

        foreach (var view in Directory.EnumerateFiles(pagesDir, "*.cshtml", SearchOption.AllDirectories))
        {
            var content = File.ReadAllText(view);
            Assert.DoesNotContain("<script src=\"http", content, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("fonts.googleapis.com", content, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("cdn.", content, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("style=\"", content, StringComparison.OrdinalIgnoreCase);
        }
    }

    [Fact]
    public void FeatureSwitches_SeedPasskeysOffAndMfaDefaults()
    {
        var root = FindRepoRoot();
        var sql = File.ReadAllText(
            Path.Combine(root, "src/backend/sankrav-identity/Sankrav.Identity.Migrations/Seed/PlatformSeeder.cs"));
        Assert.Contains("('mfa_enrollment_available', true,", sql, StringComparison.Ordinal);
        Assert.Contains("('mfa_customer_mandatory', false,", sql, StringComparison.Ordinal);
        Assert.Contains("('passkeys', false,", sql, StringComparison.Ordinal);
    }

    [Fact]
    public void PortalProtectedTokensAndCancelRedirect_EnforceExpiryTamperAndExactRegisteredUri()
    {
        var services = new ServiceCollection();
        services.AddDataProtection();
        using var sp = services.BuildServiceProvider();
        var http = new DefaultHttpContext { RequestServices = sp };
        var now = new DateTimeOffset(2026, 12, 19, 12, 0, 0, TimeSpan.Zero);

        var enrollToken = PortalProtectedTokens.ProtectEnrollmentState(
            http,
            new PendingMfaEnroll(Guid.NewGuid(), "sid-1", "JBSWY3DPEHPK3PXP", now.AddMinutes(10)));
        Assert.True(enrollToken.Length <= PortalProtectedTokens.MaxReturnTokenLength);
        var restored = PortalProtectedTokens.UnprotectEnrollmentState(http, enrollToken, now);
        Assert.NotNull(restored);
        Assert.Equal("JBSWY3DPEHPK3PXP", restored.SharedKeyBase32);
        Assert.Null(PortalProtectedTokens.UnprotectEnrollmentState(http, enrollToken, now.AddMinutes(11)));
        Assert.Null(PortalProtectedTokens.UnprotectEnrollmentState(http, enrollToken + "tamper", now));

        var stepToken = PortalProtectedTokens.ProtectStepUpTarget(http, "/Account/Security", "mfa-begin-button", now, requiresMfa: true);
        var stepTarget = PortalProtectedTokens.UnprotectStepUpTarget(http, stepToken, now);
        Assert.NotNull(stepTarget);
        Assert.Equal("/Account/Security", stepTarget.ReturnPath);
        Assert.Equal("mfa-begin-button", stepTarget.FocusElementId);
        Assert.True(stepTarget.RequiresMfa);
        Assert.Null(PortalProtectedTokens.UnprotectStepUpTarget(http, stepToken, now.AddMinutes(15)));

        PortalProtectedTokens.SetResendState(
            http,
            new PendingResendState("Reset", "u@sankrav.test", "u***@sankrav.test", "browser", now.AddMinutes(10)));
        Assert.Null(PortalProtectedTokens.ReadResendState(http, now));
        PortalProtectedTokens.ClearResendState(http);

        var client = ClientRegistration.Create(
            new ClientRegistrationSpec(
                "app-1",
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
                ["openid"],
                ["stub-web"],
                "identity-platform",
                false,
                "system:seed"),
            now).Value;

        const string issuer = "https://accounts.sankrav.test";
        Assert.Null(OidcReauthChallenge.BuildSafeCancelRedirectUrl(client, "https://evil.example/cb", "st-1", issuer));
        var cancelUrl = OidcReauthChallenge.BuildSafeCancelRedirectUrl(
            client,
            "https://stub.sankrav.test/signin-callback",
            "st-1",
            issuer,
            "contact_required");
        Assert.Equal(
            "https://stub.sankrav.test/signin-callback?error=contact_required&state=st-1&iss=" + Uri.EscapeDataString(issuer),
            cancelUrl);
    }

    [Theory]
    [InlineData(null, "Web browser")]
    [InlineData("Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:128.0) Gecko/20100101 Firefox/128.0", "Firefox on Windows")]
    [InlineData("Mozilla/5.0 (Macintosh; Intel Mac OS X 14_0) AppleWebKit/537.36 Edg/128.0", "Edge on macOS")]
    [InlineData("Mozilla/5.0 (Linux; Android 14) Chrome/128.0", "Chrome on Android")]
    [InlineData("Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) Safari/604.1", "Safari on iOS")]
    [InlineData("Mozilla/5.0 (X11; Linux x86_64) CustomAgent/1.0", "Browser on Linux")]
    [InlineData("UnknownBot/1.0", "Browser on Device")]
    public void AccountPageDescribeDevice_ClassifiesBrowsersAndPlatforms(string? userAgent, string expected) =>
        Assert.Equal(expected, Sankrav.Identity.Host.Pages.Account.AccountPage.DescribeDevice(userAgent));

    private static int GzipLength(string path)
    {
        var raw = File.ReadAllBytes(path);
        using var ms = new MemoryStream();
        using (var gz = new GZipStream(ms, CompressionLevel.Optimal, leaveOpen: true))
        {
            gz.Write(raw, 0, raw.Length);
        }

        return (int)ms.Length;
    }
}
