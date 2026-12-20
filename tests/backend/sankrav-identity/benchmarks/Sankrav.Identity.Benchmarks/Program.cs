using System.Diagnostics;
using System.Security.Cryptography;
using BenchmarkDotNet.Attributes;
using BenchmarkDotNet.Running;
using Microsoft.AspNetCore.Http;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;
using Sankrav.Identity.Application.Oidc;
using Sankrav.Identity.Application.Portal;
using Sankrav.Identity.Domain.Entities;
using Microsoft.Extensions.Options;
using Sankrav.Identity.Infrastructure.Logging;
using Sankrav.Identity.Infrastructure.Middleware;
using Serilog.Events;
using Serilog.Parsing;

namespace Sankrav.Identity.Benchmarks;

[MemoryDiagnoser]
public class PlatformHotPathBenchmarks
{
    private readonly LogEventRedactor _redactor = new(maskPersonalData: true);
    private const string CleanMessage = "Readiness probe succeeded for host component";
    private const string SensitiveMessage = "Bearer eyJhbGciOiJSUzI1NiJ9.abcdef1234567890 email=alice@sankrav.test";

    private readonly LogEvent _event = new(
        DateTimeOffset.UtcNow,
        LogEventLevel.Information,
        null,
        new MessageTemplateParser().Parse("Ready {Component} {Status}"),
        [new LogEventProperty("Component", new ScalarValue("host")), new LogEventProperty("Status", new ScalarValue(200))]);

    private readonly LogEvent _sensitiveEvent = new(
        DateTimeOffset.UtcNow,
        LogEventLevel.Warning,
        null,
        new MessageTemplateParser().Parse("Request {Email} {Authorization} {Description}"),
        [
            new LogEventProperty("Email", new ScalarValue("alice@sankrav.test")),
            new LogEventProperty("Authorization", new ScalarValue("Bearer fixture")),
            new LogEventProperty("Description", new ScalarValue(SensitiveMessage)),
        ]);

    [Benchmark]
    public LogEvent RedactSensitiveEvent() => _redactor.Redact(_sensitiveEvent);

    [Benchmark]
    public LogEvent RedactStructuredEvent() => _redactor.Redact(_event);

    [Benchmark]
    public string RedactCleanText() => _redactor.ScrubText(CleanMessage);

    [Benchmark]
    public string RedactSensitiveText() => _redactor.ScrubText(SensitiveMessage);

    [Benchmark]
    public static void ApplySecurityHeaders()
    {
        var context = new DefaultHttpContext();
        context.Request.Path = "/health/ready";
        SecurityHeadersMiddleware.ApplyHeaders(context);
    }
}

[MemoryDiagnoser]
public class OidcHotPathBenchmarks : IDisposable
{
    private static readonly DateTimeOffset Now = new(2026, 12, 19, 12, 0, 0, TimeSpan.Zero);
    private static readonly HashSet<string> Scopes = new(["openid", "profile", "email"], StringComparer.Ordinal);
    private readonly OidcClaimsBuilder _claimsBuilder = new(new ImmutableSubjectProvider());
    private readonly JsonWebTokenHandler _jwtHandler = new() { SetDefaultTimesOnTokenCreation = false };
    private readonly RSA _rsa = RSA.Create(2048);
    private readonly SigningCredentials _signingCredentials;
    private readonly ClientRegistration _client;
    private readonly AccountClaimsSnapshot _account;
    private readonly ProviderSession _session;

    public OidcHotPathBenchmarks()
    {
        var key = new RsaSecurityKey(_rsa) { KeyId = "kid-bench-2026-01" };
        _signingCredentials = new SigningCredentials(key, SecurityAlgorithms.RsaSha256);
        _client = ClientRegistration.Create(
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
                ["openid", "profile", "email"],
                ["stub-web"],
                "identity-platform",
                false,
                "system:seed"),
            Now).Value;
        _account = new AccountClaimsSnapshot(
            Guid.Parse("20000000-0000-0000-0000-000000000001"),
            2,
            "Alice Synthetic",
            "alice@sankrav.test",
            EmailVerified: true,
            null,
            PhoneNumberVerified: false);
        _session = new ProviderSession("sid-bench-1", Now, ["password"]);
    }

    [Benchmark]
    public BuiltIdentityClaims BuildIdentityClaims() =>
        _claimsBuilder.Build(_account, _session, _client, Scopes).Value;

    [Benchmark]
    public string SignIdentityTokenRs256()
    {
        var built = _claimsBuilder.Build(_account, _session, _client, Scopes).Value;
        var nowUnix = Now.ToUnixTimeSeconds();
        var descriptor = new SecurityTokenDescriptor
        {
            TokenType = "JWT",
            Issuer = "https://accounts.sankrav.test",
            Audience = _client.ClientId,
            SigningCredentials = _signingCredentials,
            Claims = new Dictionary<string, object>(12, StringComparer.Ordinal)
            {
                ["iss"] = "https://accounts.sankrav.test",
                ["aud"] = _client.ClientId,
                ["iat"] = nowUnix,
                ["exp"] = nowUnix + 300,
                ["sub"] = built.Subject,
                ["sid"] = built.SessionId,
                ["auth_time"] = built.AuthTimeUnixSeconds,
                ["amr"] = built.Amr,
                ["nonce"] = "nonce-bench",
                ["security_revision"] = built.SecurityRevision,
                ["name"] = built.Name!,
                ["email"] = built.Email!,
                ["email_verified"] = true,
            },
        };
        return _jwtHandler.CreateToken(descriptor);
    }

    [GlobalCleanup]
    public void Dispose()
    {
        Dispose(disposing: true);
        GC.SuppressFinalize(this);
    }

    protected virtual void Dispose(bool disposing)
    {
        if (disposing)
        {
            _rsa.Dispose();
        }
    }
}

public static class Program
{
    public const long MaxCleanRedactionBytesPerOp = 0;
    public const long MaxStructuredEventBytesPerOp = 1024;
    public const long MaxSensitiveEventBytesPerOp = 2048;
    public const long MaxSecurityHeadersBytesPerOp = 1024;
    public const long MaxClaimBuildBytesPerOp = 1024;
    public const long MaxTokenSignBytesPerOp = 16384;
    public const long MaxInlineQrSvgBytesPerOp = 65536;
    public const long MaxLocaleLookupBytesPerOp = 256;
    public const long MaxTotpVerifyBytesPerOp = 1024;

    public static int Main(string[] args)
    {
        ArgumentNullException.ThrowIfNull(args);
        if (args.Contains("--bm", StringComparer.OrdinalIgnoreCase))
        {
            BenchmarkRunner.Run<PlatformHotPathBenchmarks>();
            BenchmarkRunner.Run<OidcHotPathBenchmarks>();
            BenchmarkRunner.Run<Stage6HotPathBenchmarks>();
            return 0;
        }

        return RunAllocationGate();
    }

    private static int RunAllocationGate()
    {
        var platformOk = MeasurePlatformHotPaths();
        var oidcOk = MeasureOidcHotPaths();
        var portalOk = MeasurePortalHotPaths();
        var stage6Ok = Stage6HotPathBenchmarks.RunAllocationGate(Measure);
        if (!platformOk || !oidcOk || !portalOk || !stage6Ok)
        {
            Console.Error.WriteLine("Allocation gate exceeded.");
            return 1;
        }

        return 0;
    }

    private static bool MeasurePortalHotPaths()
    {
        var localizer = new PortalLocalizer(Options.Create(new PortalOptions()));
        foreach (var opt in localizer.SupportedLocales)
        {
            _ = localizer.GetString(opt.Code, "signin.title");
        }

        var secret = TotpAlgorithm.GenerateSecretBase32();
        var uri = TotpAlgorithm.BuildOtpAuthUri("Sankrav Account", "a***e@sankrav.test", secret);
        var now = new DateTimeOffset(2026, 12, 19, 12, 0, 0, TimeSpan.Zero);
        TotpAlgorithm.TryBase32Decode(secret, out var keyBytes);
        var code = TotpAlgorithm.ComputeCode(keyBytes, now.ToUnixTimeSeconds() / 30);

        for (var i = 0; i < 200; i++)
        {
            _ = InlineQrSvgRenderer.RenderSvg(uri);
            _ = localizer.GetString("hi-IN", "signin.title");
            _ = TotpAlgorithm.TryVerifyCode(secret, code, now, null, out _);
        }

        var (qrBytes, qrUs) = Measure(1_000, () => _ = InlineQrSvgRenderer.RenderSvg(uri));
        var (locBytes, locUs) = Measure(10_000, () => _ = localizer.GetString("hi-IN", "signin.title"));
        var (totpBytes, totpUs) = Measure(5_000, () => _ = TotpAlgorithm.TryVerifyCode(secret, code, now, null, out _));

        Console.WriteLine($"InlineQrSvgRender: {qrBytes} B/op ({qrUs:F2} us/op, limit {MaxInlineQrSvgBytesPerOp} B/op)");
        Console.WriteLine($"PortalLocaleLookup: {locBytes} B/op ({locUs:F2} us/op, limit {MaxLocaleLookupBytesPerOp} B/op)");
        Console.WriteLine($"TotpVerify: {totpBytes} B/op ({totpUs:F2} us/op, limit {MaxTotpVerifyBytesPerOp} B/op)");

        return qrBytes <= MaxInlineQrSvgBytesPerOp
            && locBytes <= MaxLocaleLookupBytesPerOp
            && totpBytes <= MaxTotpVerifyBytesPerOp;
    }

    private static bool MeasurePlatformHotPaths()
    {
        var benchmarks = new PlatformHotPathBenchmarks();
        const int iterations = 10_000;

        for (var i = 0; i < 500; i++)
        {
            _ = benchmarks.RedactSensitiveEvent();
            _ = benchmarks.RedactStructuredEvent();
            _ = benchmarks.RedactCleanText();
        }

        var (cleanAllocPerOp, usPerOp) = Measure(iterations, () => _ = benchmarks.RedactCleanText());
        var (eventBytes, _) = Measure(iterations, () => _ = benchmarks.RedactStructuredEvent());
        var (sensitiveBytes, _) = Measure(iterations, () => _ = benchmarks.RedactSensitiveEvent());

        var headerContext = new DefaultHttpContext();
        headerContext.Request.Path = "/health/ready";
        for (var i = 0; i < 500; i++)
        {
            headerContext.Response.Headers.Clear();
            SecurityHeadersMiddleware.ApplyHeaders(headerContext);
        }

        var (headersAllocPerOp, _) = Measure(iterations, () =>
        {
            headerContext.Response.Headers.Clear();
            SecurityHeadersMiddleware.ApplyHeaders(headerContext);
        });

        Console.WriteLine($"Structured Redact(LogEvent): {eventBytes} B/op (limit {MaxStructuredEventBytesPerOp} B/op)");
        Console.WriteLine($"Sensitive Redact(LogEvent): {sensitiveBytes} B/op (limit {MaxSensitiveEventBytesPerOp} B/op)");
        Console.WriteLine(
            $"CleanRedaction: {cleanAllocPerOp} B/op ({usPerOp:F2} us/op, limit {MaxCleanRedactionBytesPerOp} B/op)");
        Console.WriteLine($"SecurityHeaders: {headersAllocPerOp} B/op (limit {MaxSecurityHeadersBytesPerOp} B/op)");

        return eventBytes <= MaxStructuredEventBytesPerOp
            && sensitiveBytes <= MaxSensitiveEventBytesPerOp
            && cleanAllocPerOp <= MaxCleanRedactionBytesPerOp
            && headersAllocPerOp <= MaxSecurityHeadersBytesPerOp;
    }

    private static bool MeasureOidcHotPaths()
    {
        using var oidc = new OidcHotPathBenchmarks();
        for (var i = 0; i < 200; i++)
        {
            _ = oidc.BuildIdentityClaims();
            _ = oidc.SignIdentityTokenRs256();
        }

        var (claimBytes, claimUs) = Measure(10_000, () => _ = oidc.BuildIdentityClaims());
        var (signBytes, signUs) = Measure(1_000, () => _ = oidc.SignIdentityTokenRs256());

        Console.WriteLine(
            $"OidcClaimsBuild: {claimBytes} B/op ({claimUs:F2} us/op, limit {MaxClaimBuildBytesPerOp} B/op)");
        Console.WriteLine(
            $"OidcIdTokenSignRs256: {signBytes} B/op ({signUs:F2} us/op, limit {MaxTokenSignBytesPerOp} B/op)");

        return claimBytes <= MaxClaimBuildBytesPerOp && signBytes <= MaxTokenSignBytesPerOp;
    }

    private static (long BytesPerOp, double UsPerOp) Measure(int iterations, Action action)
    {
        var before = GC.GetAllocatedBytesForCurrentThread();
        var sw = Stopwatch.StartNew();
        for (var i = 0; i < iterations; i++)
        {
            action();
        }

        sw.Stop();
        var bytes = (GC.GetAllocatedBytesForCurrentThread() - before) / iterations;
        return (bytes, sw.Elapsed.TotalMicroseconds / iterations);
    }
}
