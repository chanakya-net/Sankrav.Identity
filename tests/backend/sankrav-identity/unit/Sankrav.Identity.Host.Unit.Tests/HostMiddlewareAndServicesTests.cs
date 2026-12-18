using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using ErrorOr;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Microsoft.Net.Http.Headers;
using NSubstitute;
using NSubstitute.ExceptionExtensions;
using Sankrav.Identity.Application.Common.Interfaces;
using Sankrav.Identity.Application.Common.Options;
using Sankrav.Identity.Domain.Common.Errors;
using Sankrav.Identity.Host.Extensions;
using Sankrav.Identity.Host.Middleware;
using Sankrav.Identity.Host.Services;
using Sankrav.Identity.Infrastructure.PublicErrors;
using Sankrav.Identity.Infrastructure.Secrets;

namespace Sankrav.Identity.Host.Unit.Tests;

public sealed class HostMiddlewareAndServicesTests
{
    [Fact]
    public async Task SecurityHeadersMiddleware_AppliesHstsOnHttpsAndNoStoreOnSensitivePaths()
    {
        var middleware = new SecurityHeadersMiddleware(_ => Task.CompletedTask);

        var httpsContext = new DefaultHttpContext();
        httpsContext.Request.Scheme = "https";
        httpsContext.Request.Path = "/health/ready";
        await middleware.InvokeAsync(httpsContext);

        Assert.Equal(SecurityHeadersMiddleware.ContentSecurityPolicyValue,
            httpsContext.Response.Headers[HeaderNames.ContentSecurityPolicy].ToString());
        Assert.Equal(SecurityHeadersMiddleware.FrameOptionsValue,
            httpsContext.Response.Headers[HeaderNames.XFrameOptions].ToString());
        Assert.Equal(SecurityHeadersMiddleware.ContentTypeOptionsValue,
            httpsContext.Response.Headers[HeaderNames.XContentTypeOptions].ToString());
        Assert.Equal(SecurityHeadersMiddleware.ReferrerPolicyValue,
            httpsContext.Response.Headers["Referrer-Policy"].ToString());
        Assert.Equal(SecurityHeadersMiddleware.StrictTransportSecurityValue,
            httpsContext.Response.Headers[HeaderNames.StrictTransportSecurity].ToString());
        Assert.Equal(SecurityHeadersMiddleware.SensitiveCacheControlValue,
            httpsContext.Response.Headers[HeaderNames.CacheControl].ToString());

        var discoveryContext = new DefaultHttpContext();
        discoveryContext.Request.Path = "/.well-known/openid-configuration";
        await middleware.InvokeAsync(discoveryContext);

        Assert.Equal(SecurityHeadersMiddleware.DiscoveryCacheControlValue,
            discoveryContext.Response.Headers[HeaderNames.CacheControl].ToString());
    }

    [Fact]
    public async Task CorrelationIdMiddleware_AcceptsValidHeaderAndReplacesInvalidHeader()
    {
        var middleware = new CorrelationIdMiddleware(_ => Task.CompletedTask);

        var validContext = new DefaultHttpContext();
        validContext.Request.Headers[CorrelationIdMiddleware.HeaderName] = "corr-abc_123";
        await middleware.InvokeAsync(validContext);
        Assert.Equal("corr-abc_123", validContext.TraceIdentifier);
        Assert.Equal("corr-abc_123", validContext.Response.Headers[CorrelationIdMiddleware.HeaderName].ToString());

        var invalidContext = new DefaultHttpContext();
        invalidContext.Request.Headers[CorrelationIdMiddleware.HeaderName] = "bad header\r\ninjected";
        await middleware.InvokeAsync(invalidContext);
        Assert.NotEqual("bad header\r\ninjected", invalidContext.TraceIdentifier);
        Assert.False(string.IsNullOrWhiteSpace(invalidContext.TraceIdentifier));
    }

    [Fact]
    public async Task SafeExceptionHandlingMiddleware_WritesSafeProblemJsonWithoutLeakingMessage()
    {
        var middleware = new SafeExceptionHandlingMiddleware(
            _ => throw new InvalidOperationException("SECRET_DB_CONN_LEAK"),
            new SafeErrorFactory(),
            NullLogger<SafeExceptionHandlingMiddleware>.Instance);

        var context = new DefaultHttpContext
        {
            TraceIdentifier = "trace-xyz",
            Response = { Body = new MemoryStream() },
        };

        await middleware.InvokeAsync(context);

        Assert.Equal(StatusCodes.Status500InternalServerError, context.Response.StatusCode);
        Assert.Equal("application/problem+json", context.Response.ContentType);

        context.Response.Body.Position = 0;
        using var reader = new StreamReader(context.Response.Body, Encoding.UTF8);
        var body = await reader.ReadToEndAsync();
        Assert.DoesNotContain("SECRET_DB_CONN_LEAK", body, StringComparison.Ordinal);
        Assert.Contains("trace-xyz", body, StringComparison.Ordinal);
        Assert.Contains(SafeErrorFactory.UnexpectedCode, body, StringComparison.Ordinal);
    }

    [Fact]
    public void ErrorOrExtensions_MapsAllErrorKindsAndSuccess()
    {
        ErrorOr<string> ok = "value";
        var okResult = ok.ToActionResult("t1", v => new OkObjectResult(v));
        Assert.IsType<OkObjectResult>(okResult);

        AssertStatus(Errors.FeatureSwitch.NameRequired, StatusCodes.Status400BadRequest);
        AssertStatus(Error.Unauthorized("Auth.Denied", "Denied"), StatusCodes.Status401Unauthorized);
        AssertStatus(Error.Forbidden("Auth.Forbidden", "Forbidden"), StatusCodes.Status403Forbidden);
        AssertStatus(Errors.FeatureSwitch.NotFound, StatusCodes.Status404NotFound);
        AssertStatus(Errors.KeyCustody.KeyRevoked, StatusCodes.Status409Conflict);
        AssertStatus(Errors.Platform.SchemaVersionMismatch, StatusCodes.Status503ServiceUnavailable);
        AssertStatus(Errors.Platform.SigningKeyUnavailable, StatusCodes.Status503ServiceUnavailable);
        AssertStatus(Errors.Delivery.ChannelDisabled, StatusCodes.Status503ServiceUnavailable);
        AssertStatus(Error.Failure("Other.Failure", "Boom"), StatusCodes.Status500InternalServerError);

        var emptyResult = Assert.IsType<ObjectResult>(Array.Empty<Error>().ToProblemResult(""));
        Assert.Equal(StatusCodes.Status500InternalServerError, emptyResult.StatusCode);
    }

    [Fact]
    public void CachedDiscoveryDocumentService_BuildsCachesAndInvalidatesOnOptionsChange()
    {
        Action<IdentityPlatformOptions, string?>? changeCallback = null;
        var current = new IdentityPlatformOptions { IssuerUri = "https://accounts.sankrav.test/" };
        var monitor = Substitute.For<IOptionsMonitor<IdentityPlatformOptions>>();
        monitor.CurrentValue.Returns(_ => current);
        monitor.OnChange(Arg.Do<Action<IdentityPlatformOptions, string?>>(cb => changeCallback = cb))
            .Returns(Substitute.For<IDisposable>());

        var secretMonitor = Substitute.For<IOptionsMonitor<SecretStoreOptions>>();
        secretMonitor.CurrentValue.Returns(new SecretStoreOptions());
        using var sut = new CachedDiscoveryDocumentService(monitor, secretMonitor);

        var first = sut.GetDocumentBytes();
        var second = sut.GetDocumentBytes();
        Assert.True(first.Span.SequenceEqual(second.Span));

        using var doc = JsonDocument.Parse(first);
        Assert.Equal("https://accounts.sankrav.test", doc.RootElement.GetProperty("issuer").GetString());
        Assert.Equal("https://accounts.sankrav.test/.well-known/jwks", doc.RootElement.GetProperty("jwks_uri").GetString());

        changeCallback?.Invoke(current, null);
        var rebuilt = sut.GetDocumentBytes();
        Assert.True(first.Span.SequenceEqual(rebuilt.Span));

        var badMonitor = Substitute.For<IOptionsMonitor<IdentityPlatformOptions>>();
        badMonitor.CurrentValue.Returns(new IdentityPlatformOptions { IssuerUri = "http://insecure" });
        using var badSut = new CachedDiscoveryDocumentService(badMonitor, secretMonitor);
        Assert.Throws<InvalidOperationException>(() => badSut.GetDocumentBytes());
    }

    [Fact]
    public async Task KeyRingWarmupHostedService_VerifiesKeyRingAndSigningKeyMaterial()
    {
        var secretStore = Substitute.For<ISecretStore>();
        secretStore.GetSecretAsync($"{SecretStoreKeyMaterialProvider.SigningKeyPrefix}kid-1", Arg.Any<CancellationToken>())
            .Returns(SecretStoreKeyMaterialProvider.GenerateRsaPem());
        secretStore.GetSecretAsync($"{SecretStoreKeyMaterialProvider.EncryptionKeyPrefix}enc-1", Arg.Any<CancellationToken>())
            .Returns(SecretStoreKeyMaterialProvider.GenerateSymmetricKeyBase64());

        var secretOpts = Options.Create(new SecretStoreOptions
        {
            ActiveSigningKeyId = "kid-1",
            ActiveEncryptionKeyId = "enc-1",
            ActiveDataProtectionKeyId = "dp-1",
        });
        var platformMonitor = Substitute.For<IOptionsMonitor<IdentityPlatformOptions>>();
        platformMonitor.CurrentValue.Returns(new IdentityPlatformOptions { IssuerUri = "https://accounts.sankrav.test" });
        var secretMonitor = Substitute.For<IOptionsMonitor<SecretStoreOptions>>();
        secretMonitor.CurrentValue.Returns(secretOpts.Value);
        using var discovery = new CachedDiscoveryDocumentService(platformMonitor, secretMonitor);
        await using var sp = new ServiceCollection().BuildServiceProvider();
        var scopeFactory = sp.GetRequiredService<IServiceScopeFactory>();

        var ringProbe = new KeyRingHealthProbe(secretStore, secretOpts, TimeProvider.System);
        var keyProbe = new KeyMaterialHealthProbe();
        var sut = new KeyRingWarmupHostedService(
            DataProtectionProvider.Create("Sankrav.Identity.UnitTest"),
            new SecretStoreKeyMaterialProvider(secretStore),
            secretOpts,
            ringProbe,
            keyProbe,
            discovery,
            scopeFactory);

        await sut.StartAsync(CancellationToken.None);
        Assert.True(ringProbe.IsHealthy);
        Assert.True(keyProbe.IsHealthy);
        await sut.StopAsync(CancellationToken.None);

        var failingProvider = Substitute.For<IDataProtectionProvider>();
        var failingProtector = Substitute.For<IDataProtector>();
        failingProtector.Protect(Arg.Any<byte[]>()).Throws(new CryptographicException("key unavailable"));
        failingProvider.CreateProtector(Arg.Any<string>()).Returns(failingProtector);

        var missingStore = Substitute.For<ISecretStore>();
        missingStore.GetSecretAsync(Arg.Any<string>(), Arg.Any<CancellationToken>()).Returns(Errors.KeyCustody.KeyNotFound);
        var failingRingProbe = new KeyRingHealthProbe(missingStore, secretOpts, TimeProvider.System);
        var failingKeyProbe = new KeyMaterialHealthProbe();
        var failingSut = new KeyRingWarmupHostedService(
            failingProvider,
            new SecretStoreKeyMaterialProvider(missingStore),
            secretOpts,
            failingRingProbe,
            failingKeyProbe,
            discovery,
            scopeFactory);

        await failingSut.StartAsync(CancellationToken.None);
        Assert.False(failingRingProbe.IsHealthy);
        Assert.False(failingKeyProbe.IsHealthy);
    }

    private static void AssertStatus(Error error, int expectedStatus)
    {
        var result = Assert.IsType<ObjectResult>(new[] { error }.ToProblemResult("trace-1"));
        Assert.Equal(expectedStatus, result.StatusCode);
    }
}
