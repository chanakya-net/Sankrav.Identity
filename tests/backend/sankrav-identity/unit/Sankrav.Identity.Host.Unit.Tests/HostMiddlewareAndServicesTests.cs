using Sankrav.Identity.Infrastructure.Middleware;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using ErrorOr;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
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
    public async Task CorrelationIdMiddleware_AlwaysGeneratesAnIndependentIdentifier()
    {
        var middleware = new CorrelationIdMiddleware(_ => Task.CompletedTask);

        var validContext = new DefaultHttpContext();
        validContext.Request.Headers[CorrelationIdMiddleware.HeaderName] = "corr-abc_123";
        await middleware.InvokeAsync(validContext);
        Assert.True(Guid.TryParseExact(validContext.TraceIdentifier, "N", out _));
        Assert.Equal(validContext.TraceIdentifier, validContext.Response.Headers[CorrelationIdMiddleware.HeaderName].ToString());

        var invalidContext = new DefaultHttpContext();
        invalidContext.Request.Headers[CorrelationIdMiddleware.HeaderName] = "bad header\r\ninjected";
        await middleware.InvokeAsync(invalidContext);
        Assert.NotEqual("bad header\r\ninjected", invalidContext.TraceIdentifier);
        Assert.False(string.IsNullOrWhiteSpace(invalidContext.TraceIdentifier));
    }

    [Theory]
    [InlineData(true, true, false)]
    [InlineData(true, false, true)]
    [InlineData(false, true, true)]
    public async Task RequestAbort_SuppressesWritesAndOnlySilencesClientCancellation(bool aborted, bool cancellation, bool logged)
    {
        var logger = Substitute.For<ILogger<SafeExceptionHandlingMiddleware>>();
        logger.IsEnabled(LogLevel.Warning).Returns(true);
        var context = new DefaultHttpContext { RequestAborted = new CancellationToken(aborted), Response = { Body = new MemoryStream() } };
        Exception failure = cancellation ? new OperationCanceledException() : new InvalidOperationException("private");
        var middleware = new SafeExceptionHandlingMiddleware(_ => throw failure, new SafeErrorFactory(), logger);
        await middleware.InvokeAsync(context);
        Assert.Equal(aborted, context.Response.Body.Length == 0);
        Assert.Equal(aborted ? 200 : 500, context.Response.StatusCode);
        var calls = logger.ReceivedCalls().Where(c => c.GetMethodInfo().Name == nameof(ILogger.Log)).ToList();
        Assert.Equal(logged ? 1 : 0, calls.Count);
        if (logged)
        {
            var args = calls.Single().GetArguments();
            Assert.Equal(LogLevel.Warning, args[0]);
            Assert.Contains(failure.GetType().Name, args[2]?.ToString(), StringComparison.Ordinal);
            Assert.Null(args[3]);
        }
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

    private static void AssertStatus(Error error, int expectedStatus)
    {
        var result = Assert.IsType<ObjectResult>(new[] { error }.ToProblemResult("trace-1"));
        Assert.Equal(expectedStatus, result.StatusCode);
    }
}
