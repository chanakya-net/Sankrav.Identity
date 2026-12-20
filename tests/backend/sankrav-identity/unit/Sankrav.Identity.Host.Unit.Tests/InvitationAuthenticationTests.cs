using System.Security.Claims;
using System.Text;
using System.Text.Encodings.Web;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using NSubstitute;
using Sankrav.Identity.Application.Common.Interfaces;
using Sankrav.Identity.Application.Invitations;
using Sankrav.Identity.Application.Oidc;
using Sankrav.Identity.Host.Authentication;
using Sankrav.Identity.Host.Controllers;

namespace Sankrav.Identity.Host.Unit.Tests;

public sealed class InvitationAuthenticationTests
{
    private readonly DefaultHttpContext _context = new();
    private readonly IClientRegistryReader _registry = Substitute.For<IClientRegistryReader>();

    private async Task<ProductServiceAuthenticationHandler> CreateSutAsync()
    {
        var options = Substitute.For<IOptionsMonitor<ProductServiceAuthenticationOptions>>();
        const string scheme = ProductServiceAuthenticationHandler.SchemeName;
        options.Get(scheme).Returns(new ProductServiceAuthenticationOptions());
        var cache = new InternalServiceCredentialCache(Substitute.For<IServiceCredentialProvider>(), TimeProvider.System);
        var handler = new ProductServiceAuthenticationHandler(
            options, NullLoggerFactory.Instance, UrlEncoder.Default, _registry, cache);
        await handler.InitializeAsync(new AuthenticationScheme(scheme, null, typeof(ProductServiceAuthenticationHandler)), _context);
        return handler;
    }

    [Fact]
    public async Task DenialNeverEchoesCredentialsOrAChallenge()
    {
        var handler = await CreateSutAsync();
        using var body = new MemoryStream();
        _context.Response.Body = body;
        _context.Request.Path = "/api/v1/invitations/register";
        _context.Request.Headers.Authorization = "Bearer synthetic-unverified-credential-marker";
        _context.Request.Headers["X-Sankrav-Client"] = new Microsoft.Extensions.Primitives.StringValues(["one", "two"]);
        var result = await handler.AuthenticateAsync();
        Assert.NotNull(result.Failure);
        await handler.ForbidAsync(null);
        Assert.Equal(403, _context.Response.StatusCode);
        var response = Encoding.UTF8.GetString(body.ToArray());
        Assert.Contains("invalid_client", response, StringComparison.Ordinal);
        Assert.DoesNotContain("marker", response, StringComparison.Ordinal);
        await _registry.DidNotReceive().GetActiveClientsAsync(Arg.Any<CancellationToken>());
    }

    [Theory]
    [InlineData("/api/v1/status", false)]
    [InlineData("/api/v1/signals", false)]
    [InlineData("/api/v1/invitations/register", false)]
    [InlineData("/api/v1/unclassified", true)]
    public async Task InvitationClientHeaderAloneNeverAuthenticatesAnyProductOperation(string path, bool unrelated)
    {
        var handler = await CreateSutAsync();
        _context.Request.Path = path;
        _context.Request.Headers["X-Sankrav-Client"] = "stub-web";
        var result = await handler.AuthenticateAsync();
        Assert.False(result.Succeeded);
        Assert.Equal(unrelated, result.None);
    }

    [Fact]
    public async Task EmptyRegistryDoesNotAuthorizeEvenAnExistingProductKey()
    {
        var handler = await CreateSutAsync();
        _context.Request.Path = "/api/v1/status";
        _context.Request.Headers.Authorization = "Bearer synthetic-product-key";
        _registry.GetServiceProductsAsync(Arg.Any<CancellationToken>()).Returns(Array.Empty<string>());
        var result = await handler.AuthenticateAsync();
        Assert.NotNull(result.Failure);
        Assert.False(result.Succeeded);
    }

    [Theory]
    [InlineData("missing-client")]
    [InlineData("missing-product")]
    [InlineData("query")]
    [InlineData("plaintext")]
    [InlineData("oversize")]
    [InlineData("invalid-version")]
    public async Task RegistrationBindsBothClaimsAndRejectsMalformedPayloadBeforeCallingTheService(string reason)
    {
        var service = Substitute.For<IProductInvitationService>();
        var controller = new ProductInvitationsController(service)
        {
            ControllerContext = new ControllerContext { HttpContext = _context }
        };
        var identity = new ClaimsIdentity(ProductServiceAuthenticationHandler.SchemeName);
        if (reason != "missing-client")
        {
            identity.AddClaim(new Claim(ProductServiceAuthenticationHandler.InvitationClientClaim, "stub-web"));
        }
        if (reason != "missing-product")
        {
            identity.AddClaim(new Claim(ProductServiceAuthenticationHandler.ProductClaimType, "stub"));
        }
        _context.User = new ClaimsPrincipal(identity);
        _context.Request.ContentType = reason == "plaintext" ? "text/plain" : "application/json";
        _context.Request.QueryString = reason == "query" ? new QueryString("?role=Admin") : default;
        const string malformed = """
            {"offer":{"invitationId":"f787f26e-42aa-424c-b8db-61f8b6a0832c","version":0,"workspace":"local"},
             "email":"user@sankrav.test","expires":"2026-12-21T00:00:00Z","returnKey":"join"}
            """;
        using var body = new MemoryStream(Encoding.UTF8.GetBytes(reason == "oversize" ? new string(' ', 4097) : malformed));
        _context.Request.Body = body;
        var result = await controller.Register(default);
        if (reason is "missing-client" or "missing-product")
        {
            Assert.IsType<UnauthorizedResult>(result);
        }
        else
        {
            Assert.IsType<BadRequestResult>(result);
        }
        await service.DidNotReceiveWithAnyArgs().RegisterAsync(null!, null!, null!, default);
    }
}
