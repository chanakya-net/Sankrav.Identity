using System.Text.Encodings.Web;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using NSubstitute;
using Sankrav.Identity.Application.Common.Interfaces;
using Sankrav.Identity.Application.Oidc;
using Sankrav.Identity.Domain.Common.Errors;
using Sankrav.Identity.Domain.Entities;
using Sankrav.Identity.Domain.Enums;
using Sankrav.Identity.Host.Authentication;

namespace Sankrav.Identity.Host.Unit.Tests;

public sealed class InvitationCredentialTests
{
    private const string First = "first";
    private const string Second = "second";
    private const string Excluded = "excluded";
    private const ServiceCredentialPurpose Purpose = ServiceCredentialPurpose.ProductInvitation;
    private static readonly string Key = new('a', 44);
    private readonly IServiceCredentialProvider _credentials = Substitute.For<IServiceCredentialProvider>();
    private readonly IClientRegistryReader _registry = Substitute.For<IClientRegistryReader>();
    private readonly ProductServiceAuthenticationOptions _options = new();

    private async Task<ProductServiceAuthenticationHandler> CreateSutAsync(string clientId)
    {
        var options = Substitute.For<IOptionsMonitor<ProductServiceAuthenticationOptions>>();
        const string scheme = ProductServiceAuthenticationHandler.SchemeName;
        options.Get(scheme).Returns(_options);
        var cache = new InternalServiceCredentialCache(_credentials, TimeProvider.System);
        var handler = new ProductServiceAuthenticationHandler(
            options, NullLoggerFactory.Instance, UrlEncoder.Default, _registry, cache);
        var context = new DefaultHttpContext();
        context.Request.Path = "/api/v1/invitations/status";
        context.Request.Headers["X-Sankrav-Client"] = clientId;
        context.Request.Headers.Authorization = "Bearer " + Key;
        await handler.InitializeAsync(new AuthenticationScheme(scheme, null, typeof(ProductServiceAuthenticationHandler)), context);
        return handler;
    }

    private static ClientRegistration Client(string name) =>
        ClientRegistration.Create(new ClientRegistrationSpec(
            name,
            name,
            name,
            "web",
            "local",
            ClientRegistration.ConfidentialType,
            name,
            ["https://stub.sankrav.test/signin-callback"],
            ["https://stub.sankrav.test/signout-callback"],
            null,
            null,
            ["openid"],
            [name],
            "identity-platform",
            false,
            "system:seed"), DateTimeOffset.UtcNow).Value;

    [Theory]
    [InlineData("default")]
    [InlineData("foreign")]
    [InlineData("unregistered")]
    public async Task RejectsUntrustedClientBeforeAnyVaultLookup(string state)
    {
        if (state != "default")
        {
            _registry.FindCredentialOwnerAsync("product-invitation", Arg.Any<string>(), Arg.Any<CancellationToken>()).Returns(First);
        }
        var handler = await CreateSutAsync(state == "foreign" ? Excluded : First);
        Assert.NotNull((await handler.AuthenticateAsync()).Failure);
        await _credentials.DidNotReceiveWithAnyArgs().GetCredentialAsync(default, null!, default);
    }

    [Theory]
    [InlineData("wrong")]
    [InlineData("duplicate")]
    [InlineData("held")]
    [InlineData("valid")]
    public async Task RequiresUniqueCredentialBindingAndMatchingEnabledClient(string state)
    {
        var first = Client(First);
        _registry.FindCredentialOwnerAsync("product-invitation", Arg.Any<string>(), Arg.Any<CancellationToken>())
            .Returns(state == "duplicate" ? null : First);
        _registry.FindForAdmissionAsync(First, Arg.Any<CancellationToken>())
            .Returns(new ClientAdmission(first, state == "held", true) { Invitations = true });
        _credentials.GetCredentialAsync(Purpose, First, Arg.Any<CancellationToken>()).Returns(state == "wrong" ? "wrong" : Key);
        _credentials.GetCredentialAsync(Purpose, Second, Arg.Any<CancellationToken>()).Returns(state == "duplicate" ? Key : "other");
        var handler = await CreateSutAsync(First);
        Assert.Equal(state == "valid", (await handler.AuthenticateAsync()).Succeeded);
        await _credentials.Received(state is "duplicate" or "held" ? 0 : 1)
            .GetCredentialAsync(Purpose, First, Arg.Any<CancellationToken>());
        await _credentials.DidNotReceive().GetCredentialAsync(Purpose, Second, Arg.Any<CancellationToken>());
        await _credentials.DidNotReceive().GetCredentialAsync(Purpose, Excluded, Arg.Any<CancellationToken>());
    }

    [Fact]
    public async Task DeniedVaultAccessIsCachedOnlyBriefly()
    {
        var time = Substitute.For<TimeProvider>();
        var start = DateTimeOffset.UtcNow;
        time.GetUtcNow().Returns(start, start.AddSeconds(4), start.AddSeconds(5));
        _credentials.GetCredentialAsync(Purpose, First, Arg.Any<CancellationToken>()).Returns(Errors.KeyCustody.VaultAccessDenied, Key);
        var cache = new InternalServiceCredentialCache(_credentials, time);
        Assert.True((await cache.GetCredentialAsync(Purpose, First, default)).IsError);
        Assert.True((await cache.GetCredentialAsync(Purpose, First, default)).IsError);
        Assert.Equal(Key, (await cache.GetCredentialAsync(Purpose, First, default)).Value);
        await _credentials.Received(2).GetCredentialAsync(Purpose, First, Arg.Any<CancellationToken>());
    }
}
