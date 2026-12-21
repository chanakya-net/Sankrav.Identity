using System.Security.Claims;
using System.Text.Encodings.Web;
using ErrorOr;
using Microsoft.AspNetCore.Antiforgery;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.Abstractions;
using Microsoft.AspNetCore.Mvc.Filters;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using NSubstitute;
using NSubstitute.ExceptionExtensions;
using Sankrav.Identity.Application.Common.Interfaces;
using Sankrav.Identity.Application.Common.Options;
using Sankrav.Identity.Application.Features.Delivery.Commands.SendNotification;
using Sankrav.Identity.Application.Features.FeatureSwitches.Commands.UpdateFeatureSwitch;
using Sankrav.Identity.Application.Features.FeatureSwitches.Queries.ListFeatureSwitches;
using Sankrav.Identity.Application.Features.Health.Queries.GetReadiness;
using Sankrav.Identity.Domain.Entities;
using Sankrav.Identity.Domain.Enums;
using Sankrav.Identity.Domain.ValueObjects;
using Sankrav.Identity.Host.Authentication;
using Sankrav.Identity.Host.Controllers;
using Sankrav.Identity.Host.Endpoints;
using Sankrav.Identity.Host.Middleware;
using Wolverine;
using IdentityDeliveryOptions = Sankrav.Identity.Infrastructure.Delivery.DeliveryOptions;

namespace Sankrav.Identity.Host.Unit.Tests;

public sealed class HostControllersAndAuthTests
{
    [Fact]
    public async Task InternalServiceAuth_CachesCredentialsEnforcesAllowListAndAttributesOperators()
    {
        var creds = Substitute.For<IServiceCredentialProvider>();
        creds.GetCredentialAsync(ServiceCredentialPurpose.PlatformAdmin, "ops-alice", Arg.Any<CancellationToken>())
            .Returns("alice-admin-key");

        var cache = new InternalServiceCredentialCache(creds, TimeProvider.System);
        var platformOpts = Options.Create(new IdentityPlatformOptions
        {
            ExposeInternalEndpoints = true,
            AllowedInternalAdminPrincipals = ["host", "ops-alice"],
        });
        var optionsMonitor = Substitute.For<IOptionsMonitor<InternalServiceAuthenticationOptions>>();
        optionsMonitor.Get(Arg.Any<string>()).Returns(new InternalServiceAuthenticationOptions());
        var scheme = new AuthenticationScheme(
            InternalServiceAuthenticationHandler.SchemeName,
            null,
            typeof(InternalServiceAuthenticationHandler));

        InternalServiceAuthenticationHandler CreateHandler(IOptions<IdentityPlatformOptions>? opts = null) => new(
            optionsMonitor,
            NullLoggerFactory.Instance,
            UrlEncoder.Default,
            cache,
            opts ?? platformOpts);

        // Disabled internal endpoints return NoResult without touching credentials.
        var disabledCtx = BuildInternalCtx("alice-admin-key", InternalServiceAuthenticationHandler.PlatformAdminScope, "ops-alice");
        var hDisabled = CreateHandler(Options.Create(new IdentityPlatformOptions { ExposeInternalEndpoints = false }));
        await hDisabled.InitializeAsync(scheme, disabledCtx);
        Assert.True((await hDisabled.AuthenticateAsync()).None);

        // Unlisted principal rejected BEFORE touching credential store (no Key Vault spam).
        var roguePrincipalCtx = BuildInternalCtx("any-key", InternalServiceAuthenticationHandler.PlatformAdminScope, "rogue");
        var hRogue = CreateHandler();
        await hRogue.InitializeAsync(scheme, roguePrincipalCtx);
        Assert.False((await hRogue.AuthenticateAsync()).Succeeded);
        await creds.DidNotReceive().GetCredentialAsync(
            ServiceCredentialPurpose.PlatformAdmin, "rogue", Arg.Any<CancellationToken>());

        // Valid per-operator credential authenticates as operator:ops-alice and caches lookup.
        var okCtx1 = BuildInternalCtx("alice-admin-key", InternalServiceAuthenticationHandler.PlatformAdminScope, "ops-alice");
        var hOk1 = CreateHandler();
        await hOk1.InitializeAsync(scheme, okCtx1);
        var ok1 = await hOk1.AuthenticateAsync();
        Assert.True(ok1.Succeeded);
        Assert.Equal("operator:ops-alice", ok1.Principal!.Identity!.Name);

        var wrongCtx = BuildInternalCtx("wrong-key", InternalServiceAuthenticationHandler.PlatformAdminScope, "ops-alice");
        var hWrong = CreateHandler();
        await hWrong.InitializeAsync(scheme, wrongCtx);
        Assert.False((await hWrong.AuthenticateAsync()).Succeeded);

        // Second call hit the 60s cache instead of calling IServiceCredentialProvider again.
        await creds.Received(1).GetCredentialAsync(
            ServiceCredentialPurpose.PlatformAdmin, "ops-alice", Arg.Any<CancellationToken>());
        cache.Clear();
    }

    [Fact]
    public async Task HealthEndpoints_ReturnLiveAndPublicReadyPayloads()
    {
        var bus = Substitute.For<IMessageBus>();
        var snapshot = new ReadinessSnapshot
        {
            IsReady = true,
            Component = "host",
            DatabaseHealthy = true,
            SchemaMatched = true,
            SecretStoreHealthy = true,
            KeyRingHealthy = true,
            SigningKeysHealthy = true,
            CheckedAtUtc = DateTimeOffset.UnixEpoch,
        };
        bus.InvokeAsync<ErrorOr<ReadinessSnapshot>>(Arg.Any<GetReadinessQuery>(), Arg.Any<CancellationToken>())
            .Returns(snapshot);

        Assert.NotNull(HealthEndpoints.HandleLive(TimeProvider.System));
        Assert.NotNull(await HealthEndpoints.HandleReadyAsync(bus, new DefaultHttpContext(), CancellationToken.None));
    }

    [Fact]
    public async Task FeatureSwitchesController_EnforcesExposeFlagAndAuthenticatedActor()
    {
        var bus = Substitute.For<IMessageBus>();
        var switchDto = new FeatureSwitchDto("sms_delivery", false, "SMS", "operator:ops-alice", DateTimeOffset.UnixEpoch);
        IReadOnlyList<FeatureSwitchDto> list = [switchDto];
        bus.InvokeAsync<ErrorOr<IReadOnlyList<FeatureSwitchDto>>>(Arg.Any<ListFeatureSwitchesQuery>(), Arg.Any<CancellationToken>())
            .Returns(ErrorOrFactory.From(list));
        bus.InvokeAsync<ErrorOr<FeatureSwitchDto>>(Arg.Any<UpdateFeatureSwitchCommand>(), Arg.Any<CancellationToken>())
            .Returns(switchDto);

        var hiddenOpts = Options.Create(new IdentityPlatformOptions { ExposeInternalEndpoints = false });
        var hiddenController = new FeatureSwitchesController(bus, hiddenOpts)
        {
            ControllerContext = new ControllerContext { HttpContext = new DefaultHttpContext() },
        };
        Assert.IsType<NotFoundResult>(await hiddenController.List(CancellationToken.None));
        Assert.IsType<NotFoundResult>(await hiddenController.Update(
            "sms_delivery", new UpdateFeatureSwitchRequest(false, "t"), CancellationToken.None));

        var exposedOpts = Options.Create(new IdentityPlatformOptions { ExposeInternalEndpoints = true });
        var anonController = new FeatureSwitchesController(bus, exposedOpts)
        {
            ControllerContext = new ControllerContext { HttpContext = new DefaultHttpContext() },
        };
        Assert.IsType<UnauthorizedResult>(await anonController.Update(
            "sms_delivery", new UpdateFeatureSwitchRequest(false, "test"), CancellationToken.None));

        var authCtx = new DefaultHttpContext
        {
            User = new ClaimsPrincipal(new ClaimsIdentity(
                [new Claim(ClaimTypes.Name, "operator:ops-alice")], "InternalService")),
        };
        var switchController = new FeatureSwitchesController(bus, exposedOpts)
        {
            ControllerContext = new ControllerContext { HttpContext = authCtx },
        };
        Assert.IsType<OkObjectResult>(await switchController.List(CancellationToken.None));
        Assert.IsType<OkObjectResult>(await switchController.Update(
            "sms_delivery", new UpdateFeatureSwitchRequest(false, "test"), CancellationToken.None));
    }

    [Fact]
    public async Task TestDeliverySinkController_RequiresExposeFlagOptInAndNonProduction()
    {
        var bus = Substitute.For<IMessageBus>();
        var reader = Substitute.For<ICapturedMessageReader>();
        var prodEnv = Substitute.For<IHostEnvironment>();
        prodEnv.EnvironmentName.Returns(Environments.Production);
        var enabledOpts = Options.Create(new IdentityDeliveryOptions { EnableTestSinkApi = true });
        var disabledOpts = Options.Create(new IdentityDeliveryOptions { EnableTestSinkApi = false });
        var exposedPlatform = Options.Create(new IdentityPlatformOptions { ExposeInternalEndpoints = true });
        var hiddenPlatform = Options.Create(new IdentityPlatformOptions { ExposeInternalEndpoints = false });
        var emailReq = new SendEmailRequest("a@sankrav.test", "s", "b");
        var smsReq = new SendSmsRequest("+15550100003", "b");

        var prodSink = new TestDeliverySinkController(bus, reader, prodEnv, enabledOpts, exposedPlatform)
        {
            ControllerContext = new ControllerContext { HttpContext = new DefaultHttpContext() },
        };
        Assert.IsType<NotFoundResult>(await prodSink.SendEmail(emailReq, CancellationToken.None));
        Assert.IsType<NotFoundResult>(await prodSink.SendSms(smsReq, CancellationToken.None));
        Assert.IsType<NotFoundResult>(await prodSink.ListMessages(null, 10, CancellationToken.None));

        var devEnv = Substitute.For<IHostEnvironment>();
        devEnv.EnvironmentName.Returns(Environments.Development);
        var hiddenSink = new TestDeliverySinkController(bus, reader, devEnv, enabledOpts, hiddenPlatform)
        {
            ControllerContext = new ControllerContext { HttpContext = new DefaultHttpContext() },
        };
        Assert.IsType<NotFoundResult>(await hiddenSink.ListMessages(null, 10, CancellationToken.None));

        var disabledSink = new TestDeliverySinkController(bus, reader, devEnv, disabledOpts, exposedPlatform)
        {
            ControllerContext = new ControllerContext { HttpContext = new DefaultHttpContext() },
        };
        Assert.IsType<NotFoundResult>(await disabledSink.ListMessages(null, 10, CancellationToken.None));

        var msgId = Guid.CreateVersion7();
        bus.InvokeAsync<ErrorOr<Guid>>(Arg.Any<SendEmailCommand>(), Arg.Any<CancellationToken>()).Returns(msgId);
        bus.InvokeAsync<ErrorOr<Guid>>(Arg.Any<SendSmsCommand>(), Arg.Any<CancellationToken>()).Returns(msgId);
        var captured = DeliveryMessage.CreateEmail("a@sankrav.test", "s", "b", "c1", DateTimeOffset.UnixEpoch).Value;
        reader.ListAsync(null, 10, Arg.Any<CancellationToken>()).Returns([captured]);

        var devSink = new TestDeliverySinkController(bus, reader, devEnv, enabledOpts, exposedPlatform)
        {
            ControllerContext = new ControllerContext { HttpContext = new DefaultHttpContext() },
        };
        Assert.IsType<AcceptedResult>(await devSink.SendEmail(emailReq, CancellationToken.None));
        Assert.IsType<AcceptedResult>(await devSink.SendSms(smsReq, CancellationToken.None));
        Assert.IsType<OkObjectResult>(await devSink.ListMessages(null, 10, CancellationToken.None));
    }

    [Fact]
    public async Task AntiforgeryFilterAndKeyRingCanaryCommand_WorkAsExpected()
    {
        var antiforgery = Substitute.For<IAntiforgery>();
        var filter = new AntiforgeryValidationFilter(antiforgery);

        var getCtx = CreateAuthFilterContext(HttpMethods.Get, ignored: false);
        await filter.OnAuthorizationAsync(getCtx);
        Assert.Null(getCtx.Result);

        var ignoredCtx = CreateAuthFilterContext(HttpMethods.Post, ignored: true);
        await filter.OnAuthorizationAsync(ignoredCtx);
        Assert.Null(ignoredCtx.Result);

        var validPostCtx = CreateAuthFilterContext(HttpMethods.Post, ignored: false);
        await filter.OnAuthorizationAsync(validPostCtx);
        Assert.Null(validPostCtx.Result);

        antiforgery.ValidateRequestAsync(Arg.Any<HttpContext>())
            .ThrowsAsync(new AntiforgeryValidationException("Missing token"));
        var invalidPostCtx = CreateAuthFilterContext(HttpMethods.Put, ignored: false);
        await filter.OnAuthorizationAsync(invalidPostCtx);
        Assert.Equal(StatusCodes.Status400BadRequest, Assert.IsType<ObjectResult>(invalidPostCtx.Result).StatusCode);

        var sc = new ServiceCollection();
        sc.AddSingleton<IDataProtectionProvider>(DataProtectionProvider.Create("Sankrav.Identity.CanaryTest"));
        await using var sp = sc.BuildServiceProvider();
        Assert.Equal(0, Program.RunKeyRingCanaryCommand(sp, "protect", "hello"));
        Assert.Equal(2, Program.RunKeyRingCanaryCommand(sp, "invalid", "hello"));
    }

    private static DefaultHttpContext BuildInternalCtx(string key, string scope, string principal)
    {
        var ctx = new DefaultHttpContext();
        ctx.Request.Headers[InternalServiceAuthenticationHandler.KeyHeaderName] = key;
        ctx.Request.Headers[InternalServiceAuthenticationHandler.ScopeHeaderName] = scope;
        ctx.Request.Headers[InternalServiceAuthenticationHandler.PrincipalHeaderName] = principal;
        return ctx;
    }

    private static AuthorizationFilterContext CreateAuthFilterContext(string method, bool ignored)
    {
        var http = new DefaultHttpContext();
        http.Request.Method = method;
        var descriptor = new ActionDescriptor
        {
            EndpointMetadata = ignored ? [new IgnoreAntiforgeryTokenAttribute()] : [],
        };
        return new AuthorizationFilterContext(new ActionContext(http, new RouteData(), descriptor), []);
    }
}
