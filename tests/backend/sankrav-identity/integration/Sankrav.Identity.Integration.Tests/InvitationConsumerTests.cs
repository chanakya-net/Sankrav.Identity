using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Npgsql;
using Sankrav.Identity.Application.Common.Interfaces;
using Sankrav.Identity.Application.Oidc;
using Sankrav.Identity.Client;
using Sankrav.Identity.Contracts;
using Sankrav.Identity.Domain.Enums;
using Sankrav.Identity.Infrastructure.Accounts;
using Sankrav.Identity.Infrastructure.Invitations;

namespace Sankrav.Identity.Integration.Tests;

[Collection(PostgresIntegrationGroup.Name)]
public sealed class InvitationConsumerTests(SharedPostgresFixture fixture) : IDisposable
{
    private const string Email = "sdk-test@sankrav.test";
    private const string Issuer = "https://accounts.sankrav.test";
    private const string Stub = "stub-web";
    private const string Garage = "garage-web-local";
    private const string Messages = "messages-sim-web-local";
    private readonly string _dir = Directory.CreateTempSubdirectory().FullName;

    [Fact]
    public async Task GarageRequestsVerifiedProfileAndRegistersInvitationsWithoutRequiringMfaForOrdinarySignIn()
    {
        var file = Path.Combine(_dir, "host.json");
        var db = await fixture.CreateMigratedDatabaseAsync(seedFixtures: true, hostSecretsPath: file);
        await using var host = new IdentityHostFactory(
            db.HostRuntimeConnectionString, file, db.LatestMigrationId, new QueryCountInterceptor());
        var sub = await OidcProtocolIntegrationTests.EnrollVerifiedEmailUserAsync(host, db.HostRuntimeConnectionString, Email, "SDK Test");
        using var garage = CreateSut(host, Garage);
        var protocol = garage.GetRequiredService<IIdentityProtocolClient>();
        var request = new AuthorizationRequest("state", "nonce", StubOidcClient.CreatePkce().Verifier) { SharedDevice = true };
        var url = await protocol.CreateAuthorizationAsync(request, default);
        Assert.Contains("required_verified_email=true", url.Query);
        Assert.Contains("shared_device=true", url.Query);
        Assert.DoesNotContain("acr_values", url.Query);
        using var browser = OidcProtocolIntegrationTests.CreateBrowserClient(host);
        var stub = new StubOidcClient(browser);
        var (page, location) = await stub.StartInteractiveAuthorizeAsync(url.AbsoluteUri);
        var (code, state) = await stub.SignInAndAuthorizeAsync(
            location, await page.Content.ReadAsStringAsync(), Email, "synthetic oidc phrase", "https://garage.sankrav.test/api/identity/callback");
        Assert.Equal(request.State, state);
        var identity = await protocol.RedeemAsync(new CodeRedemption(code, request.Nonce, request.CodeVerifier), default);
        Assert.Equal(sub.ToString("D"), identity.Sub);
        Assert.Equal("SDK Test", identity.Name);
        Assert.Equal(Email, identity.Email);
        Assert.True(identity.EmailVerified);
        Assert.DoesNotContain("mfa", identity.Amr);
        var invitations = garage.GetRequiredService<IInvitationClient>();
        var offer = new RegisterInvitation(new(Guid.NewGuid(), 1, "workshop"), Email, DateTimeOffset.UtcNow.AddHours(1), "join");
        var result = await invitations.RegisterAsync(offer, default);
        Assert.Equal("Queued", result.Delivery);
    }

    [Fact]
    public async Task OnlyGarageMayRegisterSevenDayOffersAndCancellationOutlivesTheWholeWindow()
    {
        var file = Path.Combine(_dir, "host.json");
        var db = await fixture.CreateMigratedDatabaseAsync(seedFixtures: true, hostSecretsPath: file);
        await using var host = new IdentityHostFactory(
            db.HostRuntimeConnectionString, file, db.LatestMigrationId, new QueryCountInterceptor());
        using var garage = CreateSut(host, Garage);
        using var messages = CreateSut(host, Messages);
        var client = garage.GetRequiredService<IInvitationClient>();
        var expiry = DateTimeOffset.UtcNow.AddDays(7);
        var request = new RegisterInvitation(new(Guid.NewGuid(), 1, "workshop"), Email, expiry, "join");
        await DeniedAsync(() => messages.GetRequiredService<IInvitationClient>().RegisterAsync(request, default));
        await DeniedAsync(() => client.RegisterAsync(request with { Expires = expiry.AddMinutes(5) }, default));
        var result = await client.RegisterAsync(request, default);
        Assert.Equal("Queued", result.Delivery);
        Assert.Equal(result, await client.RegisterAsync(request, default));

        var late = request with { Offer = request.Offer with { InvitationId = Guid.NewGuid() } };
        Assert.Equal("Cancelled", (await client.CancelOfferAsync(late.Offer, default)).Delivery);
        Assert.Equal("Cancelled", (await client.RegisterAsync(late, default)).Delivery);
        await using var connection = new NpgsqlConnection(db.DeployerConnectionString);
        await connection.OpenAsync();
        await using var query = connection.CreateCommand();
        query.CommandText = "SELECT expires FROM identity_invitation_cancellation WHERE offer=@offer";
        query.Parameters.AddWithValue("offer", late.Offer.InvitationId);
        Assert.True(Assert.IsType<DateTime>(await query.ExecuteScalarAsync()) > expiry.UtcDateTime);
    }

    [Fact]
    public async Task ARegisteredWeekLongOfferResolvesAfterTheLimitDropsToOneDay()
    {
        var file = Path.Combine(_dir, "host.json");
        var db = await fixture.CreateMigratedDatabaseAsync(seedFixtures: true, hostSecretsPath: file);
        await using var host = new IdentityHostFactory(
            db.HostRuntimeConnectionString, file, db.LatestMigrationId, new QueryCountInterceptor());
        await OidcProtocolIntegrationTests.EnrollVerifiedEmailUserAsync(host, db.HostRuntimeConnectionString, Email, "SDK Test");
        using var enrollment = OidcProtocolIntegrationTests.CreateBrowserClient(host);
        await PortalMfaAndSecurityIntegrationTests.SignInViaPortalAsync(enrollment, Email, "synthetic oidc phrase");
        var codes = await PackagedClientInteroperabilityTests.EnrollAuthenticatorAsync(enrollment);
        using var stub = CreateSut(host, Stub);
        var consumer = stub.GetRequiredService<IInvitationClient>();
        await using var connection = new NpgsqlConnection(db.DeployerConnectionString);
        await connection.OpenAsync();
        await using var cmd = connection.CreateCommand();
        cmd.CommandText = "UPDATE identity_client_registrations SET invitation_days=7 WHERE client_id='stub-web'";
        await cmd.ExecuteNonQueryAsync();
        var input = new RegisterInvitation(new(Guid.NewGuid(), 1, "shop"), Email, DateTimeOffset.UtcNow.AddDays(7), "join");
        var first = await consumer.RegisterAsync(input, default);
        cmd.CommandText = "UPDATE identity_client_registrations SET invitation_days=1 WHERE client_id='stub-web'";
        await cmd.ExecuteNonQueryAsync();
        var proof = await FinishAsync(host, db.HostRuntimeConnectionString, stub, first, codes[0]);
        var result = await consumer.ResolveAsync(proof, default);
        Assert.Equal(first.Offer, result.Invitation.Offer);
    }

    [Fact]
    public async Task TwoClientsResolveOnlyTheirOwnOfferAndOneUseHandoffForTheSameAccount()
    {
        var file = Path.Combine(_dir, "host.json");
        var db = await fixture.CreateMigratedDatabaseAsync(seedFixtures: true, hostSecretsPath: file);
        await using var host = new IdentityHostFactory(
            db.HostRuntimeConnectionString, file, db.LatestMigrationId, new QueryCountInterceptor());
        var sub = await OidcProtocolIntegrationTests.EnrollVerifiedEmailUserAsync(host, db.HostRuntimeConnectionString, Email, "SDK Test");
        using var enrollment = OidcProtocolIntegrationTests.CreateBrowserClient(host);
        await PortalMfaAndSecurityIntegrationTests.SignInViaPortalAsync(enrollment, Email, "synthetic oidc phrase");
        var codes = await PackagedClientInteroperabilityTests.EnrollAuthenticatorAsync(enrollment);

        using var stub = CreateSut(host, Stub);
        using var messages = CreateSut(host, Messages);
        var a = stub.GetRequiredService<IInvitationClient>();
        var b = messages.GetRequiredService<IInvitationClient>();
        var input = new RegisterInvitation(new(Guid.NewGuid(), 1, "local:Simulated:"), Email, DateTimeOffset.UtcNow.AddHours(1), "join");
        var first = await a.RegisterAsync(input, default);
        Assert.Equal(first, await a.RegisterAsync(input, default));
        var second = await b.RegisterAsync(input, default);
        Assert.NotEqual(first.ChallengeId, second.ChallengeId);
        Assert.NotEqual(Email, first.MaskedEmail);
        var lookup = new InvitationLookup(input.Offer, first.ChallengeId);
        Assert.Equal(first, await a.StatusAsync(lookup, default));
        await DeniedAsync(() => b.StatusAsync(lookup, default));
        await DeniedAsync(() => b.CancelAsync(lookup, default));
        await DeniedAsync(() => a.RegisterAsync(input with { Email = "other@sankrav.test" }, default));
        var proof = await FinishAsync(host, db.HostRuntimeConnectionString, stub, first, codes[0]);
        Assert.Equal(sub.ToString("D"), proof.Subject);
        await DeniedAsync(() => b.ResolveAsync(proof, default));
        await DeniedAsync(() => a.ResolveAsync(proof with { Sid = "wrong-session" }, default));
        await DeniedAsync(() => a.ResolveAsync(proof with { Subject = Guid.NewGuid().ToString("D") }, default));
        await DeniedAsync(() => a.ResolveAsync(proof with { SecurityRevision = proof.SecurityRevision + 1 }, default));
        var evidence = await a.ResolveAsync(proof, default);
        Assert.Equal(lookup, evidence.Invitation);
        await DeniedAsync(() => a.ResolveAsync(proof, default));
        var other = await FinishAsync(host, db.HostRuntimeConnectionString, messages, second, codes[1]);
        Assert.Equal(evidence.Subject, (await b.ResolveAsync(other, default)).Subject);
        var cancelled = await a.CancelAsync(lookup, default);
        Assert.Equal("Cancelled", cancelled.Delivery);
        Assert.Equal(second, await b.StatusAsync(other.Handoff.Invitation, default));
    }

    [Fact]
    public async Task CancellingBeforeRegistrationFencesLateOffersAndThrottlingRetainsRetryAfter()
    {
        var file = Path.Combine(_dir, "host.json");
        var db = await fixture.CreateMigratedDatabaseAsync(seedFixtures: true, hostSecretsPath: file);
        await using var host = new IdentityHostFactory(
            db.HostRuntimeConnectionString, file, db.LatestMigrationId, new QueryCountInterceptor());
        using var messages = CreateSut(host, Messages);
        var client = messages.GetRequiredService<IInvitationClient>();
        var offer = new InvitationReference(Guid.NewGuid(), 1, "local:Simulated:");
        var request = new RegisterInvitation(offer, Email, DateTimeOffset.UtcNow.AddHours(1), "join");
        var cancelled = await client.CancelOfferAsync(offer, default);
        Assert.Equal(new InvitationStatus(offer, offer.InvitationId, "Cancelled"), cancelled);
        Assert.Equal(cancelled, await client.CancelOfferAsync(offer, default));
        Assert.Equal(cancelled, await client.RegisterAsync(request, default));
        for (var i = 0; i < 5; i++)
        {
            request = request with { Offer = offer with { InvitationId = Guid.NewGuid() } };
            var known = await client.RegisterAsync(request, default);
            Assert.Equal("Queued", known.Delivery);
            var receipt = await client.CancelOfferAsync(request.Offer, default);
            Assert.Equal(known.ChallengeId, receipt.ChallengeId);
            Assert.Equal("Cancelled", receipt.Delivery);
        }
        request = request with { Offer = offer with { InvitationId = Guid.NewGuid() } };
        var error = await Assert.ThrowsAsync<IdentityClientException>(() => client.RegisterAsync(request, default));
        Assert.Equal(429, error.StatusCode);
        Assert.Equal(60, error.RetryAfterSeconds);
    }

    private static async Task<ResolveInvitation> FinishAsync(
        IdentityHostFactory host,
        string connection,
        ServiceProvider client,
        InvitationStatus invitation,
        string recovery)
    {
        var protocol = client.GetRequiredService<IIdentityProtocolClient>();
        var request = new AuthorizationRequest("sdk-state", "sdk-nonce", StubOidcClient.CreatePkce().Verifier, true);
        var url = await protocol.CreateAuthorizationAsync(request, default);
        using var browser = OidcProtocolIntegrationTests.CreateBrowserClient(host);
        var code = await PackagedClientInteroperabilityTests.SignInWithRecoveryAsync(browser, url, recovery);
        var identity = await protocol.RedeemAsync(new CodeRedemption(code, request.Nonce, request.CodeVerifier), default);
        Assert.Null(identity.Email);
        var session = new AuthenticatedCookieState(Guid.Parse(identity.Sub), identity.Sid,
            DateTimeOffset.FromUnixTimeSeconds(identity.AuthTime), identity.Amr, identity.SecurityRevision, true);
        using var scope = host.Services.CreateScope();
        var ticket = await ReadSyntheticMailAsync(scope.ServiceProvider, connection, invitation.ChallengeId);
        var journey = scope.ServiceProvider.GetRequiredService<InvitationJourney>();
        var destination = await journey.FinishAsync(ticket, session, default);
        Assert.NotNull(destination);
        var origin = identity.Aud == Stub ? "https://stub.sankrav.test" : "https://messages.sankrav.test:5187";
        Assert.StartsWith(origin + "/join#", destination, StringComparison.Ordinal);
        Assert.True(InvitationHandoff.TryDecode(destination.Split('#')[1], out var handoff));
        Assert.Equal(invitation.ChallengeId, handoff.Invitation.ChallengeId);
        return new ResolveInvitation(handoff, identity.Sub, identity.Sid, identity.SecurityRevision);
    }

    private static async Task<string> ReadSyntheticMailAsync(IServiceProvider services, string connection, Guid id)
    {
        await using var db = new NpgsqlConnection(connection);
        await db.OpenAsync();
        await using var query = db.CreateCommand();
        query.CommandText = "SELECT payload FROM account_delivery WHERE actor=@id";
        query.Parameters.AddWithValue("id", id);
        var bytes = Assert.IsType<byte[]>(await query.ExecuteScalarAsync());
        var body = services.GetRequiredService<AccountSecrets>().Open(bytes).Body;
        return body.Split("/Account/Invitation#", StringSplitOptions.None)[1].Split('\n')[0].Trim();
    }

    private static async Task DeniedAsync(Func<Task> call) =>
        Assert.Equal(409, (await Assert.ThrowsAsync<IdentityClientException>(call)).StatusCode);

    [Fact]
    public async Task ControllerRequiresDistinctClientCredentialAndRejectsSpoofedOrUnknownFields()
    {
        var file = Path.Combine(_dir, "host.json");
        var db = await fixture.CreateMigratedDatabaseAsync(seedFixtures: true, hostSecretsPath: file);
        await using var host = new IdentityHostFactory(
            db.HostRuntimeConnectionString, file, db.LatestMigrationId, new QueryCountInterceptor());
        var store = host.Services.GetRequiredService<IServiceCredentialProvider>();
        var valid = (await store.GetCredentialAsync(ServiceCredentialPurpose.ProductInvitation, Stub, default)).Value;
        var other = (await store.GetCredentialAsync(ServiceCredentialPurpose.ProductInvitation, Messages, default)).Value;
        var signals = (await store.GetCredentialAsync(ServiceCredentialPurpose.ProductSignal, "stub", default)).Value;
        using var browser = host.CreateClient();
        foreach (var key in new[] { valid, other, signals })
        {
            using var post = new HttpRequestMessage(HttpMethod.Post, "/api/v1/invitations/register");
            post.Headers.Authorization = new AuthenticationHeaderValue("Bearer", key);
            post.Headers.Add("X-Sankrav-Client", Stub);
            post.Content = JsonContent.Create(new { role = "Admin", product = "foreign" });
            using var response = await browser.SendAsync(post);
            Assert.Equal(key == valid ? HttpStatusCode.BadRequest : HttpStatusCode.Unauthorized, response.StatusCode);
        }
    }

    private static ServiceProvider CreateSut(IdentityHostFactory host, string clientId)
    {
        var product = clientId switch { Stub => "stub", Garage => "garage", _ => "messages-sim" };
        var settings = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["Issuer"] = Issuer,
            ["Product"] = product,
            ["ClientId"] = clientId,
            ["PublicOrigin"] = clientId == Stub ? "https://stub.sankrav.test" : "https://messages.sankrav.test:5187",
            ["CallbackPath"] = clientId == Stub ? "/signin-callback" : "/auth/identity/callback",
            ["CredentialReferences:Redemption"] = "identity--code-redemption--" + clientId,
            ["CredentialReferences:Status"] = "identity--status-query--" + product,
            ["CredentialReferences:Signals"] = "identity--product-signal--" + product,
            ["CredentialReferences:Delivery"] = "identity--event-delivery--" + product,
            ["CredentialReferences:Invitations"] = "identity--product-invitation--" + clientId,
        }).Build();
        var services = new ServiceCollection();
        services.AddSankravIdentityClient(settings);
        if (clientId == Garage)
        {
            services.Configure<IdentityClientOptions>(options =>
            {
                options.PublicOrigin = "https://garage.sankrav.test";
                options.CallbackPath = "/api/identity/callback";
                options.RequireVerifiedEmail = true;
                options.Scopes = ["openid", "profile", "email"];
                options.RequiredMethods = [];
            });
        }
        services.AddHttpClient("SankravIdentity").ConfigurePrimaryHttpMessageHandler(host.Server.CreateHandler);
        services.AddSingleton<IIdentityCredentialSource>(
            new Credentials(host.Services.GetRequiredService<IServiceCredentialProvider>(), clientId));
        return services.BuildServiceProvider();
    }

    private sealed class Credentials(IServiceCredentialProvider store, string clientId) : IIdentityCredentialSource
    {
        public async ValueTask<string> GetAsync(string reference, CancellationToken cancellationToken)
        {
            var purpose = reference == "identity--product-invitation--" + clientId
                ? ServiceCredentialPurpose.ProductInvitation : ServiceCredentialPurpose.CodeRedemption;
            return (await store.GetCredentialAsync(purpose, clientId, cancellationToken)).Value;
        }
    }

    public void Dispose() => Directory.Delete(_dir, recursive: true);
}
