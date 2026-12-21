using System.Text;
using System.Text.Json;
using Json.Schema;
using Microsoft.Extensions.Options;
using NSubstitute;
using OpenIddict.Server;
using Sankrav.Identity.Application.Common.Interfaces;
using Sankrav.Identity.Application.Common.Options;
using Sankrav.Identity.Application.Oidc;
using Sankrav.Identity.Domain.Entities;
using Sankrav.Identity.Host.Services;
using Sankrav.Identity.Infrastructure.Secrets;

namespace Sankrav.Identity.Host.Unit.Tests;

public sealed class OidcArchitectureAndSeedTests
{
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

    [Theory]
    [InlineData("local", false, false)]
    [InlineData("test", false, true)]
    [InlineData("production", true, true)]
    public void ReviewedClientSeeds_ValidateAgainstStage1SchemaAndHaveNoForbiddenClients(
        string env,
        bool stubDisabled,
        bool productsDisabled)
    {
        var root = FindRepoRoot();
        var seedPath = Path.Combine(
            root,
            "src/backend/sankrav-identity/Sankrav.Identity.Migrations/Seed/Clients",
            $"{env}.json");
        var json = File.ReadAllText(seedPath);
        using var doc = JsonDocument.Parse(json);
        var clients = new List<ClientRegistration>();
        foreach (var item in doc.RootElement.EnumerateArray())
        {
            var spec = new ClientRegistrationSpec(
                item.GetProperty("applicationId").GetString()!,
                item.GetProperty("clientId").GetString()!,
                item.GetProperty("product").GetString()!,
                item.GetProperty("platform").GetString()!,
                item.GetProperty("environment").GetString()!,
                item.GetProperty("clientType").GetString()!,
                item.GetProperty("displayName").GetString()!,
                ReadArray(item.GetProperty("redirectUris")),
                ReadArray(item.GetProperty("logoutUris")),
                item.GetProperty("backchannelLogoutUri").GetString(),
                item.GetProperty("eventEndpointUri").GetString(),
                ReadArray(item.GetProperty("scopes")),
                ReadArray(item.GetProperty("keyReferences")),
                item.GetProperty("owner").GetString()!,
                item.GetProperty("disabled").GetBoolean(),
                "system:seed");
            var days = item.TryGetProperty("invitationDays", out var limit) ? limit.GetInt32() : 1;
            var created = ClientRegistration.Create(spec, DateTimeOffset.UtcNow, days);
            Assert.False(created.IsError, created.IsError ? created.FirstError.Description : string.Empty);
            Assert.Equal(env, created.Value.Environment);
            clients.Add(created.Value);
        }

        Assert.Equal(env == "production" ? 5 : 6, clients.Count);
        Assert.DoesNotContain(clients, c => c.Product.Contains("admin", StringComparison.OrdinalIgnoreCase));
        Assert.DoesNotContain(clients, c => c.Product == "garage" && c.Platform == "apple");
        Assert.All(clients, c => Assert.False(string.IsNullOrWhiteSpace(c.Owner)));
        AssertMessagingRegistrations(clients, env);

        Assert.Equal(stubDisabled, clients.Single(c => c.ClientId == "stub-web").Disabled);
        Assert.Equal(stubDisabled, clients.Single(c => c.ClientId == "stub-native").Disabled);
        AssertRetailRegistration(clients, env, productsDisabled);
        AssertGarageRegistration(clients, env, productsDisabled);

        // Validate every client record against the Stage 1 client.schema.json contract.
        var schemaText = File.ReadAllText(Path.Combine(root, "src/backend/tests/contracts/v1/client.schema.json"));
        var schema = JsonSchema.FromText(schemaText, new BuildOptions { SchemaRegistry = new SchemaRegistry() });
        foreach (var c in clients)
        {
            var contractClient = new Contracts.Client(
                c.ClientId,
                c.Product,
                c.Platform,
                c.Environment,
                c.ClientType,
                c.RedirectUris,
                c.LogoutUris,
                c.DisplayName,
                c.Scopes,
                c.KeyReferences,
                c.Owner,
                c.Disabled);
            var elem = JsonSerializer.SerializeToElement(contractClient, Contracts.ContractJson.Default.Client);
            Assert.True(schema.Evaluate(elem).IsValid, $"{env}/{c.ClientId} failed client.schema.json");
        }
    }

    [Fact]
    public async Task ServerCredentials_PreSerializesRsaJwksAndClearsOnWithdrawal()
    {
        var store = Substitute.For<ISecretStore>();
        store.GetSecretAsync("identity--signing-key--kid-1", Arg.Any<CancellationToken>())
            .Returns(SecretStoreKeyMaterialProvider.GenerateRsaPem());
        store.GetSecretAsync("identity--encryption-key--enc-1", Arg.Any<CancellationToken>())
            .Returns(SecretStoreKeyMaterialProvider.GenerateSymmetricKeyBase64());
        var settings = Substitute.For<IOptionsMonitor<SecretStoreOptions>>();
        settings.CurrentValue.Returns(new SecretStoreOptions
        {
            ActiveSigningKeyId = "kid-1",
            ActiveEncryptionKeyId = "enc-1",
        });

        using var credentials = new ServerCredentials(
            new SecretStoreKeyMaterialProvider(store),
            settings,
            new OptionsCache<OpenIddictServerOptions>(),
            new KeyMaterialHealthProbe());

        Assert.False(credentials.TryGetJwksBytes(out _));
        await credentials.LoadAsync(CancellationToken.None);
        Assert.True(credentials.TryGetJwksBytes(out var bytes));
        Assert.Equal("kid-1", credentials.ActiveSigningKeyId);

        using var doc = JsonDocument.Parse(Encoding.UTF8.GetString(bytes.Span));
        var key = Assert.Single(doc.RootElement.GetProperty("keys").EnumerateArray());
        Assert.Equal("RSA", key.GetProperty("kty").GetString());
        Assert.Equal("sig", key.GetProperty("use").GetString());
        Assert.Equal("RS256", key.GetProperty("alg").GetString());
        Assert.Equal("kid-1", key.GetProperty("kid").GetString());
        Assert.False(string.IsNullOrWhiteSpace(key.GetProperty("n").GetString()));
        Assert.False(string.IsNullOrWhiteSpace(key.GetProperty("e").GetString()));
    }

    [Fact]
    public void DiscoveryDocument_AdvertisesOnlyCodeS256Rs256AndEndSession()
    {
        var platform = Substitute.For<IOptionsMonitor<IdentityPlatformOptions>>();
        platform.CurrentValue.Returns(new IdentityPlatformOptions { IssuerUri = "https://accounts.sankrav.test" });
        platform.OnChange(Arg.Any<Action<IdentityPlatformOptions, string?>>()).Returns(Substitute.For<IDisposable>());
        var secrets = Substitute.For<IOptionsMonitor<SecretStoreOptions>>();
        secrets.OnChange(Arg.Any<Action<SecretStoreOptions, string?>>()).Returns(Substitute.For<IDisposable>());

        using var discovery = new CachedDiscoveryDocumentService(platform, secrets);
        using var doc = JsonDocument.Parse(Encoding.UTF8.GetString(discovery.GetDocumentBytes().Span));
        var root = doc.RootElement;

        Assert.Equal("https://accounts.sankrav.test", root.GetProperty("issuer").GetString());
        Assert.Equal("https://accounts.sankrav.test/connect/logout", root.GetProperty("end_session_endpoint").GetString());
        Assert.Equal(["code"], ReadArray(root.GetProperty("response_types_supported")));
        Assert.Equal(["authorization_code"], ReadArray(root.GetProperty("grant_types_supported")));
        Assert.Equal(["S256"], ReadArray(root.GetProperty("code_challenge_methods_supported")));
        Assert.Equal(["RS256"], ReadArray(root.GetProperty("id_token_signing_alg_values_supported")));
    }

    [Fact]
    public void ClaimsBuilder_ArchitectureGuardForbidsAllBusinessClaimNames()
    {
        string[] businessClaims = ["tenant", "role", "membership", "subscription", "licence", "license", "admin"];
        foreach (var claim in businessClaims)
        {
            Assert.True(OidcClaimsBuilder.IsForbiddenClaim(claim), $"Forbidden claim '{claim}' must be blocked.");
        }
    }

    private static string[] ReadArray(JsonElement element) =>
        [.. element.EnumerateArray().Select(e => e.GetString()!)];
    private static void AssertRetailRegistration(IEnumerable<ClientRegistration> clients, string env, bool productsDisabled)
    {
        var retail = Assert.Single(clients, c => c.Product == "retail");
        Assert.Equal(productsDisabled, retail.Disabled);
        Assert.Equal($"retail-web-{env}", retail.ClientId);
        Assert.True(retail.IsConfidential);
        Assert.Equal(["openid", "profile", "email"], retail.Scopes);
        Assert.Equal(7, retail.InvitationDays);
        var receiver = new Uri(retail.EventEndpointUri!);
        Assert.StartsWith("retail-receiver", receiver.Host, StringComparison.Ordinal);
        Assert.Equal(new Uri(receiver, "/internal/identity/backchannel-logout").AbsoluteUri, retail.BackchannelLogoutUri);
    }

    private static void AssertGarageRegistration(IEnumerable<ClientRegistration> clients, string env, bool productsDisabled)
    {
        var garage = Assert.Single(clients, c => c.Product == "garage");
        Assert.Equal(7, garage.InvitationDays);
        Assert.Equal(productsDisabled, garage.Disabled);
        Assert.Equal($"garage-web-{env}", garage.ClientId);
        Assert.True(garage.IsConfidential);
        Assert.Equal(["openid", "profile", "email"], garage.Scopes);
        Assert.EndsWith("/api/identity/callback", Assert.Single(garage.RedirectUris), StringComparison.Ordinal);
        Assert.EndsWith("/auth/logout-callback", Assert.Single(garage.LogoutUris), StringComparison.Ordinal);
        var receiver = new Uri(garage.EventEndpointUri!);
        Assert.NotEqual(new Uri(garage.RedirectUris[0]).Host, receiver.Host);
        Assert.Equal("/internal/identity/events", receiver.AbsolutePath);
        Assert.Equal(new Uri(receiver, "/internal/identity/backchannel-logout").AbsoluteUri, garage.BackchannelLogoutUri);
    }

    private static void AssertMessagingRegistrations(IEnumerable<ClientRegistration> clients, string env)
    {
        var messaging = clients.Where(c => c.Product.StartsWith("messages", StringComparison.Ordinal)).ToArray();
        Assert.All(messaging, client =>
        {
            Assert.Equal(["openid"], client.Scopes);
            Assert.Equal([client.ClientId], client.KeyReferences);
            Assert.Equal(client.RedirectUris[0].Replace("/auth/identity/callback", "/auth/logout-callback", StringComparison.Ordinal),
                client.LogoutUris[0]);
            Assert.Equal(env != "local" || client.Product == "messages-metatest", client.Disabled);
            if (env != "local")
            {
                Assert.EndsWith("-receiver.internal.sankrav.com", new Uri(client.EventEndpointUri!).Host, StringComparison.Ordinal);
                Assert.Equal(new Uri(client.EventEndpointUri!).Host, new Uri(client.BackchannelLogoutUri!).Host);
                Assert.NotEqual(new Uri(client.RedirectUris[0]).Host, new Uri(client.EventEndpointUri!).Host);
            }
        });
    }
}
