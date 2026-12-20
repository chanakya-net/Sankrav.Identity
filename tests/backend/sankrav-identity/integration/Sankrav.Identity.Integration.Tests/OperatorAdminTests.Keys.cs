using System.Net;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.AspNetCore.WebUtilities;
using Sankrav.Identity.Admin;

namespace Sankrav.Identity.Integration.Tests;

public sealed partial class OperatorAdminTests
{
    [Theory]
    [InlineData("oidc")]
    [InlineData("event")]
    public async Task KeyLifecycleRequiresOverlapAndProtectsTheOnlyCurrentKey(string registry)
    {
        await using var app = await CreateSutAsync();
        using var browser = app.Browser();
        await StartAsync(browser);
        await LoginAsync(browser, app.Credentials());
        var prefix = registry + ":";
        if (registry == "event")
        {
            // The database fixture has no Worker bootstrap. Stage a genuine first public key before exercising rotation.
            var seed = new PlatformChange(Guid.NewGuid(), "event:baseline", "register-next", "Bootstrap test", "new")
            {
                PublicJwk = PublicKey("baseline")
            };
            (await PostPlatformAsync(app, browser, "keys", seed)).EnsureSuccessStatusCode();
            await AgeKeyAsync(app, registry);
            var activate = await KeyCommandAsync(browser, prefix, "Next", "promote");
            (await PostPlatformAsync(app, browser, "keys", activate)).EnsureSuccessStatusCode();
        }
        var next = new PlatformChange(Guid.NewGuid(), prefix + "rotation", "register-next", "Test rotation", "new")
        {
            PublicJwk = registry == "event" ? PublicKey("rotation") : null
        };
        (await PostPlatformAsync(app, browser, "keys", next)).EnsureSuccessStatusCode();
        var premature = await KeyCommandAsync(browser, prefix, "Next", "promote");
        Assert.Equal(HttpStatusCode.Conflict, (await PostPlatformAsync(app, browser, "keys", premature)).StatusCode);
        await AgeKeyAsync(app, registry);
        var promote = await KeyCommandAsync(browser, prefix, "Next", "promote");
        (await PostPlatformAsync(app, browser, "keys", promote)).EnsureSuccessStatusCode();
        var deny = await KeyCommandAsync(browser, prefix, "Current", "deny");
        Assert.Equal(HttpStatusCode.Conflict, (await PostPlatformAsync(app, browser, "keys", deny)).StatusCode);
        var retire = await KeyCommandAsync(browser, prefix, "Previous", "retire");
        Assert.Equal(HttpStatusCode.Conflict, (await PostPlatformAsync(app, browser, "keys", retire)).StatusCode);
        await AgeKeyAsync(app, registry);
        retire = await KeyCommandAsync(browser, prefix, "Previous", "retire");
        (await PostPlatformAsync(app, browser, "keys", retire)).EnsureSuccessStatusCode();

        var replace = next with
        {
            Id = prefix + "replacement",
            OperationId = Guid.NewGuid(),
            PublicJwk = registry == "event" ? PublicKey("replacement") : null
        };
        (await PostPlatformAsync(app, browser, "keys", replace)).EnsureSuccessStatusCode();
        await AgeKeyAsync(app, registry);
        deny = await KeyCommandAsync(browser, prefix, "Current", "deny");
        (await PostPlatformAsync(app, browser, "keys", deny with { Replacement = "replacement" })).EnsureSuccessStatusCode();
        var current = await KeyCommandAsync(browser, prefix, "Current", "deny");
        Assert.Equal(prefix + "replacement", current.Id);
    }

    [Fact]
    public async Task EventKeysRejectMalformedAndPrivateInputWithoutPersistingIt()
    {
        await using var app = await CreateSutAsync();
        using var browser = app.Browser();
        await StartAsync(browser);
        await LoginAsync(browser, app.Credentials());
        var valid = PublicKey("event-x");
        foreach (var payload in new[] { "{", "[]", "{}", valid.Replace("{", "{\"d\":\"private\",", StringComparison.Ordinal) })
        {
            var cmd = new PlatformChange(Guid.NewGuid(), "event:event-x", "register-next", "Test invalid JWK", "new")
            {
                PublicJwk = payload
            };
            Assert.Equal(HttpStatusCode.Conflict, (await PostPlatformAsync(app, browser, "keys", cmd)).StatusCode);
        }
        Assert.DoesNotContain("event-x", await browser.GetStringAsync("keys"), StringComparison.Ordinal);
    }

    private static Task AgeKeyAsync(OperatorHost app, string registry) =>
        app.SqlAsync(registry == "oidc"
            ? """
              UPDATE identity_key_references SET verified_at_utc=now(),created_at_utc=now()-interval '2 days',
                state_changed_at_utc=now()-interval '2 days' WHERE state IN ('Previous','Next')
              """
            : """
              UPDATE identity_event_key_references SET created_at_utc=now()-interval '2 days',
                state_changed_at_utc=now()-interval '2 days' WHERE state IN ('Previous','Next')
              """);

    private static string PublicKey(string id)
    {
        using var key = RSA.Create(2048);
        var parameters = key.ExportParameters(false);
        return JsonSerializer.Serialize(new
        {
            kid = id,
            kty = "RSA",
            alg = "RS256",
            n = WebEncoders.Base64UrlEncode(parameters.Modulus!),
            e = WebEncoders.Base64UrlEncode(parameters.Exponent!)
        });
    }

    private static async Task<PlatformChange> KeyCommandAsync(HttpClient client, string prefix, string state, string action)
    {
        var keys = await client.GetFromJsonAsync<JsonElement>("keys");
        var key = Assert.Single(keys.GetProperty("items").EnumerateArray(), k =>
            k.GetProperty("id").GetString()!.StartsWith(prefix, StringComparison.Ordinal) && k.GetProperty("status").GetString() == state);
        return new PlatformChange(
            Guid.NewGuid(), key.GetProperty("id").GetString()!, action, "Rotation test", key.GetProperty("version").GetString()!);
    }
}
