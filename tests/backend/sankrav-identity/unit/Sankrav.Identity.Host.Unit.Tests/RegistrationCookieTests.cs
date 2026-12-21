using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Sankrav.Identity.Host.Authentication;

namespace Sankrav.Identity.Host.Unit.Tests;

public sealed class RegistrationCookieTests
{
    [Fact]
    public void EvictionUsesProtectedIssuanceTimeEvenWhenBrowserReordersCookies()
    {
        var clock = new Clock();
        var services = new ServiceCollection();
        services.AddSingleton<TimeProvider>(clock);
        services.AddDataProtection().UseEphemeralDataProtectionProvider();
        using var provider = services.BuildServiceProvider();
        const string resume = "/connect/authorize?state=one";
        var cookies = new List<string>();
        var ids = new List<Guid>();
        for (var i = 0; i < 5; i++)
        {
            var http = new DefaultHttpContext { RequestServices = provider };
            http.Request.Headers.Cookie = string.Join("; ", cookies);
            var id = Guid.NewGuid();
            ids.Add(id);
            PortalProtectedTokens.SetRegistration(http, id, resume, "secret", 300, "a***@test.invalid");
            var headers = http.Response.Headers.SetCookie.ToArray();
            var added = Assert.Single(headers, c => c!.StartsWith($"__Host-sankrav-registration-{id:N}=", StringComparison.Ordinal));
            Assert.DoesNotContain("secret", added, StringComparison.Ordinal);
            Assert.DoesNotContain("test.invalid", added, StringComparison.Ordinal);
            if (i == 4)
            {
                Assert.Equal(2, headers.Length);
                Assert.Contains(headers, c => c!.StartsWith($"__Host-sankrav-registration-{ids[0]:N}=;", StringComparison.Ordinal));
                cookies.RemoveAt(cookies.Count - 1);
            }
            cookies.Insert(0, added!.Split(';')[0]);
            clock.Now = clock.Now.AddSeconds(1);
        }

        var read = new DefaultHttpContext { RequestServices = provider };
        read.Request.Headers.Cookie = string.Join("; ", cookies);
        Assert.Null(PortalProtectedTokens.Registration(read, ids[0], resume, clock.Now));
        foreach (var id in ids.Skip(1))
        {
            var value = PortalProtectedTokens.Registration(read, id, resume, clock.Now);
            Assert.Equal("a***@test.invalid", value?.Masked);
            Assert.Null(PortalProtectedTokens.Registration(read, id, resume + "tampered", clock.Now));
            Assert.Null(PortalProtectedTokens.Registration(read, id, resume, clock.Now.AddSeconds(300)));
        }
    }

    private sealed class Clock : TimeProvider
    {
        internal DateTimeOffset Now { get; set; } = DateTimeOffset.UtcNow;
        public override DateTimeOffset GetUtcNow() => Now;
    }
}
