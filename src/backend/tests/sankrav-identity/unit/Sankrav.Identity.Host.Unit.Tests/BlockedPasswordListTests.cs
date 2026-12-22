using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Options;
using NSubstitute;
using Sankrav.Identity.Application.Accounts;
using Sankrav.Identity.Infrastructure.Accounts;

namespace Sankrav.Identity.Host.Unit.Tests;

public sealed class BlockedPasswordListTests
{
    private static PasswordPolicy CreateSut()
    {
        var environment = Substitute.For<IHostEnvironment>();
        environment.EnvironmentName.Returns("Production");
        var settings = new AccountOptions { BreachFile = Path.Combine(AppContext.BaseDirectory, "blocked-passwords.sha256") };
        return new PasswordPolicy(Options.Create(settings), environment);
    }

    [Fact]
    public void ShippedList_BlocksCommonPasswordsAndAllowsUnusualOnes()
    {
        using var policy = CreateSut();
        Assert.True(policy.Contains("password123"));
        Assert.True(policy.Contains("iloveyou"));
        Assert.True(policy.Contains("qwerty123"));
        Assert.False(policy.Contains("violet-harbour-93-lantern"));
    }
}
