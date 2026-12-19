using Sankrav.Identity.Application.Accounts;
using System.Security.Cryptography;
using System.Text;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Options;
using NSubstitute;
using Sankrav.Identity.Infrastructure.Accounts;
using Sankrav.Identity.Infrastructure.Delivery;

namespace Sankrav.Identity.Infrastructure.Unit.Tests;

public sealed class AccountPolicyTests
{
    private static ContactNormalizer CreateSut(bool fold = true) =>
        new(Options.Create(new AccountOptions { FoldEmailCase = fold }), Options.Create(new DeliveryOptions()));

    [Theory]
    [InlineData(" Ab.c+d@Example.com ", "AB.C+D@EXAMPLE.COM")]
    [InlineData("98765 43210", "+919876543210")]
    [InlineData("+1 (202) 555-0123", "+12025550123")]
    [InlineData("+44 20 7946 0018", "+442079460018")]
    [InlineData("a@b", null)]
    [InlineData(" ", null)]
    [InlineData("a@b.com\r\n", null)]
    [InlineData("Name <person@example.com>", null)]
    [InlineData("98765 43210 ext 98", null)]
    [InlineData("1234567", null)]
    [InlineData("a\nb@example.com", null)]
    [InlineData("+00000000", null)]
    public void Normalization_PreservesAliasesAndUsesRegion(string input, string? expected) =>
        Assert.Equal(expected, CreateSut().Parse(input)?.Normalized);

    [Fact]
    public void CaseSensitiveCompatibility_OnlyFoldsDomain() =>
        Assert.Equal("a+B@EXAMPLE.COM", CreateSut(false).Parse("a+B@example.com")?.Normalized);

    [Fact]
    public void Production_RequiresExplicitValidDigestFile()
    {
        var environment = Substitute.For<IHostEnvironment>();
        environment.EnvironmentName.Returns("Production");
        var settings = new AccountOptions();
        var options = Options.Create(settings);
        Assert.Throws<InvalidOperationException>(() => new PasswordPolicy(options, environment));
        var path = Path.GetTempFileName();
        try
        {
            settings.BreachFile = path;
            Assert.Throws<InvalidDataException>(() => new PasswordPolicy(options, environment));
            File.WriteAllText(path, "malformed");
            Assert.Throws<InvalidDataException>(() => new PasswordPolicy(options, environment));
            var bytes = SHA256.HashData(Encoding.UTF8.GetBytes("compromised"));
            File.WriteAllText(path, Convert.ToHexString(bytes));
            using var policy = new PasswordPolicy(options, environment);
            Assert.True(policy.Contains("compromised"));
            Assert.False(policy.Contains("abcdefgh"));
            Assert.False(policy.Contains(new string('x', 64)));
        }
        finally
        {
            File.Delete(path);
        }
    }
}
