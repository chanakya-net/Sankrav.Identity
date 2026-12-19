using FluentValidation;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using NSubstitute;
using Sankrav.Identity.Application.Accounts;
using Sankrav.Identity.Domain.Common.Errors;

namespace Sankrav.Identity.Application.Unit.Tests;

public sealed class AccountValidationTests
{
    private static readonly RequestOrigin Origin = new("accounts", "network");
    private static readonly DateTimeOffset Now = DateTimeOffset.UtcNow;
    private static readonly Authentication Recent = new(Guid.NewGuid(), 1, "password", Now);
    private static readonly Destination Email = new("email", "test@sankrav.test", "TEST@SANKRAV.TEST");
    private static readonly Destination Phone = new("phone", "+12025550123", "+12025550123");
    private static readonly Registration Registration = new("Test", "en", true);

    private static ServiceProvider CreateSut()
    {
        var services = new ServiceCollection();
        var blocklist = Substitute.For<IPasswordBlocklist>();
        blocklist.Contains("known breach").Returns(true);
        var normalizer = Substitute.For<IContactNormalizer>();
        normalizer.Parse(Email.Original).Returns(Email);
        services.AddSingleton(normalizer);
        services.AddSingleton(blocklist);
        services.AddSingleton(Substitute.For<IAccountStore>());
        services.AddSingleton(TimeProvider.System);
        services.AddSingleton(Options.Create(new AccountOptions()));
        services.AddApplication();
        services.AddAccountOperations();
        return services.BuildServiceProvider(new ServiceProviderOptions { ValidateOnBuild = true, ValidateScopes = true });
    }

    [Fact]
    public async Task InvalidCommands_AreRejectedBeforePersistenceWithSafeCatalogueErrors()
    {
        await using var provider = CreateSut();
        using var scope = provider.CreateScope();
        var accounts = scope.ServiceProvider.GetRequiredService<IAccountOperations>();
        var registration = new ProofRequest(ProofPurpose.Enrollment, Email.Original, Origin, Registration, "known breach");
        Assert.Equal(Errors.Account.Policy, (await accounts.RequestAsync(registration, default)).FirstError);
        Assert.Equal(Errors.Account.Invalid, (await accounts.SignInAsync(Email.Original, "", Origin, default)).FirstError);
        var proof = new Proof(Guid.NewGuid(), ProofPurpose.Enrollment, "12ab56");
        Assert.Equal(Errors.Account.Restart, (await accounts.VerifyAsync(proof, Origin, default)).FirstError);
        Assert.Equal(Errors.Account.Restart, (await accounts.ResetAsync(proof, "long password", Origin, default)).FirstError);
        Assert.Equal(Errors.Account.Policy, (await accounts.SetPasswordAsync(Recent, "1234567", default)).FirstError);
        Assert.Equal(Errors.Account.Restart, (await accounts.ProtectAsync(Guid.Empty, default)).FirstError);
        Assert.Empty(scope.ServiceProvider.GetRequiredService<IAccountStore>().ReceivedCalls());
    }

    [Fact]
    public void Enrollment_ValidatesRegistrationConsentAndDestinationForEachMethod()
    {
        using var provider = CreateSut();
        using var scope = provider.CreateScope();
        var sut = scope.ServiceProvider.GetRequiredService<IValidator<RequestProofCommand>>();
        var request = new ProofRequest(ProofPurpose.Enrollment, Email.Original, Origin, Registration, "abcdefgh");
        var command = new RequestProofCommand(request, Email, Now);
        Assert.True(sut.Validate(command).IsValid);
        Assert.False(sut.Validate(command with { Address = Phone }).IsValid);
        foreach (var invalid in new[]
        {
            request with { Registration = null },
            request with { Registration = Registration with { Accepted = false } },
            request with { Registration = Registration with { Name = "  " } },
            request with { Registration = Registration with { Language = "" } },
            request with { Password = "1234567" },
            request with { Origin = new RequestOrigin("", "") },
            request with { Purpose = (ProofPurpose)99 },
            request with { Recent = Recent },
        })
        {
            Assert.False(sut.Validate(command with { Request = invalid }).IsValid);
        }

        var phone = new ProofRequest(ProofPurpose.Phone, Phone.Original, Origin);
        Assert.False(sut.Validate(new RequestProofCommand(phone, Phone, Now)).IsValid);
    }

    [Fact]
    public void PasswordRules_AreSharedAcrossResetAndSetAndKeepUnicodeBoundaries()
    {
        using var provider = CreateSut();
        using var scope = provider.CreateScope();
        var reset = scope.ServiceProvider.GetRequiredService<IValidator<ResetPasswordCommand>>();
        var set = scope.ServiceProvider.GetRequiredService<IValidator<SetPasswordCommand>>();
        var proof = new Proof(Guid.NewGuid(), ProofPurpose.Reset, new string('A', 64));
        foreach (var password in new[] { "abcdefgh", new string('x', 64), "長い安全な合言葉" })
        {
            Assert.True(reset.Validate(new ResetPasswordCommand(proof, password, Origin, Now)).IsValid);
            Assert.True(set.Validate(new SetPasswordCommand(Recent, password, Now)).IsValid);
        }

        foreach (var password in new[] { "known breach", "1234567", new string('a', 1025), "🔑🔑🔑🔑" })
        {
            Assert.False(reset.Validate(new ResetPasswordCommand(proof, password, Origin, Now)).IsValid);
            Assert.False(set.Validate(new SetPasswordCommand(Recent, password, Now)).IsValid);
        }
    }

    [Fact]
    public void ProofValidation_RejectsResetOnVerifyAndStaleOrFutureChanges()
    {
        using var provider = CreateSut();
        using var scope = provider.CreateScope();
        var validate = scope.ServiceProvider.GetRequiredService<IValidator<VerifyProofCommand>>();
        var proof = new Proof(Guid.NewGuid(), ProofPurpose.Change, "012345", Recent);
        var command = new VerifyProofCommand(proof, Origin, Now);
        Assert.True(validate.Validate(command).IsValid);
        Assert.False(validate.Validate(command with { Now = Now.AddSeconds(301) }).IsValid);
        Assert.False(validate.Validate(command with { Now = Now.AddSeconds(-1) }).IsValid);
        Assert.False(validate.Validate(command with { Proof = proof with { Purpose = ProofPurpose.Reset } }).IsValid);
        Assert.False(validate.Validate(command with { Proof = proof with { Value = "１２３４５６" } }).IsValid);
        Assert.False(validate.Validate(command with { Proof = proof with { Recent = null } }).IsValid);
    }
}
