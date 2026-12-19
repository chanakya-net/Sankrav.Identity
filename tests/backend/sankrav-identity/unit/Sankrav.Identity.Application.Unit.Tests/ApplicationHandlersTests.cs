using FluentValidation;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using NSubstitute;
using Sankrav.Identity.Application.Common.Interfaces;
using Sankrav.Identity.Application.Common.Options;
using Sankrav.Identity.Application.Features.Delivery.Commands.SendNotification;
using Sankrav.Identity.Application.Features.FeatureSwitches.Commands.UpdateFeatureSwitch;
using Sankrav.Identity.Application.Features.FeatureSwitches.Queries.ListFeatureSwitches;
using Sankrav.Identity.Application.Features.Health;
using Sankrav.Identity.Application.Features.Health.Queries.GetReadiness;
using Sankrav.Identity.Application.Features.ServiceCredentials.Queries.ResolveServiceCredential;
using Sankrav.Identity.Domain.Common.Errors;
using Sankrav.Identity.Domain.Entities;
using Sankrav.Identity.Domain.Enums;

namespace Sankrav.Identity.Application.Unit.Tests;

internal sealed class FakeTimeProvider(DateTimeOffset startUtc) : TimeProvider
{
    private DateTimeOffset _utcNow = startUtc;

    public override DateTimeOffset GetUtcNow() => _utcNow;

    public void Advance(TimeSpan delta) => _utcNow = _utcNow.Add(delta);
}

public sealed class GetReadinessQueryHandlerTests
{
    private readonly IDatabaseReadinessProbe _dbProbe = Substitute.For<IDatabaseReadinessProbe>();
    private readonly ISecretStore _secretStore = Substitute.For<ISecretStore>();
    private readonly IKeyRingHealthProbe _keyRingProbe = Substitute.For<IKeyRingHealthProbe>();
    private readonly IKeyMaterialHealthProbe _keyMaterialProbe = Substitute.For<IKeyMaterialHealthProbe>();
    private readonly ReadinessCache _cache = new();
    private readonly FakeTimeProvider _clock = new(new DateTimeOffset(2026, 12, 18, 18, 0, 0, TimeSpan.Zero));
    private readonly IdentityPlatformOptions _options = new()
    {
        ComponentName = "host",
        ExpectedMigrationId = "20261218190228_Baseline",
        ReadinessCacheSeconds = 5,
        RequireKeyRing = true,
        RequireSigningKeys = true,
    };

    private GetReadinessQueryHandler CreateSut() =>
        new(_dbProbe, _secretStore, _keyRingProbe, _keyMaterialProbe, _cache);

    [Fact]
    public async Task HandleAsync_WhenAllDependenciesHealthy_ReturnsReadyAndCachesWithinWindow()
    {
        _dbProbe.CheckAsync(_options.ExpectedMigrationId, Arg.Any<CancellationToken>())
            .Returns(new DatabaseSchemaProbeResult(true, true));
        _secretStore.IsHealthyAsync(Arg.Any<CancellationToken>()).Returns(true);
        _keyRingProbe.CheckRuntimeHealthAsync(Arg.Any<CancellationToken>()).Returns(true);
        _keyMaterialProbe.IsHealthy.Returns(true);

        var sut = CreateSut();
        var opts = Options.Create(_options);
        var first = await sut.HandleAsync(new GetReadinessQuery(), opts, _clock, CancellationToken.None);
        _clock.Advance(TimeSpan.FromSeconds(2));
        var second = await sut.HandleAsync(new GetReadinessQuery(), opts, _clock, CancellationToken.None);

        Assert.False(first.IsError);
        Assert.False(second.IsError);
        Assert.True(first.Value.IsReady);
        await _dbProbe.Received(1).CheckAsync(_options.ExpectedMigrationId, Arg.Any<CancellationToken>());

        _clock.Advance(TimeSpan.FromSeconds(4));
        _ = await sut.HandleAsync(new GetReadinessQuery(), opts, _clock, CancellationToken.None);
        await _dbProbe.Received(2).CheckAsync(_options.ExpectedMigrationId, Arg.Any<CancellationToken>());
    }

    [Fact]
    public async Task HandleAsync_WhenDatabaseUnavailable_ReturnsDatabaseUnavailable()
    {
        _dbProbe.CheckAsync(Arg.Any<string?>(), Arg.Any<CancellationToken>())
            .Returns(new DatabaseSchemaProbeResult(false, false));
        _secretStore.IsHealthyAsync(Arg.Any<CancellationToken>()).Returns(true);
        _keyRingProbe.CheckRuntimeHealthAsync(Arg.Any<CancellationToken>()).Returns(true);
        _keyMaterialProbe.IsHealthy.Returns(true);

        var result = await CreateSut().HandleAsync(new GetReadinessQuery(), Options.Create(_options), _clock, CancellationToken.None);

        Assert.True(result.IsError);
        Assert.Equal(Errors.Platform.DatabaseUnavailableCode, result.FirstError.Code);
    }

    [Fact]
    public async Task HandleAsync_WhenExpectedMigrationMissing_ReturnsSchemaVersionMismatch()
    {
        _dbProbe.CheckAsync(Arg.Any<string?>(), Arg.Any<CancellationToken>())
            .Returns(new DatabaseSchemaProbeResult(true, false));
        _secretStore.IsHealthyAsync(Arg.Any<CancellationToken>()).Returns(true);
        _keyRingProbe.CheckRuntimeHealthAsync(Arg.Any<CancellationToken>()).Returns(true);
        _keyMaterialProbe.IsHealthy.Returns(true);

        var result = await CreateSut().HandleAsync(new GetReadinessQuery(), Options.Create(_options), _clock, CancellationToken.None);

        Assert.True(result.IsError);
        Assert.Equal(Errors.Platform.SchemaVersionMismatchCode, result.FirstError.Code);
    }

    [Fact]
    public async Task HandleAsync_WhenSecretStoreOrSigningKeyUnavailable_FailsClosed()
    {
        _dbProbe.CheckAsync(Arg.Any<string?>(), Arg.Any<CancellationToken>())
            .Returns(new DatabaseSchemaProbeResult(true, true));
        _secretStore.IsHealthyAsync(Arg.Any<CancellationToken>()).Returns(false);
        _keyRingProbe.IsHealthy.Returns(true);
        _keyMaterialProbe.IsHealthy.Returns(true);

        var secretDown = await CreateSut().HandleAsync(new GetReadinessQuery(), Options.Create(_options), _clock, CancellationToken.None);
        Assert.Equal(Errors.Platform.SecretStoreUnavailableCode, secretDown.FirstError.Code);

        _cache.Invalidate();
        _secretStore.IsHealthyAsync(Arg.Any<CancellationToken>()).Returns(true);
        _keyMaterialProbe.IsHealthy.Returns(false);

        var keyDown = await CreateSut().HandleAsync(new GetReadinessQuery(), Options.Create(_options), _clock, CancellationToken.None);
        Assert.Equal(Errors.Platform.SigningKeyUnavailableCode, keyDown.FirstError.Code);
    }

    [Fact]
    public async Task HandleAsync_WhenKeyRingUnavailable_FailsForHostAndSucceedsForWorker()
    {
        _dbProbe.CheckAsync(Arg.Any<string?>(), Arg.Any<CancellationToken>())
            .Returns(new DatabaseSchemaProbeResult(true, true));
        _secretStore.IsHealthyAsync(Arg.Any<CancellationToken>()).Returns(true);
        _keyRingProbe.CheckRuntimeHealthAsync(Arg.Any<CancellationToken>()).Returns(false);
        _keyMaterialProbe.IsHealthy.Returns(true);

        var hostResult = await CreateSut().HandleAsync(new GetReadinessQuery(), Options.Create(_options), _clock, CancellationToken.None);
        Assert.Equal(Errors.Platform.KeyRingUnavailableCode, hostResult.FirstError.Code);

        _cache.Invalidate();
        _options.RequireKeyRing = false;
        _options.RequireSigningKeys = false;
        _options.ReadinessCacheSeconds = 0;
        var workerResult = await CreateSut().HandleAsync(new GetReadinessQuery(), Options.Create(_options), _clock, CancellationToken.None);
        Assert.False(workerResult.IsError);
        Assert.True(workerResult.Value.IsReady);
    }
}

public sealed class FeatureSwitchAndDeliveryHandlerTests
{
    private readonly IFeatureSwitchRepository _switchRepo = Substitute.For<IFeatureSwitchRepository>();
    private readonly IUnitOfWork _unitOfWork = Substitute.For<IUnitOfWork>();
    private readonly IOutboundMessageDispatcher _dispatcher = Substitute.For<IOutboundMessageDispatcher>();
    private readonly IServiceCredentialProvider _credentials = Substitute.For<IServiceCredentialProvider>();
    private readonly FakeTimeProvider _clock = new(new DateTimeOffset(2026, 12, 18, 18, 0, 0, TimeSpan.Zero));

    [Fact]
    public async Task UpdateFeatureSwitch_WhenFound_SavesSwitchAndAudit()
    {
        var existing = FeatureSwitch.Create("sms_delivery", true, "SMS toggle", "seed", _clock.GetUtcNow()).Value;
        _switchRepo.FindByNameAsync("sms_delivery", Arg.Any<CancellationToken>()).Returns(existing);

        var sut = new UpdateFeatureSwitchCommandHandler(_switchRepo, _unitOfWork, _clock);
        var result = await sut.HandleAsync(
            new UpdateFeatureSwitchCommand("sms_delivery", false, "service:platform-admin", "Outage"),
            CancellationToken.None);

        Assert.False(result.IsError);
        Assert.False(result.Value.Enabled);
        await _switchRepo.Received(1).AddAuditAsync(Arg.Any<FeatureSwitchAudit>(), Arg.Any<CancellationToken>());
        await _unitOfWork.Received(1).SaveChangesAsync(Arg.Any<CancellationToken>());
    }

    [Fact]
    public async Task UpdateFeatureSwitch_WhenNotFoundOrInvalid_ReturnsError()
    {
        _switchRepo.FindByNameAsync("missing", Arg.Any<CancellationToken>()).Returns((FeatureSwitch?)null);
        var existing = FeatureSwitch.Create("sms_delivery", true, "SMS", "seed", _clock.GetUtcNow()).Value;
        _switchRepo.FindByNameAsync("sms_delivery", Arg.Any<CancellationToken>()).Returns(existing);

        var sut = new UpdateFeatureSwitchCommandHandler(_switchRepo, _unitOfWork, _clock);
        var notFound = await sut.HandleAsync(
            new UpdateFeatureSwitchCommand("missing", false, "ops-1", "Reason"),
            CancellationToken.None);
        var badReason = await sut.HandleAsync(
            new UpdateFeatureSwitchCommand("sms_delivery", false, "ops-1", " "),
            CancellationToken.None);

        Assert.Equal(Errors.FeatureSwitch.NotFoundCode, notFound.FirstError.Code);
        Assert.Equal(Errors.FeatureSwitch.ReasonRequiredCode, badReason.FirstError.Code);
    }

    [Fact]
    public async Task ListFeatureSwitches_ReturnsMappedDtos()
    {
        var item = FeatureSwitch.Create("closure_processing", false, "Closure", "seed", _clock.GetUtcNow()).Value;
        _switchRepo.ListAsync(Arg.Any<CancellationToken>()).Returns([item]);

        var sut = new ListFeatureSwitchesQueryHandler(_switchRepo);
        var result = await sut.HandleAsync(new ListFeatureSwitchesQuery(), CancellationToken.None);

        Assert.False(result.IsError);
        var single = Assert.Single(result.Value);
        Assert.Equal("closure_processing", single.Name);
    }

    [Fact]
    public async Task SendNotification_DispatchesEmailAndFailsClosedWhenSmsSwitchMissingOrDisabled()
    {
        var emailId = Guid.CreateVersion7();
        var smsId = Guid.CreateVersion7();
        _dispatcher.EnqueueEmailAsync(Arg.Any<DeliveryMessage>(), Arg.Any<CancellationToken>()).Returns(emailId);
        _dispatcher.EnqueueSmsAsync(Arg.Any<DeliveryMessage>(), Arg.Any<CancellationToken>()).Returns(smsId);

        // Missing switch row must fail closed.
        _switchRepo.FindByNameAsync(FeatureSwitch.SmsDelivery, Arg.Any<CancellationToken>()).Returns((FeatureSwitch?)null);
        var sut = new SendNotificationCommandHandler(_dispatcher, _switchRepo, _clock);
        var missingSwitchSms = await sut.HandleAsync(
            new SendSmsCommand("+15550100003", "OTP", "c0"),
            CancellationToken.None);
        Assert.Equal(Errors.Delivery.ChannelDisabledCode, missingSwitchSms.FirstError.Code);

        var enabledSwitch = FeatureSwitch.Create(FeatureSwitch.SmsDelivery, true, "SMS", "seed", _clock.GetUtcNow()).Value;
        _switchRepo.FindByNameAsync(FeatureSwitch.SmsDelivery, Arg.Any<CancellationToken>()).Returns(enabledSwitch);

        var emailRes = await sut.HandleAsync(
            new SendEmailCommand("a@sankrav.test", "Subj", "Body", "c1"),
            CancellationToken.None);
        var smsRes = await sut.HandleAsync(
            new SendSmsCommand("+15550100003", "OTP", "c2"),
            CancellationToken.None);
        var badEmail = await sut.HandleAsync(
            new SendEmailCommand("", "Subj", "Body", "c3"),
            CancellationToken.None);
        var badSms = await sut.HandleAsync(
            new SendSmsCommand("", "OTP", "c4"),
            CancellationToken.None);

        Assert.Equal(emailId, emailRes.Value);
        Assert.Equal(smsId, smsRes.Value);
        Assert.Equal(Errors.Delivery.RecipientRequiredCode, badEmail.FirstError.Code);
        Assert.Equal(Errors.Delivery.RecipientRequiredCode, badSms.FirstError.Code);

        var disabledSwitch = FeatureSwitch.Create(FeatureSwitch.SmsDelivery, false, "SMS", "seed", _clock.GetUtcNow()).Value;
        _switchRepo.FindByNameAsync(FeatureSwitch.SmsDelivery, Arg.Any<CancellationToken>()).Returns(disabledSwitch);

        var blockedSms = await sut.HandleAsync(
            new SendSmsCommand("+15550100003", "OTP", "c5"),
            CancellationToken.None);
        Assert.Equal(Errors.Delivery.ChannelDisabledCode, blockedSms.FirstError.Code);
    }

    [Fact]
    public async Task ResolveServiceCredential_DelegatesToProviderAndValidatorsRun()
    {
        _credentials.GetCredentialAsync(ServiceCredentialPurpose.StatusQuery, "retail", Arg.Any<CancellationToken>())
            .Returns("secret-value");

        var sut = new ResolveServiceCredentialQueryHandler(_credentials);
        var result = await sut.HandleAsync(
            new ResolveServiceCredentialQuery(ServiceCredentialPurpose.StatusQuery, "retail"),
            CancellationToken.None);

        Assert.False(result.IsError);
        Assert.Equal("secret-value", result.Value);

        var services = new ServiceCollection();
        services.AddApplication();
        using var provider = services.BuildServiceProvider();

        Assert.NotNull(provider.GetRequiredService<ReadinessCache>());
        Assert.False(provider.GetRequiredService<IValidator<UpdateFeatureSwitchCommand>>()
            .Validate(new UpdateFeatureSwitchCommand("", true, "", "")).IsValid);
        Assert.False(provider.GetRequiredService<IValidator<SendEmailCommand>>()
            .Validate(new SendEmailCommand("", "", "", "")).IsValid);
        Assert.False(provider.GetRequiredService<IValidator<SendSmsCommand>>()
            .Validate(new SendSmsCommand("", "", "")).IsValid);
        Assert.False(provider.GetRequiredService<IValidator<ResolveServiceCredentialQuery>>()
            .Validate(new ResolveServiceCredentialQuery(ServiceCredentialPurpose.CodeRedemption, "")).IsValid);
    }
}
