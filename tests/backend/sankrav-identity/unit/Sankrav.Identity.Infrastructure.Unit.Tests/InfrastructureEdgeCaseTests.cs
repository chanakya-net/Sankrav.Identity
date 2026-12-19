using System.Security.Cryptography;
using System.Xml.Linq;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Options;
using Npgsql;
using NSubstitute;
using Sankrav.Identity.Application.Common.Options;
using Sankrav.Identity.Domain.Common.Errors;
using Sankrav.Identity.Domain.Entities;
using Sankrav.Identity.Infrastructure.Delivery;
using Sankrav.Identity.Infrastructure.Logging;
using Sankrav.Identity.Infrastructure.Observability;
using Sankrav.Identity.Infrastructure.Persistence;
using Sankrav.Identity.Infrastructure.Secrets;
using Serilog.Events;
using Serilog.Parsing;

namespace Sankrav.Identity.Infrastructure.Unit.Tests;

[Collection("Exporter environment")]
public sealed class InfrastructureEdgeCaseTests
{
    private static readonly MessageTemplateParser Parser = new();

    [Fact]
    public void EfUnitOfWork_ClassifiesDbUpdateAndPostgresExceptions()
    {
        var dbOptions = new DbContextOptionsBuilder<IdentityDbContext>().Options;
        using var context = new IdentityDbContext(dbOptions);
        var uow = new EfUnitOfWork(context);

        Assert.True(uow.IsWriteFailure(new DbUpdateException("db fail")));
        Assert.True(uow.IsWriteFailure(new PostgresException("pg fail", "ERROR", "ERROR", "23505")));
        Assert.False(uow.IsWriteFailure(new InvalidOperationException("other")));
    }

    [Fact]
    public async Task DatabaseReadinessProbe_WhenUnreachable_ReturnsDisconnected()
    {
        var dbOptions = new DbContextOptionsBuilder<IdentityDbContext>()
            .UseNpgsql("Host=127.0.0.1;Port=1;Database=missing;Username=none;Password=none;Timeout=1")
            .Options;
        await using var context = new IdentityDbContext(dbOptions);
        var probe = new DatabaseReadinessProbe(() => context);

        var result = await probe.CheckAsync("20261218190228_Baseline", CancellationToken.None);

        Assert.False(result.Connected);
        Assert.False(result.ExpectedMigrationPresent);
    }

    [Fact]
    public async Task SecretStoreXmlEncryptor_ThrowsWhenMasterKeyMissingOrWrongLength()
    {
        var tempFile = Path.Combine(Path.GetTempPath(), $"sankrav-xml-{Guid.NewGuid():N}.json");
        try
        {
            var opts = Options.Create(new SecretStoreOptions
            {
                Provider = "LocalFile",
                LocalStorePath = tempFile,
                ActiveDataProtectionKeyId = "dp-missing",
            });
            var store = new LocalFileSecretStore(opts);
            var monitor = Substitute.For<IOptionsMonitor<SecretStoreOptions>>();
            monitor.CurrentValue.Returns(opts.Value);
            var encryptor = new SecretStoreXmlEncryptor(store, monitor);

            Assert.Throws<CryptographicException>(() => encryptor.Encrypt(new XElement("key")));

            await store.SetSecretAsync(
                $"{SecretStoreXmlEncryptor.MasterKeyPrefix}dp-missing",
                Convert.ToBase64String(new byte[16]),
                CancellationToken.None);
            Assert.Throws<CryptographicException>(() => encryptor.Encrypt(new XElement("key")));
        }
        finally
        {
            if (File.Exists(tempFile))
            {
                File.Delete(tempFile);
            }
        }
    }

    [Fact]
    public void OptionsValidators_ForbidLocalFileAndDisabledTlsInProductionAndUnknownProviders()
    {
        var prodEnv = Substitute.For<IHostEnvironment>();
        prodEnv.EnvironmentName.Returns(Environments.Production);

        var platformValidator = new IdentityPlatformOptionsValidator(prodEnv);
        var badPlatform = platformValidator.Validate(
            null,
            new IdentityPlatformOptions
            {
                IssuerUri = "http://insecure",
                DatabaseSslMode = "Require",
                TrustedProxyCidrs = ["not-a-cidr"],
            });
        Assert.True(badPlatform.Failed);

        var validPlatform = new IdentityPlatformOptions
        {
            ExpectedMigrationId = "baseline",
            IssuerUri = "https://accounts.sankrav.com",
            DatabaseSslMode = "VerifyFull",
            TrustedProxyCidrs = ["10.42.0.0/23"],
            RequireSigningKeys = true,
            RequireKeyRing = true,
        };
        Assert.True(platformValidator.Validate(null, validPlatform).Succeeded);

        var secretValidator = new SecretStoreOptionsValidator(prodEnv, Options.Create(validPlatform));
        var localInProd = secretValidator.Validate(
            null,
            new SecretStoreOptions
            {
                Provider = "LocalFile",
                LocalStorePath = "/tmp/s.json",
                ActiveSigningKeyId = "k1",
                ActiveEncryptionKeyId = "e1",
                ActiveDataProtectionKeyId = "dp1",
            });
        Assert.True(localInProd.Failed);

        var unknownProvider = secretValidator.Validate(null, new SecretStoreOptions { Provider = "TypoVault" });
        Assert.True(unknownProvider.Failed);

        var badVault = secretValidator.Validate(
            null,
            new SecretStoreOptions { Provider = "AzureKeyVault", KeyVaultUri = "http://not-https" });
        Assert.True(badVault.Failed);

        var validVault = secretValidator.Validate(
            null,
            new SecretStoreOptions
            {
                Provider = "AzureKeyVault",
                KeyVaultUri = "https://kv-sankrav-id-test.vault.azure.net/",
                ActiveSigningKeyId = "k1",
                ActiveEncryptionKeyId = "e1",
                ActiveDataProtectionKeyId = "dp1",
            });
        Assert.True(validVault.Succeeded);
    }

    [Fact]
    public async Task OutboundDispatcher_RejectsDisallowedEmailDomainsAndSmsPrefixesWhenRestricted()
    {
        var dbOptions = new DbContextOptionsBuilder<IdentityDbContext>().Options;
        await using var context = new IdentityDbContext(dbOptions);
        var opts = Options.Create(new DeliveryOptions
        {
            RestrictRecipientsToAllowList = true,
            AllowedEmailDomains = ["sankrav.test"],
            AllowedSmsPrefixes = ["+1555"],
        });
        var dispatcher = new DatabaseSinkOutboundMessageDispatcher(context, opts);

        var external = DeliveryMessage.CreateEmail("victim@external.example", "Hi", "Body", "c1", DateTimeOffset.UtcNow).Value;
        var emailResult = await dispatcher.EnqueueEmailAsync(external, CancellationToken.None);
        Assert.Equal(Errors.Delivery.RecipientDomainNotAllowedCode, emailResult.FirstError.Code);

        var externalSms = DeliveryMessage.CreateSms("+919999999999", "OTP", "c2", DateTimeOffset.UtcNow).Value;
        var smsResult = await dispatcher.EnqueueSmsAsync(externalSms, CancellationToken.None);
        Assert.Equal(Errors.Delivery.RecipientPrefixNotAllowedCode, smsResult.FirstError.Code);

        Assert.True(DatabaseSinkOutboundMessageDispatcher.IsEmailDomainAllowed("alice@sankrav.test", ["sankrav.test"]));
        Assert.False(DatabaseSinkOutboundMessageDispatcher.IsEmailDomainAllowed("not-an-email", ["sankrav.test"]));
        Assert.False(DatabaseSinkOutboundMessageDispatcher.IsEmailDomainAllowed("any@example.com", []));
        Assert.True(DatabaseSinkOutboundMessageDispatcher.IsSmsPrefixAllowed("+15550100003", ["+1555"]));
        Assert.False(DatabaseSinkOutboundMessageDispatcher.IsSmsPrefixAllowed("+15550100003", []));
    }

    [Fact]
    public void LogEventRedactor_MasksBarePhoneNumbersAndCoversDeepStructures()
    {
        var redactorWithPii = new LogEventRedactor(maskPersonalData: true);
        var bareIndian = redactorWithPii.ScrubText("User phone is 9876543210 on record");
        var dashedPhone = redactorWithPii.ScrubText("Callback 555-010-0001 confirmed");
        Assert.DoesNotContain("9876543210", bareIndian, StringComparison.Ordinal);
        Assert.DoesNotContain("555-010-0001", dashedPhone, StringComparison.Ordinal);

        var redactor = new LogEventRedactor(maskPersonalData: false);
        Assert.Equal("alice@sankrav.test", redactor.ScrubText("alice@sankrav.test"));

        LogEventPropertyValue deep = new ScalarValue("leaf");
        for (var i = 0; i <= LogEventRedactor.MaxDepth + 1; i++)
        {
            deep = new StructureValue([new LogEventProperty("Child", deep)], "Node");
        }

        var many = Enumerable.Range(0, LogEventRedactor.MaxElements + 5)
            .Select(i => (LogEventPropertyValue)new ScalarValue(i))
            .ToList();

        var ev = new LogEvent(
            DateTimeOffset.UtcNow,
            LogEventLevel.Information,
            null,
            Parser.Parse("System.InvalidOperationException: SECRET_TEMPLATE_TEXT"),
            [
                new LogEventProperty("Deep", deep),
                new LogEventProperty("Many", new SequenceValue(many)),
                new LogEventProperty("DestructuredEx", new StructureValue([], "CustomException")),
                new LogEventProperty("ScalarEx", new ScalarValue(new InvalidOperationException("SECRET_SCALAR"))),
                new LogEventProperty("UriVal", new ScalarValue(new Uri("https://accounts.sankrav.test/cb?code=123456"))),
                new LogEventProperty("NullVal", new ScalarValue(null)),
                new LogEventProperty("ObjVal", new ScalarValue(new object())),
                new LogEventProperty("ExStr", new ScalarValue("System.Exception: SECRET_STR")),
            ]);

        var redacted = redactor.Redact(ev);
        Assert.DoesNotContain("SECRET_TEMPLATE_TEXT", redacted.MessageTemplate.Text, StringComparison.Ordinal);
        Assert.DoesNotContain("SECRET_SCALAR", redacted.Properties["ScalarEx"].ToString(), StringComparison.Ordinal);
        Assert.DoesNotContain("123456", redacted.Properties["UriVal"].ToString(), StringComparison.Ordinal);
        Assert.DoesNotContain("SECRET_STR", redacted.Properties["ExStr"].ToString(), StringComparison.Ordinal);
        Assert.Contains(LogEventRedactor.Truncated, redacted.Properties["Deep"].ToString(), StringComparison.Ordinal);
        Assert.Contains(LogEventRedactor.Truncated, redacted.Properties["Many"].ToString(), StringComparison.Ordinal);
        Assert.Null(SafeExceptionDescription.SqlState(new InvalidOperationException("no pg")));
    }

    [Fact]
    public async Task TelemetryOtlpExporterAndKeyRingRuntimeProbe_RecoversAfterTransientSecretStoreOutage()
    {
        var services = new ServiceCollection();
        var env = Substitute.For<IHostEnvironment>();
        env.EnvironmentName.Returns("Testing");
        services.AddIdentityOpenTelemetry(env, new IdentityPlatformOptions
        {
            ComponentName = "host",
            ReleaseVersion = "1.0.0",
            OtlpEndpoint = "http://127.0.0.1:4318",
        });
        Assert.NotEmpty(services);

        var store = Substitute.For<Sankrav.Identity.Application.Common.Interfaces.ISecretStore>();
        var secretOpts = Options.Create(new SecretStoreOptions { ActiveDataProtectionKeyId = "dp-live" });
        var secretName = $"{SecretStoreXmlEncryptor.MasterKeyPrefix}dp-live";
        var clock = new TestAdvanceableClock(new DateTimeOffset(2026, 12, 18, 18, 0, 0, TimeSpan.Zero));
        store.SecretExistsAsync(secretName, Arg.Any<CancellationToken>()).Returns(true);

        var monitor = Substitute.For<IOptionsMonitor<SecretStoreOptions>>();
        monitor.CurrentValue.Returns(secretOpts.Value);
        var probe = new KeyRingHealthProbe(store, monitor, clock);
        probe.MarkHealthy();
        Assert.True(await probe.CheckRuntimeHealthAsync(CancellationToken.None));
        // Positive cache prevents calling SecretExistsAsync again within 60s.
        Assert.True(await probe.CheckRuntimeHealthAsync(CancellationToken.None));
        await store.Received(1).SecretExistsAsync(secretName, Arg.Any<CancellationToken>());

        // Transient outage after cache expires returns false WITHOUT latching IsHealthy=false.
        clock.Advance(TimeSpan.FromSeconds(61));
        store.SecretExistsAsync(secretName, Arg.Any<CancellationToken>()).Returns(false);
        Assert.False(await probe.CheckRuntimeHealthAsync(CancellationToken.None));
        Assert.True(probe.IsHealthy);

        // Once the transient outage clears, readiness recovers automatically without restart.
        store.SecretExistsAsync(secretName, Arg.Any<CancellationToken>()).Returns(true);
        Assert.True(await probe.CheckRuntimeHealthAsync(CancellationToken.None));

        monitor.CurrentValue.Returns(new SecretStoreOptions { ActiveDataProtectionKeyId = "dp-rotated" });
        Assert.False(await probe.CheckRuntimeHealthAsync(CancellationToken.None));
        await store.Received(1).SecretExistsAsync(
            $"{SecretStoreXmlEncryptor.MasterKeyPrefix}dp-rotated", Arg.Any<CancellationToken>());

        probe.RecordDecryptionFailure();
        probe.MarkHealthy();
        Assert.False(probe.IsHealthy);
        probe.ResetFailures();
        Assert.True(probe.IsHealthy);
    }

    private sealed class TestAdvanceableClock(DateTimeOffset now) : TimeProvider
    {
        private DateTimeOffset _now = now;
        public override DateTimeOffset GetUtcNow() => _now;
        public void Advance(TimeSpan delta) => _now = _now.Add(delta);
    }
}
