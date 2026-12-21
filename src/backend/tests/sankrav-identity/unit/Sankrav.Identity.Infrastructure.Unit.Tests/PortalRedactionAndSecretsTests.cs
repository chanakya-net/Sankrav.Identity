using System.Security.Cryptography;
using NSubstitute;
using Sankrav.Identity.Application.Common.Interfaces;
using Sankrav.Identity.Infrastructure.Accounts;
using Sankrav.Identity.Infrastructure.Logging;
using Sankrav.Identity.Infrastructure.Secrets;
using Serilog.Events;
using Serilog.Parsing;

namespace Sankrav.Identity.Infrastructure.Unit.Tests;

public sealed class PortalRedactionAndSecretsTests
{
    [Fact]
    public void LogEventRedactor_MasksMfaSecretsRecoveryCodesAndStepUpTokens()
    {
        var redactor = new LogEventRedactor(maskPersonalData: true);
        var evt = new LogEvent(
            DateTimeOffset.UtcNow,
            LogEventLevel.Information,
            null,
            new MessageTemplateParser().Parse("Portal event {SharedKey} {RecoveryCode} {StepUpToken} {Detail}"),
            [
                new LogEventProperty("SharedKey", new ScalarValue("JBSWY3DPEHPK3PXP")),
                new LogEventProperty("RecoveryCode", new ScalarValue("ABCDE-FGHIJ")),
                new LogEventProperty("StepUpToken", new ScalarValue("CfDJ8stepupvalue")),
                new LogEventProperty(
                    "Detail",
                    new ScalarValue("shared_key=JBSWY3DP totp_code=123456 recovery_code=ABCDE-FGHIJ step_up=tok123")),
            ]);

        var redacted = redactor.Redact(evt);
        Assert.Equal(LogEventRedactor.Masked, ((ScalarValue)redacted.Properties["SharedKey"]).Value);
        Assert.Equal(LogEventRedactor.Masked, ((ScalarValue)redacted.Properties["RecoveryCode"]).Value);
        Assert.Equal(LogEventRedactor.Masked, ((ScalarValue)redacted.Properties["StepUpToken"]).Value);
        var detail = (string)((ScalarValue)redacted.Properties["Detail"]).Value!;
        Assert.DoesNotContain("JBSWY3DP", detail, StringComparison.Ordinal);
        Assert.DoesNotContain("123456", detail, StringComparison.Ordinal);
        Assert.DoesNotContain("ABCDE-FGHIJ", detail, StringComparison.Ordinal);
        Assert.DoesNotContain("tok123", detail, StringComparison.Ordinal);
    }

    [Fact]
    public void AccountSecrets_ProtectsFactorSecretWithDedicatedMfaKeyAndRejectsTampering()
    {
        var store = Substitute.For<ISecretStore>();
        store.GetSecretAsync("account-mfa-v1", Arg.Any<CancellationToken>())
            .Returns(SecretStoreKeyMaterialProvider.GenerateSymmetricKeyBase64());
        store.GetSecretAsync("account-delivery-v1", Arg.Any<CancellationToken>())
            .Returns(SecretStoreKeyMaterialProvider.GenerateSymmetricKeyBase64());
        store.GetSecretAsync("account-proof-v1", Arg.Any<CancellationToken>())
            .Returns(SecretStoreKeyMaterialProvider.GenerateSymmetricKeyBase64());

        var secrets = new AccountSecrets(store);
        var protectedBytes = secrets.ProtectFactorSecret("JBSWY3DPEHPK3PXP");
        Assert.Equal("JBSWY3DPEHPK3PXP", secrets.UnprotectFactorSecret(protectedBytes));

        // Tampering with ciphertext fails authentication tag verification.
        protectedBytes[^1] ^= 0xFF;
        Assert.ThrowsAny<CryptographicException>(() => secrets.UnprotectFactorSecret(protectedBytes));
        Assert.Throws<CryptographicException>(() => secrets.UnprotectFactorSecret(new byte[10]));
    }
}
