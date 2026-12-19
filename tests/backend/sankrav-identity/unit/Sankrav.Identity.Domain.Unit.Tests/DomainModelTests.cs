using System.Text.Json;
using Sankrav.Identity.Contracts;
using Sankrav.Identity.Domain.Common.Errors;
using Sankrav.Identity.Domain.Entities;
using Sankrav.Identity.Domain.Enums;
using Sankrav.Identity.Domain.ValueObjects;

namespace Sankrav.Identity.Domain.Unit.Tests;

public sealed class FeatureSwitchTests
{
    private static readonly DateTimeOffset Now = new(2026, 12, 18, 18, 0, 0, TimeSpan.Zero);

    [Fact]
    public void Create_WithValidInputs_TrimsAndSetsFields()
    {
        var result = FeatureSwitch.Create("  sms_delivery ", true, "  SMS toggle ", " op@sankrav ", Now);

        Assert.False(result.IsError);
        Assert.Equal("sms_delivery", result.Value.Name);
        Assert.True(result.Value.Enabled);
        Assert.Equal("SMS toggle", result.Value.Description);
        Assert.Equal("op@sankrav", result.Value.UpdatedBy);
        Assert.Equal(Now, result.Value.UpdatedAtUtc);
    }

    [Theory]
    [InlineData("")]
    [InlineData("   ")]
    public void Create_WithBlankName_ReturnsNameRequired(string name)
    {
        var result = FeatureSwitch.Create(name, true, "desc", "actor", Now);

        Assert.True(result.IsError);
        Assert.Equal(Errors.FeatureSwitch.NameRequiredCode, result.FirstError.Code);
    }

    [Theory]
    [InlineData("")]
    [InlineData("   ")]
    public void Create_WithBlankActor_ReturnsActorRequired(string actor)
    {
        var result = FeatureSwitch.Create("sms_delivery", true, "desc", actor, Now);

        Assert.True(result.IsError);
        Assert.Equal(Errors.FeatureSwitch.ActorRequiredCode, result.FirstError.Code);
    }

    [Fact]
    public void SetEnabled_WithValidInputs_UpdatesStateAndReturnsAudit()
    {
        var featureSwitch = FeatureSwitch.Create("sms_delivery", true, "desc", "seed", Now).Value;
        var later = Now.AddMinutes(5);

        var auditResult = featureSwitch.SetEnabled(false, " operator-1 ", " incident mitigation ", later);

        Assert.False(auditResult.IsError);
        Assert.False(featureSwitch.Enabled);
        Assert.Equal("operator-1", featureSwitch.UpdatedBy);
        Assert.Equal(later, featureSwitch.UpdatedAtUtc);
        Assert.Equal("sms_delivery", auditResult.Value.SwitchName);
        Assert.True(auditResult.Value.PreviousValue);
        Assert.False(auditResult.Value.NewValue);
        Assert.Equal("operator-1", auditResult.Value.Actor);
        Assert.Equal("incident mitigation", auditResult.Value.Reason);
        Assert.NotEqual(Guid.Empty, auditResult.Value.Id);
    }

    [Fact]
    public void SetEnabled_WithMissingActorOrReason_ReturnsValidationErrors()
    {
        var featureSwitch = FeatureSwitch.Create("sms_delivery", true, "desc", "seed", Now).Value;

        var missingActor = featureSwitch.SetEnabled(false, " ", "reason", Now);
        var missingReason = featureSwitch.SetEnabled(false, "op", " ", Now);

        Assert.Equal(Errors.FeatureSwitch.ActorRequiredCode, missingActor.FirstError.Code);
        Assert.Equal(Errors.FeatureSwitch.ReasonRequiredCode, missingReason.FirstError.Code);
    }
}

public sealed class KeyReferenceRecordTests
{
    private static readonly DateTimeOffset Now = new(2026, 12, 18, 18, 0, 0, TimeSpan.Zero);

    [Fact]
    public void Create_WithValidKeyId_DefaultsAlgorithmToRs256WhenBlank()
    {
        var result = KeyReferenceRecord.Create(" kid-2026-01 ", " ", SigningKeyState.Current, Now);

        Assert.False(result.IsError);
        Assert.Equal("kid-2026-01", result.Value.KeyId);
        Assert.Equal("RS256", result.Value.Algorithm);
        Assert.Equal(SigningKeyState.Current, result.Value.State);
        Assert.Equal(Now, result.Value.CreatedAtUtc);
        Assert.Equal(Now, result.Value.StateChangedAtUtc);
    }

    [Fact]
    public void Create_WithBlankKeyId_ReturnsKeyIdRequired()
    {
        var result = KeyReferenceRecord.Create("   ", "RS256", SigningKeyState.Current, Now);

        Assert.True(result.IsError);
        Assert.Equal(Errors.KeyCustody.KeyIdRequiredCode, result.FirstError.Code);
    }

    [Theory]
    [InlineData("-----BEGIN PRIVATE KEY-----")]
    [InlineData("-----BEGIN RSA PRIVATE KEY-----")]
    [InlineData("line1\nline2")]
    public void Create_WithPrivateMaterial_ReturnsPrivateMaterialForbidden(string candidate)
    {
        var result = KeyReferenceRecord.Create(candidate, "RS256", SigningKeyState.Current, Now);

        Assert.True(result.IsError);
        Assert.Equal(Errors.KeyCustody.PrivateMaterialForbiddenCode, result.FirstError.Code);
    }

    [Fact]
    public void Create_WithOversizedKeyId_ReturnsPrivateMaterialForbidden()
    {
        var oversized = new string('a', 129);
        var result = KeyReferenceRecord.Create(oversized, "RS256", SigningKeyState.Current, Now);

        Assert.True(result.IsError);
        Assert.Equal(Errors.KeyCustody.PrivateMaterialForbiddenCode, result.FirstError.Code);
    }

    [Fact]
    public void TransitionTo_CannotReinstateDeniedKey()
    {
        var record = KeyReferenceRecord.Create("kid-2026-01", "RS256", SigningKeyState.Current, Now).Value;

        var denyResult = record.TransitionTo(SigningKeyState.Denied, Now.AddMinutes(1));
        var reinstateResult = record.TransitionTo(SigningKeyState.Current, Now.AddMinutes(2));
        var idempotentDeny = record.TransitionTo(SigningKeyState.Denied, Now.AddMinutes(3));

        Assert.False(denyResult.IsError);
        Assert.True(reinstateResult.IsError);
        Assert.Equal(Errors.KeyCustody.KeyRevokedCode, reinstateResult.FirstError.Code);
        Assert.False(idempotentDeny.IsError);
    }
}

public sealed class DeliveryMessageAndValueObjectTests
{
    private static readonly DateTimeOffset Now = new(2026, 12, 18, 18, 0, 0, TimeSpan.Zero);

    [Fact]
    public void CreateEmail_ValidatesInputsAndGeneratesCorrelationIdWhenBlank()
    {
        var ok = DeliveryMessage.CreateEmail("user@sankrav.test", "Verify", "Code 123456", " ", Now);
        var noRecipient = DeliveryMessage.CreateEmail("", "Verify", "Body", "c1", Now);
        var noSubject = DeliveryMessage.CreateEmail("user@sankrav.test", "", "Body", "c1", Now);
        var noBody = DeliveryMessage.CreateEmail("user@sankrav.test", "Verify", "", "c1", Now);

        Assert.False(ok.IsError);
        Assert.Equal(DeliveryChannel.Email, ok.Value.Channel);
        Assert.False(string.IsNullOrWhiteSpace(ok.Value.CorrelationId));
        Assert.Equal(Errors.Delivery.RecipientRequiredCode, noRecipient.FirstError.Code);
        Assert.Equal(Errors.Delivery.SubjectRequiredCode, noSubject.FirstError.Code);
        Assert.Equal(Errors.Delivery.BodyRequiredCode, noBody.FirstError.Code);
    }

    [Fact]
    public void CreateSms_ValidatesInputsAndSetsFields()
    {
        var ok = DeliveryMessage.CreateSms("+919800000001", "OTP 654321", " corr-1 ", Now);
        var noRecipient = DeliveryMessage.CreateSms(" ", "Body", "c1", Now);
        var noBody = DeliveryMessage.CreateSms("+919800000001", " ", "c1", Now);

        Assert.False(ok.IsError);
        Assert.Equal(DeliveryChannel.Sms, ok.Value.Channel);
        Assert.Equal(DeliveryStatus.Pending, ok.Value.Status);
        Assert.Equal("corr-1", ok.Value.CorrelationId);
        Assert.Equal(string.Empty, ok.Value.Subject);
        Assert.Equal(Errors.Delivery.RecipientRequiredCode, noRecipient.FirstError.Code);
        Assert.Equal(Errors.Delivery.BodyRequiredCode, noBody.FirstError.Code);

        ok.Value.RecordAttemptFailure(Now, maxAttempts: 2);
        Assert.Equal(DeliveryStatus.Pending, ok.Value.Status);
        Assert.Equal(1, ok.Value.AttemptCount);
        Assert.True(ok.Value.NextAttemptAtUtc > Now);

        ok.Value.RecordAttemptFailure(Now.AddSeconds(10), maxAttempts: 2);
        Assert.Equal(DeliveryStatus.Failed, ok.Value.Status);

        var email = DeliveryMessage.CreateEmail("a@sankrav.test", "s", "b", "c", Now).Value;
        email.MarkDelivered(Now.AddSeconds(1));
        Assert.Equal(DeliveryStatus.Delivered, email.Status);
        Assert.Equal(Now.AddSeconds(1), email.DeliveredAtUtc);

        // Poison message: repeated crashes during InProgress still exhaust maxAttempts and dead-letter.
        var poison = DeliveryMessage.CreateEmail("a@sankrav.test", "s", "b", "c", Now).Value;
        Assert.True(poison.TryMarkInProgress(Now.AddMinutes(2), maxAttempts: 2));
        Assert.Equal(DeliveryStatus.InProgress, poison.Status);
        Assert.Equal(1, poison.AttemptCount);
        Assert.True(poison.TryMarkInProgress(Now.AddMinutes(4), maxAttempts: 2));
        Assert.Equal(2, poison.AttemptCount);
        Assert.False(poison.TryMarkInProgress(Now.AddMinutes(6), maxAttempts: 2));
        Assert.Equal(DeliveryStatus.Failed, poison.Status);
    }

    [Theory]
    [InlineData(ServiceCredentialPurpose.CodeRedemption, "Retail-Web", "identity--code-redemption--retail-web")]
    [InlineData(ServiceCredentialPurpose.EventDelivery, "Garage", "identity--event-delivery--garage")]
    [InlineData(ServiceCredentialPurpose.StatusQuery, "Retail", "identity--status-query--retail")]
    [InlineData(ServiceCredentialPurpose.PlatformAdmin, "Host", "identity--platform-admin--host")]
    [InlineData(ServiceCredentialPurpose.TestSink, "Host", "identity--test-sink--host")]
    public void ServiceCredentialDescriptor_BuildsPurposeScopedSecretName(
        ServiceCredentialPurpose purpose,
        string scope,
        string expectedSecretName)
    {
        var result = ServiceCredentialDescriptor.Create(purpose, scope);

        Assert.False(result.IsError);
        Assert.Equal(expectedSecretName, result.Value.SecretName);
    }

    [Fact]
    public void ServiceCredentialDescriptor_RejectsBlankScope()
    {
        var result = ServiceCredentialDescriptor.Create(ServiceCredentialPurpose.StatusQuery, " ");

        Assert.True(result.IsError);
        Assert.Equal(Errors.KeyCustody.CredentialScopeRequiredCode, result.FirstError.Code);
    }

    [Theory]
    [InlineData("https://accounts.sankrav.test/", "https://accounts.sankrav.test/")]
    [InlineData("https://accounts.sankrav.com", "https://accounts.sankrav.com/")]
    public void IssuerUri_AcceptsCleanHttpsUris(string input, string expectedAbsoluteUri)
    {
        var result = IssuerUri.Create(input);

        Assert.False(result.IsError);
        Assert.Equal(expectedAbsoluteUri, result.Value.Value.AbsoluteUri);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("http://accounts.sankrav.test")]
    [InlineData("https://accounts.sankrav.test?foo=bar")]
    [InlineData("https://accounts.sankrav.test#frag")]
    [InlineData("/relative/path")]
    public void IssuerUri_RejectsInvalidUris(string? input)
    {
        var result = IssuerUri.Create(input);

        Assert.True(result.IsError);
        Assert.Equal(Errors.Platform.InvalidIssuerUriCode, result.FirstError.Code);
    }

    [Fact]
    public void ContractsProfile_EnforcesPayloadSizeAndIssuerClientIdentityRoundTrip()
    {
        using var smallDoc = JsonDocument.Parse("{\"k\":\"v\"}");
        using var bigDoc = JsonDocument.Parse($"{{\"data\":\"{new string('x', Profile.PayloadBytes + 10)}\"}}");

        Assert.True(Profile.Fits(smallDoc.RootElement));
        Assert.False(Profile.Fits(bigDoc.RootElement));

        var issuer = new Issuer
        {
            Iss = "https://accounts.sankrav.test",
            Metadata = "https://accounts.sankrav.test/.well-known/openid-configuration",
            Jwks = "https://accounts.sankrav.test/.well-known/jwks",
            Algorithm = "RS256",
            ClockToleranceSeconds = 60,
            CacheSeconds = 300,
            KidPattern = "^kid-[a-z0-9-]+$",
        };
        var client = new Client
        {
            ClientId = "stub-web",
            Product = "stub",
            Platform = "web",
            Environment = "local",
            ClientType = "confidential",
            RedirectUris = ["https://stub.sankrav.test/cb"],
            LogoutUris = ["https://stub.sankrav.test/logout"],
            DisplayName = "Stub Web",
            Scopes = ["openid", "profile"],
            KeyReferences = ["kid-1"],
            Owner = "identity",
            Disabled = false,
        };
        var identityResult = new IdentityResult
        {
            Iss = issuer.Iss,
            Aud = "stub-web",
            Sub = "sub-1",
            Sid = "sid-1",
            Iat = 100,
            Exp = 400,
            Nonce = "n-1",
            AuthTime = 100,
            Amr = ["pwd"],
            SecurityRevision = 1,
            Email = "a@sankrav.test",
            EmailVerified = true,
            PhoneNumber = "+919800000001",
            PhoneNumberVerified = true,
            Name = "Alice",
        };

        Assert.Equal(issuer.Iss, JsonSerializer.Deserialize(
            JsonSerializer.Serialize(issuer, ContractJson.Default.Issuer), ContractJson.Default.Issuer)!.Iss);
        Assert.Equal(client.ClientId, JsonSerializer.Deserialize(
            JsonSerializer.Serialize(client, ContractJson.Default.Client), ContractJson.Default.Client)!.ClientId);
        Assert.Equal(identityResult.Sub, JsonSerializer.Deserialize(
            JsonSerializer.Serialize(identityResult, ContractJson.Default.IdentityResult), ContractJson.Default.IdentityResult)!.Sub);
        Assert.Equal(Errors.Delivery.SinkUnavailableCode, Errors.Delivery.SinkUnavailable.Code);
        var unknownPurpose = ServiceCredentialDescriptor.Create((ServiceCredentialPurpose)99, "retail");
        Assert.Equal("identity--unknown--retail", unknownPurpose.Value.SecretName);
    }

    [Fact]
    public void ContractsProfile_RoundTripsLifecycleStatusLogoutAndProofRecords()
    {
        using var smallDoc = JsonDocument.Parse("{\"k\":\"v\"}");
        var statusReq = new StatusRequest([new Binding("sub-1", "sid-1")]);
        var statusResp = new StatusResponse([new Status(true, 1, 900, 2)]);
        var evt = new LifecycleEvent
        {
            Id = "evt-1",
            Position = 1,
            OccurredAt = 100,
            Sub = "sub-1",
            Type = "SessionRevoked",
            PayloadVersion = 1,
            Payload = smallDoc.RootElement.Clone(),
        };
        var delivery = new Delivery("https://accounts.sankrav.test", "retail", 100, 400, [evt]);
        var snapReq = new SnapshotRequest(0, 100);
        var snap = new Snapshot([new Change(1, "sub-1", 1, true, 1, "sid-1")], 2);
        var signal = new Signal("sig-1", "sub-1", "LinkEstablished", "case-1", "open");
        var receipt = new Receipt("sig-1", true);
        var logout = new Logout
        {
            Iss = "https://accounts.sankrav.test",
            Aud = "retail",
            Iat = 100,
            Exp = 400,
            Jti = "jti-1",
            Events = new Dictionary<string, JsonElement> { [Profile.LogoutEvent] = smallDoc.RootElement.Clone() },
            Sub = "sub-1",
            Sid = "sid-1",
        };
        var problem = new Problem("interaction_required", "trace-123");
        var proof = new Proof
        {
            Sub = "sub-1",
            Sid = "sid-1",
            Operation = "password_change",
            Method = "pwd",
            AuthTime = 100,
            Revision = 1,
            ExpiresAt = 400,
        };

        Assert.Single(JsonSerializer.Deserialize(
            JsonSerializer.Serialize(statusReq, ContractJson.Default.StatusRequest), ContractJson.Default.StatusRequest)!.Items);
        Assert.Single(JsonSerializer.Deserialize(
            JsonSerializer.Serialize(statusResp, ContractJson.Default.StatusResponse), ContractJson.Default.StatusResponse)!.Items);
        Assert.Single(JsonSerializer.Deserialize(
            JsonSerializer.Serialize(delivery, ContractJson.Default.Delivery), ContractJson.Default.Delivery)!.Events);
        Assert.Equal(snapReq, JsonSerializer.Deserialize(
            JsonSerializer.Serialize(snapReq, ContractJson.Default.SnapshotRequest), ContractJson.Default.SnapshotRequest));
        Assert.Single(JsonSerializer.Deserialize(
            JsonSerializer.Serialize(snap, ContractJson.Default.Snapshot), ContractJson.Default.Snapshot)!.Items);
        Assert.Equal(signal, JsonSerializer.Deserialize(
            JsonSerializer.Serialize(signal, ContractJson.Default.Signal), ContractJson.Default.Signal));
        Assert.Equal(receipt, JsonSerializer.Deserialize(
            JsonSerializer.Serialize(receipt, ContractJson.Default.Receipt), ContractJson.Default.Receipt));
        Assert.Equal(logout.Jti, JsonSerializer.Deserialize(
            JsonSerializer.Serialize(logout, ContractJson.Default.Logout), ContractJson.Default.Logout)!.Jti);
        Assert.Equal(problem, JsonSerializer.Deserialize(
            JsonSerializer.Serialize(problem, ContractJson.Default.Problem), ContractJson.Default.Problem));
        Assert.Equal(proof, JsonSerializer.Deserialize(
            JsonSerializer.Serialize(proof, ContractJson.Default.Proof), ContractJson.Default.Proof));
    }
}
