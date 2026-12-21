using Microsoft.EntityFrameworkCore;
using Npgsql;
using Sankrav.Identity.Application.Common.Interfaces;
using Sankrav.Identity.Domain.Enums;
using Sankrav.Identity.Domain.ValueObjects;
using Sankrav.Identity.Infrastructure.Persistence;
using Sankrav.Identity.Infrastructure.Secrets;

namespace Sankrav.Identity.Migrations.Seed;

public sealed class PlatformSeeder(IdentityDbContext dbContext, TimeProvider clock)
{
    public const string SeedFeatureSwitchesSql = """
        INSERT INTO public.identity_feature_switches (name, enabled, description, updated_by, updated_at_utc)
        VALUES
            ('sms_delivery', true, 'Controls outbound SMS OTP delivery per deployment.', 'system:seed', @now),
            ('client_emergency_disable', false, 'Emergency kill switch for registered OIDC clients.', 'system:seed', @now),
            ('event_delivery', true, 'Controls outbound lifecycle event delivery per product endpoint.', 'system:seed', @now),
            ('closure_processing', false, 'Destructive account closure processing (disabled until legal review).', 'system:seed', @now),
            ('mfa_enrollment_available', true, 'Controls customer authenticator MFA enrollment availability.', 'system:seed', @now),
            ('mfa_customer_mandatory', false, 'Controls mandatory customer MFA enforcement (off initially).', 'system:seed', @now),
            ('passkeys', false, 'Controls passkey sign-in option (disabled until rollout).', 'system:seed', @now)
        ON CONFLICT (name) DO UPDATE
        SET description = EXCLUDED.description;
        """;

    public const string SeedKeyReferencesSql = """
        INSERT INTO public.identity_key_references
            (key_id, algorithm, state, created_at_utc, state_changed_at_utc, activated_at_utc)
        VALUES
            (@signingKeyId, 'RS256', 'Current', @now, @now, @now)
        ON CONFLICT (key_id) DO NOTHING;
        """;

    // Uses ITU/NANP fictional reserved range (+15550100..0199) so synthetic data never collides with real phones.
    public const string SeedSyntheticAccountsSql = """
        INSERT INTO public."AspNetUsers"
            ("Id", "UserName", "NormalizedUserName", "Email", "NormalizedEmail", "EmailConfirmed",
             "PhoneNumber", "PhoneNumberConfirmed", "TwoFactorEnabled", "LockoutEnabled",
             "AccessFailedCount", "SecurityStamp", "ConcurrencyStamp", "security_revision",
             "display_name", "created_at_utc", "Status")
        VALUES
            ('20000000-0000-0000-0000-000000000001', 'alice@sankrav.test', 'ALICE@SANKRAV.TEST',
             'alice@sankrav.test', 'ALICE@SANKRAV.TEST', true, NULL, false, false, true, 0,
             'STAMP-ALICE-0001', 'CONC-ALICE-0001', 1, 'Alice Synthetic', @now, 'active'),
            ('20000000-0000-0000-0000-000000000002', 'bob@sankrav.test', 'BOB@SANKRAV.TEST',
             'bob@sankrav.test', 'BOB@SANKRAV.TEST', true, '+15550100002', true, false, true, 0,
             'STAMP-BOB-0001', 'CONC-BOB-0001', 1, 'Bob Synthetic', @now, 'active'),
            ('20000000-0000-0000-0000-000000000003', '+15550100003', '+15550100003',
             NULL, NULL, false, '+15550100003', true, false, true, 0,
             'STAMP-PHONE-0001', 'CONC-PHONE-0001', 1, 'Phone Only Synthetic', @now, 'active')
        ON CONFLICT ("Id") DO UPDATE
        SET "display_name" = EXCLUDED."display_name",
            "Status" = EXCLUDED."Status";
        """;

    public const string SeedEventKeyReferenceSql = """
        INSERT INTO public.identity_event_key_references
            (key_id, algorithm, state, public_jwk, created_at_utc, state_changed_at_utc, activated_at_utc)
        VALUES
            (@keyId, 'RS256', 'Current', @publicJwk, @now, @now, @now)
        ON CONFLICT (key_id) DO UPDATE
        SET public_jwk = EXCLUDED.public_jwk;
        """;

    public async Task SeedEventKeyReferenceAsync(
        string keyId,
        string publicJwkJson,
        CancellationToken cancellationToken)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(keyId);
        ArgumentException.ThrowIfNullOrWhiteSpace(publicJwkJson);
        await dbContext.Database.ExecuteSqlRawAsync(
            SeedEventKeyReferenceSql,
            [
                new NpgsqlParameter("keyId", keyId.Trim()),
                new NpgsqlParameter("publicJwk", publicJwkJson.Trim()),
                new NpgsqlParameter("now", clock.GetUtcNow()),
            ],
            cancellationToken);
    }

    public async Task InitializePlatformAsync(
        string signingKeyId,
        CancellationToken cancellationToken)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(signingKeyId);
        var now = clock.GetUtcNow();

        await dbContext.Database.ExecuteSqlRawAsync(
            SeedFeatureSwitchesSql,
            [new NpgsqlParameter("now", now)],
            cancellationToken);

        await dbContext.Database.ExecuteSqlRawAsync(
            SeedKeyReferencesSql,
            [new NpgsqlParameter("signingKeyId", signingKeyId), new NpgsqlParameter("now", now)],
            cancellationToken);

    }

    public async Task SeedFixturesAsync(
        string signingKeyId,
        CancellationToken cancellationToken,
        string environmentName = "local")
    {
        await InitializePlatformAsync(signingKeyId, cancellationToken);
        var now = clock.GetUtcNow();
        var clientSeeder = new ClientRegistrySeeder(dbContext, clock);
        var seededClients = await clientSeeder.SeedEnvironmentAsync(
            environmentName,
            "system:seed",
            cancellationToken);
        if (seededClients.IsError)
        {
            throw new InvalidOperationException(seededClients.FirstError.Description);
        }

        await dbContext.Database.ExecuteSqlRawAsync(
            SeedSyntheticAccountsSql,
            [new NpgsqlParameter("now", now)],
            cancellationToken);
    }

    public async Task SeedVolumeUsersAsync(int accountCount, CancellationToken cancellationToken)
    {
        ArgumentOutOfRangeException.ThrowIfLessThan(accountCount, 1);
        const int batchSize = 50_000;
        var now = clock.GetUtcNow();
        const string sql = """
            INSERT INTO public."AspNetUsers"
                ("Id", "UserName", "NormalizedUserName", "Email", "NormalizedEmail", "EmailConfirmed",
                 "PhoneNumberConfirmed", "TwoFactorEnabled", "LockoutEnabled", "AccessFailedCount",
                 "SecurityStamp", "ConcurrencyStamp", "security_revision", "display_name", "created_at_utc")
            SELECT
                ('30000000-0000-0000-0000-' || lpad(to_hex(g), 12, '0'))::uuid,
                'vol-' || g || '@sankrav.test',
                'VOL-' || g || '@SANKRAV.TEST',
                'vol-' || g || '@sankrav.test',
                'VOL-' || g || '@SANKRAV.TEST',
                true, false, false, true, 0,
                'VOL-STAMP-' || g,
                'VOL-CONC-' || g,
                1,
                'Volume User ' || g,
                @now
            FROM generate_series(@startId, @endId) AS g
            ON CONFLICT ("Id") DO NOTHING;
            """;

        var previousTimeout = dbContext.Database.GetCommandTimeout();
        dbContext.Database.SetCommandTimeout(TimeSpan.FromMinutes(5));
        try
        {
            for (var start = 1; start <= accountCount; start += batchSize)
            {
                var end = Math.Min(start + batchSize - 1, accountCount);
                await dbContext.Database.ExecuteSqlRawAsync(
                    sql,
                    [
                        new NpgsqlParameter("startId", start),
                        new NpgsqlParameter("endId", end),
                        new NpgsqlParameter("now", now),
                    ],
                    cancellationToken);
            }

            await dbContext.Database.ExecuteSqlRawAsync("ANALYZE public.\"AspNetUsers\";", cancellationToken);
        }
        finally
        {
            dbContext.Database.SetCommandTimeout(previousTimeout);
        }
    }

    // Until provider sessions exist, populate OpenIddict grants as a separate volume proxy.
    public async Task SeedVolumeQueuesAsync(int accounts, CancellationToken token)
    {
        ArgumentOutOfRangeException.ThrowIfLessThan(accounts, 1);
        var now = clock.GetUtcNow();
        const string sql = """
            INSERT INTO "OpenIddictAuthorizations" ("Id","Subject","Status","Type","CreationDate")
            SELECT 'vol-'||g,'vol-user-'||((g-1)/3+1),'valid','permanent',@now
            FROM generate_series(@start*3+1,@last*3) g ON CONFLICT ("Id") DO NOTHING;

            INSERT INTO identity_delivery_sink_messages
                (id,channel,recipient,subject,body,correlation_id,status,attempt_count,created_at_utc,next_attempt_at_utc)
            SELECT ('40000000-0000-0000-0000-'||lpad(to_hex(g),12,'0'))::uuid,
                'Email','volume@sankrav.test','Synthetic','Volume fixture','vol-'||g,
                CASE WHEN g%1000=0 THEN 'Pending' ELSE 'Delivered' END,1,@now,@now
            FROM generate_series(@start*10+1,@last*10) g ON CONFLICT (id) DO NOTHING;
            """;
        for (var start = 0; start < accounts; start += 5000)
        {
            await dbContext.Database.ExecuteSqlRawAsync(
                sql,
                [
                    new NpgsqlParameter("start", start),
                    new NpgsqlParameter("last", Math.Min(start + 5000, accounts)),
                    new NpgsqlParameter("now", now),
                ],
                token);
        }
    }

    public static async Task BootstrapPlatformHostSecretsAsync(
        ISecretStore hostSecretStore,
        SecretStoreOptions options,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(hostSecretStore);
        ArgumentNullException.ThrowIfNull(options);

        await EnsureSecretAsync(
            hostSecretStore,
            options.HealthProbeSecretName,
            () => "ok",
            cancellationToken);

        await EnsureSecretAsync(
            hostSecretStore,
            $"{SecretStoreKeyMaterialProvider.SigningKeyPrefix}{options.ActiveSigningKeyId}",
            SecretStoreKeyMaterialProvider.GenerateRsaPem,
            cancellationToken);

        await EnsureSecretAsync(
            hostSecretStore,
            $"{SecretStoreKeyMaterialProvider.EncryptionKeyPrefix}{options.ActiveEncryptionKeyId}",
            SecretStoreKeyMaterialProvider.GenerateSymmetricKeyBase64,
            cancellationToken);

        await EnsureSecretAsync(
            hostSecretStore,
            $"{SecretStoreXmlEncryptor.MasterKeyPrefix}{options.ActiveDataProtectionKeyId}",
            SecretStoreKeyMaterialProvider.GenerateSymmetricKeyBase64,
            cancellationToken);

        foreach (var name in new[] { "account-proof-v1", "account-delivery-v1", "account-mfa-v1" })
        {
            await EnsureSecretAsync(hostSecretStore, name, SecretStoreKeyMaterialProvider.GenerateSymmetricKeyBase64, cancellationToken);
        }

        var hostScopes = new[]
        {
            (ServiceCredentialPurpose.PlatformAdmin, "host"),
            (ServiceCredentialPurpose.TestSink, "host"),
        };
        foreach (var (purpose, scope) in hostScopes)
        {
            var descriptor = ServiceCredentialDescriptor.Create(purpose, scope);
            if (!descriptor.IsError)
            {
                await EnsureSecretAsync(
                    hostSecretStore,
                    descriptor.Value.SecretName,
                    SecretStoreKeyMaterialProvider.GenerateSymmetricKeyBase64,
                    cancellationToken);
            }
        }
    }

    public static async Task BootstrapHostLocalSecretsAsync(
        ISecretStore hostSecretStore,
        SecretStoreOptions options,
        CancellationToken cancellationToken)
    {
        await BootstrapPlatformHostSecretsAsync(hostSecretStore, options, cancellationToken);
        var hostScopes = new[]
        {
            (ServiceCredentialPurpose.CodeRedemption, "stub-web"),
            (ServiceCredentialPurpose.CodeRedemption, "retail-web-local"),
            (ServiceCredentialPurpose.CodeRedemption, "garage-web-local"),
            (ServiceCredentialPurpose.CodeRedemption, "messages-sim-web-local"),
            (ServiceCredentialPurpose.CodeRedemption, "messages-metatest-web-local"),
            (ServiceCredentialPurpose.ProductInvitation, "stub-web"),
            (ServiceCredentialPurpose.ProductInvitation, "retail-web-local"),
            (ServiceCredentialPurpose.ProductInvitation, "garage-web-local"),
            (ServiceCredentialPurpose.ProductInvitation, "messages-sim-web-local"),
            (ServiceCredentialPurpose.ProductInvitation, "messages-metatest-web-local"),
            (ServiceCredentialPurpose.StatusQuery, "retail"),
            (ServiceCredentialPurpose.StatusQuery, "garage"),
            (ServiceCredentialPurpose.StatusQuery, "stub"),
            (ServiceCredentialPurpose.StatusQuery, "messages-sim"),
            (ServiceCredentialPurpose.StatusQuery, "messages-metatest"),
            (ServiceCredentialPurpose.ProductSignal, "retail"),
            (ServiceCredentialPurpose.ProductSignal, "garage"),
            (ServiceCredentialPurpose.ProductSignal, "stub"),
            (ServiceCredentialPurpose.ProductSignal, "messages-sim"),
            (ServiceCredentialPurpose.ProductSignal, "messages-metatest"),
        };

        foreach (var (purpose, scope) in hostScopes)
        {
            var descriptor = ServiceCredentialDescriptor.Create(purpose, scope);
            if (!descriptor.IsError)
            {
                await EnsureSecretAsync(
                    hostSecretStore,
                    descriptor.Value.SecretName,
                    SecretStoreKeyMaterialProvider.GenerateSymmetricKeyBase64,
                    cancellationToken);
            }
        }
    }

    public static async Task ShareDeliveryKeyAsync(ISecretStore host, ISecretStore worker, CancellationToken token)
    {
        ArgumentNullException.ThrowIfNull(host);
        ArgumentNullException.ThrowIfNull(worker);
        const string name = "account-delivery-v1";
        var key = await host.GetSecretAsync(name, token);
        if (key.IsError || (await worker.SetSecretAsync(name, key.Value, token)).IsError)
        {
            throw new InvalidOperationException("Cannot provision account delivery key.");
        }
    }

    // No issuer, proof or data protection keys go to the worker.
    public static async Task<string> BootstrapWorkerLocalSecretsAsync(
        ISecretStore workerSecretStore,
        string healthProbeSecretName,
        CancellationToken cancellationToken,
        string eventKeyId = "ekid-local-2026-01")
    {
        ArgumentNullException.ThrowIfNull(workerSecretStore);
        var workerScopes = new[]
        {
            (ServiceCredentialPurpose.EventDelivery, "retail"),
            (ServiceCredentialPurpose.EventDelivery, "garage"),
            (ServiceCredentialPurpose.EventDelivery, "stub"),
            (ServiceCredentialPurpose.EventDelivery, "messages-sim"),
            (ServiceCredentialPurpose.EventDelivery, "messages-metatest"),
        };

        foreach (var (purpose, scope) in workerScopes)
        {
            var descriptor = ServiceCredentialDescriptor.Create(purpose, scope);
            if (!descriptor.IsError)
            {
                await EnsureSecretAsync(
                    workerSecretStore,
                    descriptor.Value.SecretName,
                    SecretStoreKeyMaterialProvider.GenerateSymmetricKeyBase64,
                    cancellationToken);
            }
        }

        return await BootstrapPlatformWorkerSecretsAsync(workerSecretStore, healthProbeSecretName, cancellationToken, eventKeyId);
    }

    public static async Task<string> BootstrapPlatformWorkerSecretsAsync(
        ISecretStore workerSecretStore,
        string healthProbeSecretName,
        CancellationToken cancellationToken,
        string eventKeyId = "ekid-local-2026-01")
    {
        ArgumentNullException.ThrowIfNull(workerSecretStore);

        await EnsureSecretAsync(
            workerSecretStore,
            healthProbeSecretName,
            () => "ok",
            cancellationToken);

        var eventSecretName = $"{SecretStoreKeyMaterialProvider.EventSigningKeyPrefix}{eventKeyId}";
        var existingEventKey = await workerSecretStore.GetSecretAsync(eventSecretName, cancellationToken);
        if (existingEventKey.IsError)
        {
            var (derBase64, publicJwk) = SecretStoreKeyMaterialProvider.GenerateEventSigningKeyPair(eventKeyId);
            await workerSecretStore.SetSecretAsync(eventSecretName, derBase64, cancellationToken);
            return publicJwk;
        }

        using var rsa = System.Security.Cryptography.RSA.Create();
        rsa.ImportPkcs8PrivateKey(Convert.FromBase64String(existingEventKey.Value.Trim()), out _);
        return SecretStoreKeyMaterialProvider.BuildPublicJwkJson(eventKeyId, rsa);
    }

    private static async Task EnsureSecretAsync(
        ISecretStore secretStore,
        string secretName,
        Func<string> generator,
        CancellationToken cancellationToken)
    {
        var existing = await secretStore.GetSecretAsync(secretName, cancellationToken);
        if (existing.IsError)
        {
            await secretStore.SetSecretAsync(secretName, generator(), cancellationToken);
        }
    }
}
