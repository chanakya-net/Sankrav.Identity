using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;
using Sankrav.Identity.Domain.Entities;

namespace Sankrav.Identity.Infrastructure.Persistence.Configurations;

internal sealed class IdentityApplicationUserConfiguration : IEntityTypeConfiguration<IdentityApplicationUser>
{
    public void Configure(EntityTypeBuilder<IdentityApplicationUser> builder)
    {
        builder.Property(x => x.ProfileVersion).HasDefaultValue(1L);
        builder.Property(x => x.Status).HasMaxLength(16).HasDefaultValue("pending");
        builder.Property(x => x.Language).HasMaxLength(32).HasDefaultValue("en");
        builder.Property(x => x.LockoutLevel).HasDefaultValue(0);
        builder.Property(x => x.ProtectedRecovery).HasDefaultValue(false);
        builder.Property(x => x.UpdatedAtUtc).HasDefaultValueSql("CURRENT_TIMESTAMP");
        builder.Property(x => x.SecurityRevision)
            .HasColumnName("security_revision")
            .HasDefaultValue(1L)
            .IsRequired();
        builder.Property(x => x.ContactVersion)
            .HasColumnName("contact_version")
            .HasDefaultValue(0L)
            .IsRequired();
        builder.Property(x => x.DisplayName)
            .HasColumnName("display_name")
            .HasMaxLength(200);
        builder.Property(x => x.GivenName)
            .HasColumnName("given_name")
            .HasMaxLength(100);
        builder.Property(x => x.FamilyName)
            .HasColumnName("family_name")
            .HasMaxLength(100);
        builder.Property(x => x.CreatedAtUtc)
            .HasColumnName("created_at_utc")
            .IsRequired();
    }
}

internal sealed class FeatureSwitchConfiguration : IEntityTypeConfiguration<FeatureSwitch>
{
    public void Configure(EntityTypeBuilder<FeatureSwitch> builder)
    {
        builder.ToTable("identity_feature_switches");
        builder.HasKey(x => x.Name);
        builder.Property(x => x.Name).HasColumnName("name").HasMaxLength(100).IsRequired();
        builder.Property(x => x.Enabled).HasColumnName("enabled").IsRequired();
        builder.Property<uint>("xmin").IsRowVersion();
        builder.Property(x => x.Description).HasColumnName("description").HasMaxLength(300).IsRequired();
        builder.Property(x => x.UpdatedBy).HasColumnName("updated_by").HasMaxLength(120).IsRequired();
        builder.Property(x => x.UpdatedAtUtc).HasColumnName("updated_at_utc").IsRequired();
    }
}

internal sealed class FeatureSwitchAuditConfiguration : IEntityTypeConfiguration<FeatureSwitchAudit>
{
    public void Configure(EntityTypeBuilder<FeatureSwitchAudit> builder)
    {
        builder.ToTable("identity_feature_switch_audits");
        builder.HasKey(x => x.Id);
        builder.Property(x => x.Id).HasColumnName("id");
        builder.Property(x => x.SwitchName).HasColumnName("switch_name").HasMaxLength(100).IsRequired();
        builder.Property(x => x.PreviousValue).HasColumnName("previous_value").IsRequired();
        builder.Property(x => x.NewValue).HasColumnName("new_value").IsRequired();
        builder.Property(x => x.Actor).HasColumnName("actor").HasMaxLength(120).IsRequired();
        builder.Property(x => x.Reason).HasColumnName("reason").HasMaxLength(300).IsRequired();
        builder.Property(x => x.OccurredAtUtc).HasColumnName("occurred_at_utc").IsRequired();
        builder.HasIndex(x => new { x.SwitchName, x.OccurredAtUtc })
            .HasDatabaseName("ix_identity_feature_switch_audits_switch_occurred");
    }
}

internal sealed class KeyReferenceRecordConfiguration : IEntityTypeConfiguration<KeyReferenceRecord>
{
    public void Configure(EntityTypeBuilder<KeyReferenceRecord> builder)
    {
        builder.ToTable("identity_key_references");
        builder.HasKey(x => x.KeyId);
        builder.Property(x => x.KeyId).HasColumnName("key_id").HasMaxLength(128).IsRequired();
        builder.Property(x => x.Algorithm).HasColumnName("algorithm").HasMaxLength(32).IsRequired();
        builder.Property(x => x.State).HasColumnName("state").HasConversion<string>().HasMaxLength(32).IsRequired();
        builder.Property(x => x.CreatedAtUtc).HasColumnName("created_at_utc").IsRequired();
        builder.Property(x => x.StateChangedAtUtc).HasColumnName("state_changed_at_utc");
        builder.Property(x => x.ActivatedAtUtc).HasColumnName("activated_at_utc");
        builder.Property(x => x.RetiredAtUtc).HasColumnName("retired_at_utc");
        builder.Property(x => x.DeniedAtUtc).HasColumnName("denied_at_utc");
        builder.Property(x => x.VerifiedAtUtc).HasColumnName("verified_at_utc");
    }
}

internal sealed class ClientRegistrationConfiguration : IEntityTypeConfiguration<ClientRegistration>
{
    public void Configure(EntityTypeBuilder<ClientRegistration> builder)
    {
        builder.ToTable("identity_client_registrations", table => table.HasCheckConstraint(
            "ck_registration_invitation_days", $"invitation_days BETWEEN 1 AND {ClientRegistration.MaxInvitationDays}"));
        builder.Property(x => x.InvitationDays).HasColumnName("invitation_days").HasDefaultValue(1).IsRequired();
        builder.HasKey(x => x.ApplicationId);
        builder.Property(x => x.ApplicationId).HasColumnName("application_id").IsRequired();
        builder.Property(x => x.ClientId).HasColumnName("client_id").HasMaxLength(128).IsRequired();
        builder.Property(x => x.Product).HasColumnName("product").HasMaxLength(128).IsRequired();
        builder.Property(x => x.Platform).HasColumnName("platform").HasMaxLength(128).IsRequired();
        builder.Property(x => x.Environment).HasColumnName("environment").HasMaxLength(128).IsRequired();
        builder.Property(x => x.ClientType).HasColumnName("client_type").HasMaxLength(32).IsRequired();
        builder.Property(x => x.DisplayName).HasColumnName("display_name").HasMaxLength(128).IsRequired();
        builder.PrimitiveCollection(x => x.RedirectUris).HasColumnName("redirect_uris").IsRequired();
        builder.PrimitiveCollection(x => x.LogoutUris).HasColumnName("logout_uris").IsRequired();
        builder.Property(x => x.BackchannelLogoutUri).HasColumnName("backchannel_logout_uri").HasMaxLength(1024);
        builder.Property(x => x.EventEndpointUri).HasColumnName("event_endpoint_uri").HasMaxLength(1024);
        builder.PrimitiveCollection(x => x.Scopes).HasColumnName("scopes").IsRequired();
        builder.PrimitiveCollection(x => x.KeyReferences).HasColumnName("key_references").IsRequired();
        builder.Property(x => x.Owner).HasColumnName("owner").HasMaxLength(128).IsRequired();
        builder.Property(x => x.Disabled).HasColumnName("disabled").HasDefaultValue(false).IsRequired();
        builder.Property(x => x.SharedDeviceDefault).HasColumnName("shared_device_default").HasDefaultValue(false).IsRequired();
        builder.Property(x => x.UpdatedBy).HasColumnName("updated_by").HasMaxLength(120).IsRequired();
        builder.Property(x => x.UpdatedAtUtc).HasColumnName("updated_at_utc").IsRequired();
        builder.Property<uint>("xmin").IsRowVersion();
        builder.HasIndex(x => x.ClientId)
            .IsUnique()
            .HasDatabaseName("ux_identity_client_registrations_client_id");
        builder.HasIndex(x => new { x.Product, x.Platform, x.Environment })
            .IsUnique()
            .HasDatabaseName("ux_identity_client_registrations_product_platform_env");
    }
}

internal sealed class SessionClientBindingConfiguration : IEntityTypeConfiguration<SessionClientBinding>
{
    public void Configure(EntityTypeBuilder<SessionClientBinding> builder)
    {
        builder.ToTable("identity_session_client_bindings");
        builder.HasKey(x => new { x.SessionId, x.ClientId });
        builder.Property(x => x.SessionId).HasColumnName("session_id").HasMaxLength(128).IsRequired();
        builder.Property(x => x.ClientId).HasColumnName("client_id").HasMaxLength(128).IsRequired();
        builder.Property(x => x.Product).HasColumnName("product").HasMaxLength(128).HasDefaultValue(string.Empty).IsRequired();
        builder.Property(x => x.Subject).HasColumnName("subject").IsRequired();
        builder.Property(x => x.AuthTimeUtc).HasColumnName("auth_time_utc").IsRequired();
        builder.Property(x => x.Amr).HasColumnName("amr").HasMaxLength(256).IsRequired();
        builder.Property(x => x.SecurityRevision).HasColumnName("security_revision").IsRequired();
        builder.Property(x => x.LogoutDeliveryNeeded).HasColumnName("logout_delivery_needed").HasDefaultValue(true).IsRequired();
        builder.Property(x => x.CreatedAtUtc).HasColumnName("created_at_utc").IsRequired();
        builder.Property(x => x.LastIssuedAtUtc).HasColumnName("last_issued_at_utc").IsRequired();
        builder.Property(x => x.RevokedAtUtc).HasColumnName("revoked_at_utc");
        builder.HasIndex(x => new { x.Subject, x.SessionId })
            .HasDatabaseName("ix_identity_session_client_bindings_subject_session");
    }
}

internal sealed class DeliveryMessageConfiguration : IEntityTypeConfiguration<DeliveryMessage>
{
    public void Configure(EntityTypeBuilder<DeliveryMessage> builder)
    {
        builder.ToTable("identity_delivery_sink_messages");
        builder.HasKey(x => x.Id);
        builder.Property(x => x.Id).HasColumnName("id");
        builder.Property(x => x.Channel).HasColumnName("channel").HasConversion<string>().HasMaxLength(16).IsRequired();
        builder.Property(x => x.Recipient).HasColumnName("recipient").HasMaxLength(320).IsRequired();
        builder.Property(x => x.Subject).HasColumnName("subject").HasMaxLength(200).IsRequired();
        builder.Property(x => x.Body).HasColumnName("body").HasMaxLength(16000).IsRequired();
        builder.Property(x => x.CorrelationId).HasColumnName("correlation_id").HasMaxLength(64).IsRequired();
        builder.Property(x => x.Status).HasColumnName("status").HasConversion<string>().HasMaxLength(16).IsRequired();
        builder.Property(x => x.AttemptCount).HasColumnName("attempt_count").IsRequired();
        builder.Property(x => x.CreatedAtUtc).HasColumnName("created_at_utc").IsRequired();
        builder.Property(x => x.NextAttemptAtUtc).HasColumnName("next_attempt_at_utc").IsRequired();
        builder.Property<uint>("xmin").IsRowVersion();
        builder.Property(x => x.DeliveredAtUtc).HasColumnName("delivered_at_utc");
        builder.HasIndex(x => new { x.Channel, x.CreatedAtUtc })
            .HasDatabaseName("ix_identity_delivery_sink_channel_created");
        builder.HasIndex(x => x.NextAttemptAtUtc)
            .HasFilter("status IN ('Pending', 'InProgress')")
            .HasDatabaseName("ix_identity_delivery_sink_due");
    }
}
