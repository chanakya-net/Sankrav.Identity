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
        builder.Property(x => x.DisplayName)
            .HasColumnName("display_name")
            .HasMaxLength(200);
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
