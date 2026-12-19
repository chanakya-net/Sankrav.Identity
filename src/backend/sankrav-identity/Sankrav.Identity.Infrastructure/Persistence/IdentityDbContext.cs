using Microsoft.AspNetCore.DataProtection.EntityFrameworkCore;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Identity.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore;
using Sankrav.Identity.Domain.Entities;
using Sankrav.Identity.Infrastructure.Persistence.Configurations;

namespace Sankrav.Identity.Infrastructure.Persistence;

public sealed class IdentityDbContext(DbContextOptions<IdentityDbContext> options)
    : IdentityDbContext<IdentityApplicationUser, IdentityRole<Guid>, Guid>(options),
      IDataProtectionKeyContext
{
    public DbSet<DataProtectionKey> DataProtectionKeys => Set<DataProtectionKey>();
    public DbSet<FeatureSwitch> FeatureSwitches => Set<FeatureSwitch>();
    public DbSet<FeatureSwitchAudit> FeatureSwitchAudits => Set<FeatureSwitchAudit>();
    public DbSet<KeyReferenceRecord> KeyReferences => Set<KeyReferenceRecord>();
    public DbSet<DeliveryMessage> DeliveryMessages => Set<DeliveryMessage>();

    protected override void OnModelCreating(ModelBuilder builder)
    {
        ArgumentNullException.ThrowIfNull(builder);
        base.OnModelCreating(builder);
        builder.UseOpenIddict();
        builder.ApplyConfiguration(new IdentityApplicationUserConfiguration());
        builder.ApplyConfiguration(new FeatureSwitchConfiguration());
        builder.ApplyConfiguration(new FeatureSwitchAuditConfiguration());
        builder.ApplyConfiguration(new KeyReferenceRecordConfiguration());
        builder.ApplyConfiguration(new DeliveryMessageConfiguration());
    }
}
