using CodeToClarity.Entities;
using Microsoft.EntityFrameworkCore;

namespace CodeToClarity.Persistence;

public sealed class ApiKeyDbContext(DbContextOptions<ApiKeyDbContext> options) : DbContext(options)
{
    public DbSet<CodeToClarityApiKeyEntity> ApiKeys => Set<CodeToClarityApiKeyEntity>();

    protected override void OnModelCreating(ModelBuilder modelBuilder)
    {
        base.OnModelCreating(modelBuilder);

        modelBuilder.Entity<CodeToClarityApiKeyEntity>(entity =>
        {
            entity.HasIndex(e => e.HashedSecret)
                .IsUnique()
                .HasDatabaseName("ix_api_keys_hashed_secret");

            entity.HasIndex(e => new { e.TenantId, e.KeyPrefix })
                .HasDatabaseName("ix_api_keys_tenant_prefix");

            entity.Property(e => e.Scopes)
                .HasColumnType("text[]");
        });
    }
}
