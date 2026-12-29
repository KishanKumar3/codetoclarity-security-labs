using System.Text.Json;
using CodeToClarity.Entities;
using CodeToClarity.Persistence;
using CodeToClarity.Security;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Caching.Memory;
using StackExchange.Redis;

namespace CodeToClarity.Caching;

public sealed record ApiKeyCacheRecord(
    Guid Id,
    string TenantId,
    string HashedSecret,
    List<string> Scopes,
    DateTime? ExpiresAtUtc,
    DateTime? RevokedAtUtc)
{
    public bool IsActive =>
        RevokedAtUtc is null &&
        (ExpiresAtUtc is null || ExpiresAtUtc.Value > DateTime.UtcNow);
}

public sealed class CodeToClarityApiKeyCache(
    IConnectionMultiplexer redis,
    IMemoryCache l1Cache,
    IServiceScopeFactory scopeFactory,
    ILogger<CodeToClarityApiKeyCache> logger)
{
    public const string RevocationChannel = "apikey:revocations";

    private readonly IDatabase _database = redis.GetDatabase();
    private static readonly TimeSpan L1Ttl = TimeSpan.FromMinutes(5);
    private static readonly TimeSpan L2RedisTtl = TimeSpan.FromHours(1);

    public async Task<ApiKeyCacheRecord?> GetOrLoadApiKeyAsync(string rawApiKey, CancellationToken ct)
    {
        string candidateHashHex = CodeToClarityApiKeyGenerator.ComputeSha256Hash(rawApiKey);
        string cacheKey = BuildCacheKey(candidateHashHex);

        // 1. L1 in-memory cache check with constant-time hash verification
        if (l1Cache.TryGetValue(cacheKey, out ApiKeyCacheRecord? l1Record) &&
            l1Record is not null &&
            ConstantTimeVerifier.FixedTimeHashEquals(candidateHashHex, l1Record.HashedSecret))
        {
            return l1Record;
        }

        // 2. L2 Redis cache check
        RedisValue cachedValue = await _database.StringGetAsync(cacheKey);
        if (cachedValue.HasValue)
        {
            ApiKeyCacheRecord? cachedRecord = JsonSerializer.Deserialize<ApiKeyCacheRecord>(cachedValue.ToString()!);
            if (cachedRecord is not null &&
                ConstantTimeVerifier.FixedTimeHashEquals(candidateHashHex, cachedRecord.HashedSecret))
            {
                if (cachedRecord.IsActive)
                {
                    l1Cache.Set(cacheKey, cachedRecord, L1Ttl);
                }
                return cachedRecord;
            }
        }

        // 3. Database fallback on cache miss
        using IServiceScope scope = scopeFactory.CreateScope();
        ApiKeyDbContext dbContext = scope.ServiceProvider.GetRequiredService<ApiKeyDbContext>();

        CodeToClarityApiKeyEntity? entity = await dbContext.ApiKeys
            .AsNoTracking()
            .FirstOrDefaultAsync(k => k.HashedSecret == candidateHashHex, ct);

        if (entity is null || !ConstantTimeVerifier.FixedTimeHashEquals(candidateHashHex, entity.HashedSecret))
        {
            logger.LogWarning("API key validation failed: key hash not found.");
            return null;
        }

        var record = new ApiKeyCacheRecord(
            entity.Id,
            entity.TenantId,
            entity.HashedSecret,
            entity.Scopes,
            entity.ExpiresAtUtc,
            entity.RevokedAtUtc);

        if (record.IsActive)
        {
            string serialized = JsonSerializer.Serialize(record);
            await _database.StringSetAsync(cacheKey, serialized, L2RedisTtl);
            l1Cache.Set(cacheKey, record, L1Ttl);
        }

        return record;
    }

    public async Task RevokeApiKeyAsync(Guid keyId, CancellationToken ct = default)
    {
        using IServiceScope scope = scopeFactory.CreateScope();
        ApiKeyDbContext dbContext = scope.ServiceProvider.GetRequiredService<ApiKeyDbContext>();

        CodeToClarityApiKeyEntity? entity = await dbContext.ApiKeys.FindAsync([keyId], ct);
        if (entity is null)
        {
            return;
        }

        entity.RevokedAtUtc = DateTime.UtcNow;
        await dbContext.SaveChangesAsync(ct);

        string cacheKey = BuildCacheKey(entity.HashedSecret);
        l1Cache.Remove(cacheKey);
        await _database.KeyDeleteAsync(cacheKey);

        ISubscriber subscriber = redis.GetSubscriber();
        await subscriber.PublishAsync(RedisChannel.Literal(RevocationChannel), entity.HashedSecret);

        logger.LogInformation("Revoked API key {KeyId} and purged L1/Redis caches.", keyId);
    }

    public void EvictLocalEntry(string keyHashHex) => l1Cache.Remove(BuildCacheKey(keyHashHex));

    public static string BuildCacheKey(string keyHashHex) => $"apikey:hash:{keyHashHex}";
}

public sealed class ApiKeyRevocationSubscriber(
    IConnectionMultiplexer redis,
    CodeToClarityApiKeyCache keyCache) : BackgroundService
{
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        ISubscriber subscriber = redis.GetSubscriber();
        await subscriber.SubscribeAsync(
            RedisChannel.Literal(CodeToClarityApiKeyCache.RevocationChannel),
            (_, message) =>
            {
                if (message.HasValue)
                {
                    keyCache.EvictLocalEntry(message.ToString());
                }
            });

        await Task.Delay(Timeout.Infinite, stoppingToken);
    }
}
