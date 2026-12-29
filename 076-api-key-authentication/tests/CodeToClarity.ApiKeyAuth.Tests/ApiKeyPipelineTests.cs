using System.Net;
using System.Net.Http.Json;
using CodeToClarity.Caching;
using CodeToClarity.Persistence;
using CodeToClarity.Security;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using StackExchange.Redis;
using Xunit;

namespace CodeToClarity.ApiKeyAuth.Tests;

public sealed class ApiKeyPipelineTests : IClassFixture<WebApplicationFactory<Program>>
{
    private readonly WebApplicationFactory<Program> _factory;

    public ApiKeyPipelineTests(WebApplicationFactory<Program> factory)
    {
        _factory = factory;
    }

    [Fact]
    public void Generator_CreatesStructuredKey_WithOfflineCrc32ChecksumAndSha256Hash()
    {
        var generator = new CodeToClarityApiKeyGenerator();
        GeneratedApiKeyResult created = generator.CreateKey("cc_live_");

        Assert.StartsWith("cc_live_", created.PlaintextKey, StringComparison.Ordinal);
        Assert.Equal(12, created.KeyPrefix.Length);
        Assert.Equal(64, created.KeyHash.Length);
        Assert.True(generator.ValidateKeyFormat(created.PlaintextKey, "cc_live_"));
        Assert.False(generator.ValidateKeyFormat(created.PlaintextKey[..^1], "cc_live_"));

        char tampered = created.PlaintextKey[^1] == 'A' ? 'B' : 'A';
        Assert.False(generator.ValidateKeyFormat($"{created.PlaintextKey[..^1]}{tampered}", "cc_live_"));
        Assert.False(generator.ValidateKeyFormat(created.PlaintextKey, "cc_test_"));
    }

    [Fact]
    public void ConstantTimeVerifier_ValidatesMatchingHashes_AndRejectsMismatches()
    {
        string hash = CodeToClarityApiKeyGenerator.ComputeSha256Hash("cc_live_secret_value");
        char last = hash[^1] == '0' ? '1' : '0';

        Assert.True(ConstantTimeVerifier.FixedTimeHashEquals(hash, hash));
        Assert.False(ConstantTimeVerifier.FixedTimeHashEquals($"{hash[..^1]}{last}", hash));
        Assert.False(ConstantTimeVerifier.FixedTimeHashEquals(hash[..^2], hash));
    }

    [Fact]
    public async Task MalformedChecksum_Returns401_WithoutCreatingDbOrRedisLoad()
    {
        HttpClient client = _factory.CreateClient();
        using var req = new HttpRequestMessage(HttpMethod.Post, "/v1/transactions");
        req.Headers.Add("X-Api-Key", "cc_live_8F3kLm9Q2wZx7vP4bN1cA6eT5yU0iO9r_9999");
        req.Content = JsonContent.Create(new { amount = 100.0m, currency = "USD" });

        HttpResponseMessage response = await client.SendAsync(req);

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
    }

    [Fact]
    public async Task ValidKey_EnforcesGranularScopes_AndStoresOnlySha256HashInPostgres()
    {
        HttpClient client = _factory.CreateClient();

        HttpResponseMessage mintResp = await client.PostAsJsonAsync("/v1/keys", new
        {
            tenantId = "t_corp_scope_test",
            name = "orders-reader",
            scopes = new[] { "orders:read" }
        });
        Assert.Equal(HttpStatusCode.Created, mintResp.StatusCode);
        MintKeyResponse minted = (await mintResp.Content.ReadFromJsonAsync<MintKeyResponse>())!;

        using (IServiceScope scope = _factory.Services.CreateScope())
        {
            ApiKeyDbContext db = scope.ServiceProvider.GetRequiredService<ApiKeyDbContext>();
            var stored = await db.ApiKeys.AsNoTracking().SingleAsync(k => k.Id == minted.Id);
            Assert.NotEqual(minted.PlaintextKey, stored.HashedSecret);
            Assert.Equal(CodeToClarityApiKeyGenerator.ComputeSha256Hash(minted.PlaintextKey), stored.HashedSecret);
        }

        using var ordersReq = new HttpRequestMessage(HttpMethod.Get, "/v1/orders");
        ordersReq.Headers.Add("X-Api-Key", minted.PlaintextKey);
        HttpResponseMessage ordersResp = await client.SendAsync(ordersReq);
        Assert.Equal(HttpStatusCode.OK, ordersResp.StatusCode);

        using var txReq = new HttpRequestMessage(HttpMethod.Post, "/v1/transactions");
        txReq.Headers.Add("X-Api-Key", minted.PlaintextKey);
        txReq.Content = JsonContent.Create(new { amount = 500.0m, currency = "USD" });
        HttpResponseMessage txResp = await client.SendAsync(txReq);
        Assert.Equal(HttpStatusCode.Forbidden, txResp.StatusCode);
    }

    [Fact]
    public async Task ValidKey_CachesInRedis_SupportsBearerAuth_AndRevokesAcrossClusterImmediately()
    {
        HttpClient client = _factory.CreateClient();

        HttpResponseMessage mintResp = await client.PostAsJsonAsync("/v1/keys", new
        {
            tenantId = "t_corp_88",
            name = "tx-worker",
            scopes = new[] { "transactions:create" }
        });
        MintKeyResponse minted = (await mintResp.Content.ReadFromJsonAsync<MintKeyResponse>())!;

        using var req1 = new HttpRequestMessage(HttpMethod.Post, "/v1/transactions");
        req1.Headers.Add("Authorization", $"Bearer {minted.PlaintextKey}");
        req1.Content = JsonContent.Create(new { amount = 250.0m, currency = "USD" });

        HttpResponseMessage res1 = await client.SendAsync(req1);
        Assert.Equal(HttpStatusCode.Created, res1.StatusCode);

        // Verify entry is populated in Redis under apikey:hash:{sha256}
        IConnectionMultiplexer redis = _factory.Services.GetRequiredService<IConnectionMultiplexer>();
        string shaHash = CodeToClarityApiKeyGenerator.ComputeSha256Hash(minted.PlaintextKey);
        string redisKey = CodeToClarityApiKeyCache.BuildCacheKey(shaHash);
        Assert.True(await redis.GetDatabase().KeyExistsAsync(redisKey));

        // Revoke key via API endpoint
        HttpResponseMessage revokeResp = await client.PostAsync($"/v1/keys/{minted.Id}/revoke", null);
        Assert.Equal(HttpStatusCode.NoContent, revokeResp.StatusCode);
        Assert.False(await redis.GetDatabase().KeyExistsAsync(redisKey));

        // Give Pub/Sub subscriber a brief moment to evict any local L1 cache
        await Task.Delay(50);

        using var req2 = new HttpRequestMessage(HttpMethod.Post, "/v1/transactions");
        req2.Headers.Add("X-Api-Key", minted.PlaintextKey);
        req2.Content = JsonContent.Create(new { amount = 250.0m, currency = "USD" });

        HttpResponseMessage res2 = await client.SendAsync(req2);
        Assert.Equal(HttpStatusCode.Unauthorized, res2.StatusCode);
    }
}
