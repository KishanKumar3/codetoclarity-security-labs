using System.Diagnostics;
using System.Net.Http.Json;
using System.Security.Claims;
using System.Text;
using CodeToClarity.Authentication;
using CodeToClarity.Authorization;
using CodeToClarity.Caching;
using CodeToClarity.Entities;
using CodeToClarity.Persistence;
using CodeToClarity.Security;
using Microsoft.AspNetCore.Authorization;
using Microsoft.EntityFrameworkCore;
using StackExchange.Redis;

var builder = WebApplication.CreateBuilder(args);

if (args.Contains("--e2e"))
{
    builder.Logging.ClearProviders();
}

string postgresConn = builder.Configuration.GetConnectionString("PostgresDatabase")
    ?? "Host=localhost;Port=5432;Database=codetoclarity_apikeys;Username=postgres;Password=postgres";
string redisConn = builder.Configuration.GetConnectionString("Redis") ?? "localhost:6379";

builder.Services.AddMemoryCache();
builder.Services.AddDbContext<ApiKeyDbContext>(options => options.UseNpgsql(postgresConn));
builder.Services.AddSingleton<IConnectionMultiplexer>(_ => ConnectionMultiplexer.Connect(redisConn));

builder.Services.AddSingleton<CodeToClarityApiKeyGenerator>();
builder.Services.AddSingleton<CodeToClarityApiKeyCache>();
builder.Services.AddHostedService<ApiKeyRevocationSubscriber>();

builder.Services.AddAuthentication(options =>
{
    options.DefaultAuthenticateScheme = ApiKeyAuthenticationOptions.DefaultScheme;
    options.DefaultChallengeScheme = ApiKeyAuthenticationOptions.DefaultScheme;
})
.AddScheme<ApiKeyAuthenticationOptions, ApiKeyAuthenticationHandler>(
    ApiKeyAuthenticationOptions.DefaultScheme, options =>
    {
        options.HeaderName = "X-Api-Key";
        options.ExpectedPrefix = "cc_live_";
    });

builder.Services.AddSingleton<IAuthorizationHandler, ScopeAuthorizationHandler>();
builder.Services.AddAuthorization(options =>
{
    options.AddPolicy("OrdersRead", policy => policy.AddRequirements(new ScopeRequirement("orders:read")));
    options.AddPolicy("OrdersWrite", policy => policy.AddRequirements(new ScopeRequirement("orders:write")));
    options.AddPolicy("TransactionsCreate", policy => policy.AddRequirements(new ScopeRequirement("transactions:create")));
});

WebApplication app = builder.Build();

using (IServiceScope scope = app.Services.CreateScope())
{
    ApiKeyDbContext db = scope.ServiceProvider.GetRequiredService<ApiKeyDbContext>();
    await db.Database.EnsureCreatedAsync();
}

app.UseAuthentication();
app.UseAuthorization();

app.MapPost("/v1/keys", async (
    MintKeyRequest request,
    CodeToClarityApiKeyGenerator generator,
    ApiKeyDbContext db,
    CancellationToken ct) =>
{
    GeneratedApiKeyResult minted = generator.CreateKey("cc_live_");
    var entity = new CodeToClarityApiKeyEntity
    {
        KeyPrefix = minted.KeyPrefix,
        HashedSecret = minted.KeyHash,
        TenantId = request.TenantId,
        Name = request.Name,
        Scopes = request.Scopes
    };

    db.ApiKeys.Add(entity);
    await db.SaveChangesAsync(ct);

    // Return plaintext API key once upon creation; only HashedSecret is stored
    return Results.Created($"/v1/keys/{entity.Id}", new MintKeyResponse(
        entity.Id,
        entity.KeyPrefix,
        minted.PlaintextKey,
        entity.Scopes));
});

app.MapPost("/v1/keys/{id:guid}/revoke", async (
    Guid id,
    CodeToClarityApiKeyCache cache,
    CancellationToken ct) =>
{
    await cache.RevokeApiKeyAsync(id, ct);
    return Results.NoContent();
});

RouteGroupBuilder apiGroup = app.MapGroup("/v1").RequireAuthorization();

apiGroup.MapGet("/orders", (ClaimsPrincipal user) =>
{
    string tenantId = user.FindFirstValue("tenant_id")!;
    return Results.Ok(new { message = $"Orders list for tenant: {tenantId}" });
}).RequireAuthorization("OrdersRead");

apiGroup.MapPost("/transactions", (ClaimsPrincipal user, TransactionRequest request) =>
{
    string tenantId = user.FindFirstValue("tenant_id")!;
    return Results.Created($"/v1/transactions/{Guid.NewGuid()}", new
    {
        status = "Processed",
        tenant = tenantId,
        amount = request.Amount,
        currency = request.Currency
    });
}).RequireAuthorization("TransactionsCreate");

if (args.Contains("--e2e"))
{
    app.Urls.Add("http://127.0.0.1:0");
    await app.StartAsync();
    try
    {
        await RunEndToEndVerificationAsync(app.Urls.First());
    }
    finally
    {
        await app.StopAsync();
    }
    return;
}

await app.RunAsync();

static async Task RunEndToEndVerificationAsync(string baseUrl)
{
    using var http = new HttpClient { BaseAddress = new Uri(baseUrl) };

    MintKeyResponse readOnlyKey = (await (await http.PostAsJsonAsync("/v1/keys", new MintKeyRequest(
        "t_corp_88", "reporting-readonly", ["orders:read"])))
        .Content.ReadFromJsonAsync<MintKeyResponse>())!;

    MintKeyResponse txKey = (await (await http.PostAsJsonAsync("/v1/keys", new MintKeyRequest(
        "t_corp_88", "checkout-worker", ["orders:read", "transactions:create"])))
        .Content.ReadFromJsonAsync<MintKeyResponse>())!;

    Console.WriteLine("API KEY SECURITY PIPELINE VERIFICATION (ASP.NET Core 9 + PostgreSQL 17 + Redis 7)");
    Console.WriteLine(new string('-', 92));
    Console.WriteLine($"{"Scenario",-42} {"Endpoint",-20} {"Status",-12} {"Latency"}");
    Console.WriteLine(new string('-', 92));

    string corrupted = readOnlyKey.PlaintextKey[..^4] + "9999";
    await PrintCheckAsync(http, HttpMethod.Post, "/v1/transactions", corrupted, false, "1. Malformed CRC32 Checksum (Fast-Fail)");
    await PrintCheckAsync(http, HttpMethod.Post, "/v1/transactions", readOnlyKey.PlaintextKey, false, "2. Missing Required Scope (orders:read)");
    await PrintCheckAsync(http, HttpMethod.Post, "/v1/transactions", txKey.PlaintextKey, false, "3a. Valid Key + Scope (Cold DB -> Redis)");
    await PrintCheckAsync(http, HttpMethod.Post, "/v1/transactions", txKey.PlaintextKey, true, "3b. Repeat Bearer Call (Cache Hit)");

    await http.PostAsync($"/v1/keys/{txKey.Id}/revoke", null);
    await Task.Delay(50);
    await PrintCheckAsync(http, HttpMethod.Post, "/v1/transactions", txKey.PlaintextKey, false, "4. Revoked Key via Redis Pub/Sub");
}

static async Task PrintCheckAsync(
    HttpClient http,
    HttpMethod method,
    string path,
    string apiKey,
    bool useBearer,
    string label)
{
    var sw = Stopwatch.StartNew();
    using var req = new HttpRequestMessage(method, path);
    if (useBearer)
    {
        req.Headers.Add("Authorization", $"Bearer {apiKey}");
    }
    else
    {
        req.Headers.Add("X-Api-Key", apiKey);
    }

    if (method == HttpMethod.Post)
    {
        req.Content = new StringContent("{\"amount\":250.0,\"currency\":\"USD\"}", Encoding.UTF8, "application/json");
    }

    using HttpResponseMessage res = await http.SendAsync(req);
    sw.Stop();

    int code = (int)res.StatusCode;
    string statusStr = $"{code} {res.StatusCode}";
    Console.WriteLine($"{label,-42} {path,-20} {statusStr,-12} {sw.Elapsed.TotalMilliseconds,6:F2} ms");
}

public sealed record MintKeyRequest(string TenantId, string Name, List<string> Scopes);
public sealed record MintKeyResponse(Guid Id, string KeyPrefix, string PlaintextKey, List<string> Scopes);
public sealed record TransactionRequest(decimal Amount, string Currency);

public partial class Program;
