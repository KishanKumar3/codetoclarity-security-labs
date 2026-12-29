using System.Security.Claims;
using System.Text.Encodings.Web;
using CodeToClarity.Caching;
using CodeToClarity.Security;
using Microsoft.AspNetCore.Authentication;
using Microsoft.Extensions.Options;

namespace CodeToClarity.Authentication;

public sealed class ApiKeyAuthenticationHandler(
    IOptionsMonitor<ApiKeyAuthenticationOptions> options,
    ILoggerFactory loggerFactory,
    UrlEncoder encoder,
    CodeToClarityApiKeyCache keyCache,
    CodeToClarityApiKeyGenerator keyGenerator)
    : AuthenticationHandler<ApiKeyAuthenticationOptions>(options, loggerFactory, encoder)
{
    protected override async Task<AuthenticateResult> HandleAuthenticateAsync()
    {
        string? rawApiKey = ExtractApiKeyFromRequest();
        if (string.IsNullOrWhiteSpace(rawApiKey))
        {
            return AuthenticateResult.NoResult();
        }

        // Reject malformed or truncated keys before touching Redis or PostgreSQL
        if (!keyGenerator.ValidateKeyFormat(rawApiKey, Options.ExpectedPrefix))
        {
            Logger.LogWarning("API key failed prefix or CRC32 checksum validation.");
            return AuthenticateResult.Fail("Malformed API key credentials.");
        }

        ApiKeyCacheRecord? keyRecord = await keyCache.GetOrLoadApiKeyAsync(rawApiKey, Context.RequestAborted);
        if (keyRecord is null)
        {
            return AuthenticateResult.Fail("Invalid API key secret.");
        }

        if (!keyRecord.IsActive)
        {
            Logger.LogWarning("Rejected revoked or expired API key {KeyId}.", keyRecord.Id);
            return AuthenticateResult.Fail("API key is revoked or expired.");
        }

        var claims = new List<Claim>
        {
            new(ClaimTypes.NameIdentifier, keyRecord.Id.ToString()),
            new("tenant_id", keyRecord.TenantId),
            new("auth_method", "api_key")
        };

        foreach (string scope in keyRecord.Scopes)
        {
            claims.Add(new Claim("scope", scope));
        }

        var identity = new ClaimsIdentity(claims, Scheme.Name);
        var principal = new ClaimsPrincipal(identity);
        return AuthenticateResult.Success(new AuthenticationTicket(principal, Scheme.Name));
    }

    private string? ExtractApiKeyFromRequest()
    {
        if (Request.Headers.TryGetValue(Options.HeaderName, out var headerValue))
        {
            return headerValue.FirstOrDefault();
        }

        if (Request.Headers.TryGetValue("Authorization", out var authHeaderValue))
        {
            string? headerStr = authHeaderValue.FirstOrDefault();
            if (!string.IsNullOrWhiteSpace(headerStr) &&
                headerStr.StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase))
            {
                return headerStr["Bearer ".Length..].Trim();
            }
        }

        return null;
    }
}
