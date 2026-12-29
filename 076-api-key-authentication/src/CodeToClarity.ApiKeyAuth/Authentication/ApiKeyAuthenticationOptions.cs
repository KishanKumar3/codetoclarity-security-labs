using Microsoft.AspNetCore.Authentication;

namespace CodeToClarity.Authentication;

public sealed class ApiKeyAuthenticationOptions : AuthenticationSchemeOptions
{
    public const string DefaultScheme = "ApiKeyScheme";
    public string HeaderName { get; set; } = "X-Api-Key";
    public string ExpectedPrefix { get; set; } = "cc_live_";
}
