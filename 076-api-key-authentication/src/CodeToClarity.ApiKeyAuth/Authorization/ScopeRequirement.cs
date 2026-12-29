using Microsoft.AspNetCore.Authorization;

namespace CodeToClarity.Authorization;

public sealed class ScopeRequirement(string requiredScope) : IAuthorizationRequirement
{
    public string RequiredScope { get; } = requiredScope;
}

public sealed class ScopeAuthorizationHandler : AuthorizationHandler<ScopeRequirement>
{
    protected override Task HandleRequirementAsync(
        AuthorizationHandlerContext context,
        ScopeRequirement requirement)
    {
        bool hasScope = context.User.Claims.Any(c =>
            c.Type == "scope" &&
            string.Equals(c.Value, requirement.RequiredScope, StringComparison.OrdinalIgnoreCase));

        if (hasScope)
        {
            context.Succeed(requirement);
        }

        return Task.CompletedTask;
    }
}
