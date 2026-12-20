using System.Security.Claims;
using Microsoft.AspNetCore.Identity;
using Sankrav.Identity.Application.Portal;

namespace Sankrav.Identity.Admin;

internal sealed class OperatorContext
{
    internal string Name { get; private set; } = string.Empty;
    internal string[] Grants { get; private set; } = [];
    internal Guid SessionId { get; private set; }

    internal void Attach(HttpContext context, OperatorAccount account, Guid session)
    {
        Name = account.Name;
        Grants = account.Grants;
        SessionId = session;
        context.User = new ClaimsPrincipal(new ClaimsIdentity(
            [new Claim(ClaimTypes.Name, Name), new Claim(ClaimTypes.NameIdentifier, session.ToString("N"))], "SankravOperator"));
    }
}

internal sealed record Grant(string Permission);

internal static class GrantExtensions
{
    internal static RouteHandlerBuilder RequireGrant(this RouteHandlerBuilder builder, string permission) =>
        builder.WithMetadata(new Grant(permission));
}

internal sealed class OperatorAccount
{
    public required string Name { get; init; }
    public required string PasswordHash { get; init; }
    public required string Secret { get; init; }
    public required string[] Grants { get; init; }
    public required Guid Version { get; init; }
}

internal sealed class OperatorDirectory
{
    private readonly Dictionary<string, OperatorAccount> _accounts;
    private readonly PasswordHasher<string> _hasher = new();

    public OperatorDirectory(IConfiguration config)
    {
        var entries = config.GetSection("Operators").Get<OperatorAccount[]>() ?? [];
        if (entries.Length == 0 || entries.Any(a => string.IsNullOrWhiteSpace(a.Name) || a.Name.Length > 50
            || string.IsNullOrWhiteSpace(a.PasswordHash) || a.Secret is not { Length: >= 32 }
            || a.Version == Guid.Empty || a.Grants is not { Length: > 0 }))
        {
            throw new InvalidOperationException("Provision named operators with separate credentials and grants.");
        }
        _accounts = entries.ToDictionary(a => a.Name, StringComparer.Ordinal);
    }

    internal OperatorAccount? Find(string name) => _accounts.GetValueOrDefault(name);

    internal OperatorAccount? Verify(Login input, DateTimeOffset now, out long step)
    {
        var account = Find(input.Name);
        var candidate = account ?? _accounts.Values.First();
        var result = _hasher.VerifyHashedPassword(candidate.Name, candidate.PasswordHash, input.Password);
        var valid = TotpAlgorithm.TryVerifyCode(candidate.Secret, input.Code, now, null, out step);
        return valid && result != PasswordVerificationResult.Failed ? account : null;
    }
}

internal sealed record Login(string Name, string Password, string Code)
{
    public override string ToString() => nameof(Login);
}
