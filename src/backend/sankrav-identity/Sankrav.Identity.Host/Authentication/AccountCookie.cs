using System.Security.Claims;
using Microsoft.AspNetCore.Authentication.Cookies;
using Npgsql;

namespace Sankrav.Identity.Host.Authentication;

internal sealed class AccountCookie(NpgsqlDataSource database) : CookieAuthenticationEvents
{
    public override async Task ValidatePrincipal(CookieValidatePrincipalContext context)
    {
        ArgumentNullException.ThrowIfNull(context);
        var user = context.Principal;
        if (!Guid.TryParse(user?.FindFirstValue(ClaimTypes.NameIdentifier), out var id)
            || !long.TryParse(user?.FindFirstValue("security_revision"), out var revision))
        {
            context.RejectPrincipal();
            return;
        }

        const string sql = """
            SELECT EXISTS(SELECT FROM "AspNetUsers" WHERE "Id"=@id AND security_revision=@rev AND "Status"='active')
            """;
        await using var command = database.CreateCommand(sql);
        command.Parameters.AddWithValue("id", id);
        command.Parameters.AddWithValue("rev", revision);
        if (await command.ExecuteScalarAsync(context.HttpContext.RequestAborted) is not true)
        {
            context.RejectPrincipal();
        }
    }
}
