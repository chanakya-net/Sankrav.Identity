using System.Security.Cryptography;
using Npgsql;

namespace Sankrav.Identity.Publisher;

internal static class PrivateApi
{
    internal static void MapEndpoints(WebApplication app)
    {
        app.MapGet("/health/ready", async (NpgsqlDataSource db) =>
        {
            await using var cmd = db.CreateCommand("SELECT count(*) FROM identity_registry_generation, admin.operator_account");
            return await cmd.ExecuteScalarAsync() is long count && count >= 2 ? Results.Ok() : Results.StatusCode(503);
        });
        var secure = app.MapGroup("").AddEndpointFilter(async (context, next) =>
        {
            var http = context.HttpContext;
            if (!http.Request.IsHttps || http.Connection.ClientCertificate is not { } cert)
            {
                return Results.Unauthorized();
            }
            http.Response.Headers.CacheControl = "no-store";
            var fingerprint = cert.GetCertHashString(HashAlgorithmName.SHA256);
            http.Items["fingerprint"] = fingerprint;
            return await next(context);
        });
        MapAuthenticated(secure);
    }

    private static void MapAuthenticated(RouteGroupBuilder secure)
    {
        secure.MapPut("/directory", WorkloadTrust.EnrollAsync);
        ServerReview.Map(secure);
        secure.MapPost("/directory/retire-replica", ReplicaRetirement.RetireAsync);
        secure.MapGet("/binding", Bindings.GetAsync);
        secure.MapGet("/binding/{candidateId:guid}/secrets/{name}", Bindings.SecretAsync);
        secure.MapPost("/binding/{candidateId:guid}/ack", Bindings.AcknowledgeAsync);
        secure.MapGet("/rehearsals", Rehearsal.PendingAsync);
        secure.MapPost("/rehearsals/{id:guid}", Rehearsal.ReportAsync);
    }
}
