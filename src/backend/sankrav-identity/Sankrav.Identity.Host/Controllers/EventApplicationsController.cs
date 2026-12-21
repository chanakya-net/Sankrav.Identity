using System.Text.Json;
using System.Text.Json.Serialization;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Npgsql;
using Sankrav.Identity.Contracts;
using Sankrav.Identity.Host.Authentication;

namespace Sankrav.Identity.Host.Controllers;

[ApiController]
[IgnoreAntiforgeryToken]
[Authorize(Policy = ProductServiceAuthenticationHandler.SignalPolicy)]
public sealed class EventApplicationsController(NpgsqlDataSource db, TimeProvider clock) : ControllerBase
{
    private static readonly JsonSerializerOptions Strict = new(JsonSerializerDefaults.Web)
    {
        AllowDuplicateProperties = false,
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
        RespectRequiredConstructorParameters = true,
        PropertyNameCaseInsensitive = false,
        NumberHandling = JsonNumberHandling.Strict
    };

    [HttpPost("/api/v2/event-applications")]
    [RequestSizeLimit(2048)]
    public async Task<IActionResult> Confirm(CancellationToken ct)
    {
        var product = User.FindFirst(ProductServiceAuthenticationHandler.ProductClaimType)?.Value;
        await using var policy = db.CreateCommand("SELECT event_confirmation FROM identity_products WHERE product=$1");
        policy.Parameters.AddWithValue(product ?? "");
        if (string.IsNullOrWhiteSpace(product) || await policy.ExecuteScalarAsync(ct) is not true)
        {
            return Forbid();
        }
        ApplicationReceipt? input;
        try
        {
            input = await JsonSerializer.DeserializeAsync<ApplicationReceipt>(Request.Body, Strict, ct);
        }
        catch (JsonException)
        {
            return BadRequest(new Contracts.Problem("invalid_proof", HttpContext.TraceIdentifier));
        }
        if (input is null || input.Outcome != "applied" || input.ReceiptId == Guid.Empty || input.EventId == Guid.Empty
            || input.Position <= 0 || input.AppliedAt > clock.GetUtcNow().AddSeconds(60))
        {
            return BadRequest(new Contracts.Problem("invalid_proof", HttpContext.TraceIdentifier));
        }
        // Each position stands alone. Never infer application of missing positions from a later receipt.
        await using var cmd = db.CreateCommand("""
            INSERT INTO identity_event_applications(product,position,event_id,receipt_id,applied_at)
            SELECT product,stream_position,id,$4,$5 FROM identity_event_outbox
            WHERE product=$1 AND stream_position=$2 AND id=$3 AND event_delivered_at_utc IS NOT NULL
              AND EXISTS(SELECT FROM identity_products WHERE product=$1 AND event_confirmation)
              AND occurred_at_utc - interval '60 seconds'<=$5 AND origin_product IS DISTINCT FROM product
            ON CONFLICT DO NOTHING
            """);
        cmd.Parameters.AddWithValue(product);
        cmd.Parameters.AddWithValue(input.Position);
        cmd.Parameters.AddWithValue(input.EventId);
        cmd.Parameters.AddWithValue(input.ReceiptId);
        cmd.Parameters.AddWithValue(input.AppliedAt.ToUniversalTime());
        if (await cmd.ExecuteNonQueryAsync(ct) == 1)
        {
            return NoContent();
        }
        cmd.CommandText = """
            SELECT 1 FROM identity_event_applications
            WHERE product=$1 AND position=$2 AND event_id=$3 AND receipt_id=$4 AND applied_at=$5
            """;
        if (await cmd.ExecuteScalarAsync(ct) is not null)
        {
            return NoContent();
        }
        cmd.Parameters.RemoveAt(4);
        cmd.Parameters.RemoveAt(3);
        cmd.CommandText = """
            SELECT 1 FROM identity_event_outbox WHERE product=$1 AND stream_position=$2 AND id=$3
                AND event_delivered_at_utc IS NULL AND origin_product IS DISTINCT FROM product
            """;
        if (await cmd.ExecuteScalarAsync(ct) is not null)
        {
            Response.Headers.RetryAfter = "1";
            return StatusCode(503, new Contracts.Problem("unavailable", HttpContext.TraceIdentifier));
        }
        return Conflict(new Contracts.Problem("invalid_proof", HttpContext.TraceIdentifier));
    }
}
