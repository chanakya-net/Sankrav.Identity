using System.Net;
using System.Net.Http.Headers;
using System.Text.Json;
using Microsoft.Extensions.Options;

namespace Sankrav.Identity.Client;

internal sealed record IdentityHttpResponse(byte[] Body, string? EvaluatedAt, int Status, TimeSpan? CacheAge);

internal sealed class IdentityHttp(IHttpClientFactory factory, IOptions<IdentityClientOptions> options)
{
    internal const string Name = "SankravIdentity";
    internal static JsonDocument Parse(byte[] bytes) => JsonDocument.Parse(bytes,
        new JsonDocumentOptions { AllowDuplicateProperties = false, MaxDepth = 32 });

    internal Uri Endpoint(string path) => new(options.Value.Issuer + path);

    internal async Task<IdentityHttpResponse> SendAsync(HttpRequestMessage message, int maxBytes, CancellationToken ct)
    {
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeout.CancelAfter(TimeSpan.FromSeconds(10));
        using var client = factory.CreateClient(Name);
        try
        {
            using var response = await client.SendAsync(message, HttpCompletionOption.ResponseHeadersRead, timeout.Token);
            if (!response.IsSuccessStatusCode)
            {
                var code = await ReadErrorAsync(response, Math.Min(maxBytes, 4096), timeout.Token);
                throw new IdentityClientException(code, (int)response.StatusCode)
                {
                    RetryAfterSeconds = RetryDelay(response)
                };
            }
            var body = await ReadBoundedAsync(response.Content, maxBytes, timeout.Token);
            if (response.StatusCode != HttpStatusCode.NoContent && response.Content.Headers.ContentType?.MediaType != "application/json")
            {
                throw new IdentityClientException("invalid_response");
            }
            string? evaluatedAt = null;
            if (response.Headers.TryGetValues("X-Identity-Evaluated-At", out var values))
            {
                var entries = values.ToArray();
                if (entries.Length == 1)
                {
                    evaluatedAt = entries[0];
                }
            }
            return new IdentityHttpResponse(body, evaluatedAt, (int)response.StatusCode, response.Headers.CacheControl?.MaxAge);
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested)
        {
            throw new IdentityClientException("unavailable");
        }
        catch (Exception e) when (e is HttpRequestException or IOException)
        {
            throw new IdentityClientException("unavailable");
        }
    }

    private static int? RetryDelay(HttpResponseMessage response)
    {
        if (response.StatusCode is not (HttpStatusCode.TooManyRequests or HttpStatusCode.ServiceUnavailable)
            || !response.Headers.TryGetValues("Retry-After", out var values)
            || values.ToArray() is not [var value] || !RetryConditionHeaderValue.TryParse(value, out var retry))
        {
            return null;
        }
        var delay = retry.Delta ?? retry.Date - (response.Headers.Date ?? DateTimeOffset.UtcNow);
        return delay.HasValue ? (int)Math.Clamp(Math.Ceiling(delay.Value.TotalSeconds), 1, 3600) : null;
    }

    private static async Task<byte[]> ReadBoundedAsync(HttpContent content, int maxBytes, CancellationToken ct)
    {
        if (content.Headers.ContentLength > maxBytes)
        {
            throw new IdentityClientException("over_limit");
        }
        await using var input = await content.ReadAsStreamAsync(ct);
        using var output = new MemoryStream();
        var buffer = new byte[8192];
        while (true)
        {
            var count = await input.ReadAsync(buffer, ct);
            if (count == 0)
            {
                return output.ToArray();
            }
            if (output.Length + count > maxBytes)
            {
                throw new IdentityClientException("over_limit");
            }
            output.Write(buffer, 0, count);
        }
    }

    private static async Task<string> ReadErrorAsync(HttpResponseMessage response, int maxBytes, CancellationToken ct)
    {
        if (response.StatusCode is HttpStatusCode.TooManyRequests or HttpStatusCode.BadGateway
            or HttpStatusCode.ServiceUnavailable or HttpStatusCode.GatewayTimeout)
        {
            // Gateway bodies are not protocol evidence. Their size and format must not mask a retryable failure.
            return "unavailable";
        }
        try
        {
            return ReadProblem(await ReadBoundedAsync(response.Content, maxBytes, ct), response.StatusCode);
        }
        catch (IdentityClientException e) when (e.Code == "over_limit")
        {
            return ReadProblem([], response.StatusCode);
        }
        catch (Exception e) when (e is HttpRequestException or IOException)
        {
            return ReadProblem([], response.StatusCode);
        }
    }

    private static string ReadProblem(byte[] bytes, HttpStatusCode status)
    {
        try
        {
            using var json = Parse(bytes);
            if (json.RootElement.ValueKind == JsonValueKind.Object && json.RootElement.TryGetProperty("code", out var property)
                && property.ValueKind == JsonValueKind.String && property.GetString() is { } code
                && code is "invalid_proof" or "invalid_client" or "unavailable" or "over_limit"
                    or "local_access_denied" or "stale_evidence" or "interaction_required" or "contact_required")
            {
                return code;
            }
        }
        catch (JsonException)
        {
            // Return only a known protocol code or a status-based fallback.
        }
        return status switch
        {
            HttpStatusCode.Unauthorized or HttpStatusCode.Forbidden => "local_access_denied",
            HttpStatusCode.TooManyRequests or HttpStatusCode.ServiceUnavailable => "unavailable",
            _ => "invalid_response",
        };
    }

    internal static void Bearer(HttpRequestMessage message, string credential)
    {
        if (string.IsNullOrWhiteSpace(credential) || credential.Length > 4096 || credential.Any(char.IsControl))
        {
            throw new IdentityClientException("invalid_client");
        }
        message.Headers.Authorization = new AuthenticationHeaderValue("Bearer", credential);
    }
}
