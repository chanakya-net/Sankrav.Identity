using System.Net.Mail;
using System.Text;
using System.Text.Json;
using ErrorOr;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using Sankrav.Identity.Application.Common.Interfaces;
using Sankrav.Identity.Domain.Common.Errors;
using Sankrav.Identity.Domain.Entities;
using Sankrav.Identity.Domain.Enums;
using Sankrav.Identity.Infrastructure.Observability;
using Sankrav.Identity.Infrastructure.Persistence;
using Sankrav.Identity.Infrastructure.Serialization;

namespace Sankrav.Identity.Infrastructure.Delivery;

public sealed class DeliveryOptions
{
    public const string SectionName = "Delivery";

    public bool EnableTestSinkApi { get; set; }
    public string SmtpHost { get; set; } = "localhost";
    public int SmtpPort { get; set; } = 1025;
    public bool SmtpEnableSsl { get; set; }
    public string FromAddress { get; set; } = "no-reply@accounts.sankrav.test";
    public string? SmsWebhookUri { get; set; }
    public bool ForwardToExternalSinks { get; set; }
    public bool RestrictRecipientsToAllowList { get; set; }
    public int PollIntervalMs { get; set; } = 1000;
    public IReadOnlyList<string> AllowedEmailDomains { get; set; } = [];
    public IReadOnlyList<string> AllowedSmsPrefixes { get; set; } = [];
}

public sealed class DatabaseSinkOutboundMessageDispatcher(
    IdentityDbContext dbContext,
    IOptions<DeliveryOptions> options) : IOutboundMessageDispatcher, ICapturedMessageReader
{
    public async Task<ErrorOr<Guid>> EnqueueEmailAsync(
        DeliveryMessage message,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(message);
        if (options.Value.RestrictRecipientsToAllowList
            && !IsEmailDomainAllowed(message.Recipient, options.Value.AllowedEmailDomains))
        {
            return Errors.Delivery.RecipientDomainNotAllowed;
        }

        dbContext.DeliveryMessages.Add(message);
        await dbContext.SaveChangesAsync(cancellationToken);
        return message.Id;
    }

    public async Task<ErrorOr<Guid>> EnqueueSmsAsync(
        DeliveryMessage message,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(message);
        if (options.Value.RestrictRecipientsToAllowList
            && !IsSmsPrefixAllowed(message.Recipient, options.Value.AllowedSmsPrefixes))
        {
            return Errors.Delivery.RecipientPrefixNotAllowed;
        }

        dbContext.DeliveryMessages.Add(message);
        await dbContext.SaveChangesAsync(cancellationToken);
        return message.Id;
    }

    public async Task<IReadOnlyList<DeliveryMessage>> ListAsync(
        DeliveryChannel? channel,
        int limit,
        CancellationToken cancellationToken)
    {
        var boundedLimit = Math.Clamp(limit, 1, 200);
        var query = dbContext.DeliveryMessages.AsNoTracking();
        if (channel is { } selectedChannel)
        {
            query = query.Where(x => x.Channel == selectedChannel);
        }

        return await query
            .OrderByDescending(x => x.CreatedAtUtc)
            .Take(boundedLimit)
            .ToListAsync(cancellationToken);
    }

    public static bool IsEmailDomainAllowed(string recipient, IReadOnlyList<string> allowedDomains)
    {
        ArgumentNullException.ThrowIfNull(recipient);
        ArgumentNullException.ThrowIfNull(allowedDomains);
        if (allowedDomains.Count == 0)
        {
            return false;
        }

        var atIndex = recipient.LastIndexOf('@');
        if (atIndex <= 0 || atIndex == recipient.Length - 1)
        {
            return false;
        }

        var domain = recipient[(atIndex + 1)..];
        foreach (var allowed in allowedDomains)
        {
            if (string.Equals(domain, allowed, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    public static bool IsSmsPrefixAllowed(string recipient, IReadOnlyList<string> allowedPrefixes)
    {
        ArgumentNullException.ThrowIfNull(recipient);
        ArgumentNullException.ThrowIfNull(allowedPrefixes);
        if (allowedPrefixes.Count == 0)
        {
            return false;
        }

        foreach (var prefix in allowedPrefixes)
        {
            if (!string.IsNullOrWhiteSpace(prefix)
                && recipient.StartsWith(prefix, StringComparison.Ordinal))
            {
                return true;
            }
        }

        return false;
    }
}

public sealed class DeliveryOutboxProcessor(
    IdentityDbContext dbContext,
    IHttpClientFactory httpClientFactory,
    IOptions<DeliveryOptions> options,
    TimeProvider clock) : IDeliveryOutboxProcessor
{
    private static readonly TimeSpan ClaimLeaseDuration = TimeSpan.FromMinutes(2);

    private const string ClaimBatchSql =
        "SELECT id, channel, recipient, subject, body, correlation_id, status, " +
        "attempt_count, created_at_utc, next_attempt_at_utc, delivered_at_utc " +
        "FROM public.identity_delivery_sink_messages " +
        "WHERE (status = 'Pending' OR status = 'InProgress') AND next_attempt_at_utc <= {0} " +
        "ORDER BY next_attempt_at_utc LIMIT {1} FOR UPDATE SKIP LOCKED";

    public async Task<int> ProcessPendingBatchAsync(int batchSize, CancellationToken cancellationToken)
    {
        var boundedBatch = Math.Clamp(batchSize, 1, 100);
        var nowUtc = clock.GetUtcNow();
        var claimed = await ClaimBatchAsync(nowUtc, boundedBatch, cancellationToken);
        if (claimed.Count == 0)
        {
            return 0;
        }

        // Persist outcome per message so a crash mid-batch never re-sends earlier messages.
        foreach (var message in claimed)
        {
            var delivered = await DispatchAsync(message, cancellationToken);
            var doneUtc = clock.GetUtcNow();
            if (delivered)
            {
                message.MarkDelivered(doneUtc);
                IdentityTelemetry.DeliverySentCounter.Add(1);
            }
            else
            {
                message.RecordAttemptFailure(doneUtc);
                IdentityTelemetry.DeliveryFailedCounter.Add(1);
            }

            await dbContext.SaveChangesAsync(cancellationToken);
        }

        return claimed.Count;
    }

    private async Task<List<DeliveryMessage>> ClaimBatchAsync(
        DateTimeOffset nowUtc,
        int boundedBatch,
        CancellationToken cancellationToken)
    {
        await using var tx = await dbContext.Database.BeginTransactionAsync(cancellationToken);
        var rows = await dbContext.DeliveryMessages
            .FromSqlRaw(ClaimBatchSql, nowUtc, boundedBatch)
            .AsTracking()
            .ToListAsync(cancellationToken);

        if (rows.Count == 0)
        {
            await tx.CommitAsync(cancellationToken);
            return rows;
        }

        var leaseUntil = nowUtc.Add(ClaimLeaseDuration);
        var dispatchable = new List<DeliveryMessage>(rows.Count);
        foreach (var row in rows)
        {
            if (row.TryMarkInProgress(leaseUntil))
            {
                dispatchable.Add(row);
            }
            else
            {
                IdentityTelemetry.DeliveryFailedCounter.Add(1);
            }
        }

        await dbContext.SaveChangesAsync(cancellationToken);
        await tx.CommitAsync(cancellationToken);
        return dispatchable;
    }

    internal async Task<bool> DispatchAsync(DeliveryMessage message, CancellationToken cancellationToken)
    {
        if (!options.Value.ForwardToExternalSinks)
        {
            return true;
        }

        return message.Channel == DeliveryChannel.Email
            ? await TryForwardEmailAsync(message, cancellationToken)
            : await TryForwardSmsAsync(message, cancellationToken);
    }

    private async Task<bool> TryForwardEmailAsync(
        DeliveryMessage message,
        CancellationToken cancellationToken)
    {
        try
        {
            using var mail = new MailMessage(
                options.Value.FromAddress,
                message.Recipient,
                message.Subject,
                message.Body);
            using var smtp = new SmtpClient(options.Value.SmtpHost, options.Value.SmtpPort)
            {
                EnableSsl = options.Value.SmtpEnableSsl,
                DeliveryMethod = SmtpDeliveryMethod.Network,
                Timeout = 5000,
            };
            await smtp.SendMailAsync(mail, cancellationToken);
            return true;
        }
        catch (SmtpException)
        {
            return false;
        }
        catch (IOException)
        {
            return false;
        }
        catch (InvalidOperationException)
        {
            return false;
        }
    }

    private async Task<bool> TryForwardSmsAsync(
        DeliveryMessage message,
        CancellationToken cancellationToken)
    {
        if (string.IsNullOrWhiteSpace(options.Value.SmsWebhookUri))
        {
            return false;
        }

        try
        {
            using var client = httpClientFactory.CreateClient("SmsSimulator");
            var json = JsonSerializer.Serialize(
                new SmsWebhookPayload(message.Recipient, message.Body, message.CorrelationId),
                IdentityJsonContext.Default.SmsWebhookPayload);
            using var content = new StringContent(json, Encoding.UTF8, "application/json");
            using var response = await client.PostAsync(
                new Uri(options.Value.SmsWebhookUri),
                content,
                cancellationToken);
            return response.IsSuccessStatusCode;
        }
        catch (HttpRequestException)
        {
            return false;
        }
        catch (TaskCanceledException)
        {
            return false;
        }
    }
}
