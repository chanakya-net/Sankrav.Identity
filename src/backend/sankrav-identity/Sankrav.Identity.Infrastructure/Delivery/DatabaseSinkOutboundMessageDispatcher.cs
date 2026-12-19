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

        if (!MailAddress.TryCreate(recipient, out var address)
            || !string.Equals(address.Address, recipient, StringComparison.Ordinal))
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
        if (allowedPrefixes.Count == 0 || recipient.Length is < 2 or > 16
            || recipient[0] != '+' || recipient.AsSpan(1).ContainsAnyExceptInRange('0', '9'))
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

    public const string ClaimBatchSql =
        "SELECT xmin, id, channel, recipient, subject, body, correlation_id, status, " +
        "attempt_count, created_at_utc, next_attempt_at_utc, delivered_at_utc " +
        "FROM public.identity_delivery_sink_messages " +
        "WHERE (status = 'Pending' OR status = 'InProgress') AND next_attempt_at_utc <= {0} " +
        "AND (channel <> 'Sms' OR EXISTS(SELECT 1 FROM identity_feature_switches WHERE name='sms_delivery' AND enabled)) " +
        "ORDER BY next_attempt_at_utc LIMIT {1} FOR UPDATE SKIP LOCKED";

    public async Task<int> ProcessPendingBatchAsync(int batchSize, CancellationToken cancellationToken)
    {
        var boundedBatch = Math.Clamp(batchSize, 1, 20);
        var nowUtc = clock.GetUtcNow();
        var claimed = await ClaimBatchAsync(nowUtc, boundedBatch, cancellationToken);
        if (claimed.Count == 0)
        {
            return 0;
        }

        // Keep completed rows durable even when a later send times out.
        for (var index = 0; index < claimed.Count; index++)
        {
            var message = claimed[index];
            if (clock.GetUtcNow() >= message.NextAttemptAtUtc)
            {
                continue;
            }

            bool delivered;
            var started = false;
            try
            {
                cancellationToken.ThrowIfCancellationRequested();
                started = true;
                delivered = await DispatchAsync(message, cancellationToken);
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                // Return unfinished reservations only while this batch still owns them.
                using var cleanup = new CancellationTokenSource(TimeSpan.FromSeconds(2));
                // An in-flight request can have reached the provider even when our wait was cancelled.
                var ids = claimed.Skip(started ? index + 1 : index).Select(item => item.Id).ToArray();
                if (ids.Length == 0)
                {
                    throw;
                }

                var lease = message.NextAttemptAtUtc;
                await dbContext.DeliveryMessages
                    .Where(item => ids.Contains(item.Id)
                        && item.NextAttemptAtUtc == lease
                        && item.Status == DeliveryStatus.InProgress
                        && item.AttemptCount > 0)
                    .ExecuteUpdateAsync(update => update
                        .SetProperty(item => item.Status, DeliveryStatus.Pending)
                        .SetProperty(item => item.NextAttemptAtUtc, nowUtc)
                        .SetProperty(item => item.AttemptCount, item => item.AttemptCount - 1), cleanup.Token);
                throw;
            }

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

            try
            {
                using var finish = new CancellationTokenSource(TimeSpan.FromSeconds(5));
                await dbContext.SaveChangesAsync(finish.Token);
            }
            catch (DbUpdateConcurrencyException)
            {
                // Another worker reclaimed this lease. Never overwrite its result.
                dbContext.Entry(message).State = EntityState.Detached;
            }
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

        var policy = options.Value;
        var email = message.Channel == DeliveryChannel.Email;
        if (policy.RestrictRecipientsToAllowList && !(email
            ? DatabaseSinkOutboundMessageDispatcher.IsEmailDomainAllowed(message.Recipient, policy.AllowedEmailDomains)
            : DatabaseSinkOutboundMessageDispatcher.IsSmsPrefixAllowed(message.Recipient, policy.AllowedSmsPrefixes)))
        {
            return false;
        }

        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeout.CancelAfter(TimeSpan.FromSeconds(5));
        try
        {
            return email
                ? await TryForwardEmailAsync(message, timeout.Token)
                : await TryForwardSmsAsync(message, timeout.Token);
        }
        catch (Exception ex) when (ex is FormatException or ArgumentException or NotSupportedException)
        {
            return false;
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            return false;
        }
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
    }
}
