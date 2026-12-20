using MailKit;
using MailKit.Net.Smtp;
using MailKit.Security;
using MimeKit;
using Sankrav.Identity.Domain.Entities;

namespace Sankrav.Identity.Infrastructure.Delivery;

internal static class SmtpDelivery
{
    private static bool LocalMailpit(DeliveryOptions options) =>
        options.LocalSmtp && !options.SmtpEnableSsl && options.SmtpSecurity == null
        && options.SmtpUsername == null && options.SmtpPasswordFile == null
        && (options.SmtpHost == "identity-mailpit" && options.SmtpPort == 1025
            || options.SmtpHost is "127.0.0.1" or "localhost" or "::1");

    private static bool Address(string address) =>
        !string.IsNullOrWhiteSpace(address) && !address.Any(char.IsControl)
        && MailboxAddress.TryParse(address, out var mailbox) && mailbox.Address == address && address.Contains('@');

    // Raw SMTP responses may echo the recipient, proof or message. The outbox records only submission success or failure.
    [System.Diagnostics.CodeAnalysis.SuppressMessage("Design", "CA1031", Justification = "Do not propagate relay diagnostics.")]
    internal static async Task<bool> SubmitAsync(
        DeliveryOptions options,
        DeliveryMessage message,
        SmtpClient smtp,
        CancellationToken ct,
        bool invitation = false)
    {
        try
        {
            ct.ThrowIfCancellationRequested();
            if (!Address(options.FromAddress) || !Address(message.Recipient) || message.Subject.Any(char.IsControl)
                || options.SmtpPort is < 1 or > 65535 || Uri.CheckHostName(options.SmtpHost) == UriHostNameType.Unknown)
            {
                return false;
            }
            using var mail = new MimeMessage();
            mail.From.Add(new MailboxAddress("Sankrav Identity", options.FromAddress));
            mail.To.Add(new MailboxAddress("", message.Recipient));
            mail.Subject = message.Subject;
            mail.Body = invitation
                ? InvitationEmail.Compose(options.Issuer, message.Body)
                : new TextPart("plain") { Text = message.Body };
            mail.Headers.Add("Auto-Submitted", "auto-generated");
            if (LocalMailpit(options))
            {
                await smtp.ConnectAsync(options.SmtpHost, options.SmtpPort, SecureSocketOptions.None, ct);
            }
            else
            {
                if (options.SmtpSecurity is not (null or "StartTls" or "SslOnConnect")
                    || string.IsNullOrWhiteSpace(options.SmtpUsername) || options.SmtpUsername.Any(char.IsControl)
                    || string.IsNullOrEmpty(options.SmtpPasswordFile) || !Path.IsPathFullyQualified(options.SmtpPasswordFile)
                    || new FileInfo(options.SmtpPasswordFile).Length is < 1 or > 4096)
                {
                    return false;
                }
                var password = (await File.ReadAllTextAsync(options.SmtpPasswordFile, ct)).TrimEnd('\r', '\n');
                if (string.IsNullOrWhiteSpace(password) || password.Any(char.IsControl))
                {
                    return false;
                }
                var mode = options.SmtpSecurity == "SslOnConnect" ? SecureSocketOptions.SslOnConnect : SecureSocketOptions.StartTls;
                await smtp.ConnectAsync(options.SmtpHost, options.SmtpPort, mode, ct);
                if (!smtp.IsSecure)
                {
                    return false;
                }
                await smtp.AuthenticateAsync(options.SmtpUsername, password, ct);
            }
            var result = await smtp.SendAsync(mail, ct);
            return result.AcceptedRecipients.Count == 1 && result.RejectedRecipients.Count == 0;
        }
        catch (Exception)
        {
            ct.ThrowIfCancellationRequested();
            return false;
        }
    }
}
