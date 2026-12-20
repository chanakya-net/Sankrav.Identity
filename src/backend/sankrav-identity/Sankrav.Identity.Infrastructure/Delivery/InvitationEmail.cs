using System.Net;
using MimeKit;

namespace Sankrav.Identity.Infrastructure.Delivery;

internal static class InvitationEmail
{
    // Only the trusted invitation outbox selects this renderer. The encrypted plain text is also
    // the plain MIME part. Never render a different address, link or code in the HTML alternative.
    internal static MimeEntity Compose(string issuer, string text)
    {
        const string label = "Invitation code: ";
        var lines = text.ReplaceLineEndings("\n").Split('\n');
        if (lines.Length != 13 || !lines[0].StartsWith("You have been invited to ", StringComparison.Ordinal)
            || !ValidLink(issuer, lines[3]) || !lines[5].StartsWith(label, StringComparison.Ordinal)
            || lines[5].Length != label.Length + 8 || !lines[5][label.Length..].All(char.IsAsciiDigit))
        {
            throw new FormatException("Invalid invitation template.");
        }
        var title = WebUtility.HtmlEncode(lines[0]);
        var url = WebUtility.HtmlEncode(lines[3]);
        var code = lines[5][label.Length..];
        var content = new BodyBuilder
        {
            TextBody = text,
            HtmlBody = $"""
                <!doctype html>
                <html lang="en"><body style="margin:0;background:#eef4f4;color:#173434;font:16px/1.55 Arial,sans-serif">
                <div style="max-width:516px;margin:24px auto;padding:32px;background:white;border-top:5px solid #00695c">
                <strong style="font-size:15px;color:#00695c">Sankrav Identity</strong>
                <h1 style="font-size:25px;line-height:1.3;margin:16px 0 24px">{title}</h1>
                <a href="{url}" style="display:inline-block;background:#00695c;color:#fff;text-decoration:none;
                font-size:18px;font-weight:bold;border-radius:8px;padding:12px 35px">Join</a>
                <div style="margin:24px 0;background:#eff8f5;border-radius:8px;padding:16px">
                <strong>Invitation code</strong>
                <div style="font: bold 27px/1.5 monospace;letter-spacing:3px">{code}</div></div>
                <p>{WebUtility.HtmlEncode(lines[7])}</p>
                <p>{WebUtility.HtmlEncode(lines[8])} {WebUtility.HtmlEncode(lines[9])}</p>
                <p style="font-size:14px;color:#4d6060;border-top:1px solid #dde5e4;padding-top:18px">
                {WebUtility.HtmlEncode(lines[11])}<br>{WebUtility.HtmlEncode(lines[12])}</p>
                </div></body></html>
                """
        };
        return content.ToMessageBody();
    }

    private static bool ValidLink(string issuer, string link)
    {
        var prefix = issuer + "/Account/Invitation#";
        if (!Uri.TryCreate(issuer, UriKind.Absolute, out var uri) || uri.Scheme != Uri.UriSchemeHttps
            || uri.UserInfo.Length > 0 || uri.GetLeftPart(UriPartial.Authority) != issuer
            || !link.StartsWith(prefix, StringComparison.Ordinal))
        {
            return false;
        }

        var parts = link[prefix.Length..].Split('.');
        return parts is [{ Length: 36 }, { Length: 43 }] && Guid.TryParseExact(parts[0], "D", out _)
            && parts[1].All(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_');
    }
}
