using System.Globalization;
using System.Text.RegularExpressions;
using Serilog.Events;
using Serilog.Parsing;

namespace Sankrav.Identity.Infrastructure.Logging;

public sealed partial class LogEventRedactor(bool maskPersonalData = true)
{
    public const string Masked = "***MASKED***";
    public const string Truncated = "***TRUNCATED***";
    public const int MaxDepth = 8;
    public const int MaxElements = 100;
    public const int MaxStringLength = 4096;
    private const string DetailsRedacted = "(details redacted)";

    private static readonly HashSet<string> CredentialNames =
    [
        with(StringComparer.Ordinal),
        "xinternalservicekey", "authorization", "proxyauthorization", "cookie", "setcookie", "querystring", "form", "formbody",
        "code", "authorizationcode", "codeverifier", "verifier", "codechallenge",
        "verificationcode", "confirmationcode", "otp", "otpcode", "pin",
        "totpcode", "recoverycode", "recoverycodes", "sharedkey", "authenticatorsecret", "mfasecret",
        "stepup", "stepupchallenge", "stepuptoken", "otpauth", "qrpayload",
        "token", "accesstoken", "refreshtoken", "idtoken", "idtokenhint", "rawtoken", "bearer", "logouttoken",
        "sid", "sessionid", "sankravsid", "xsankravservicekey", "eventsecret",
        "password", "secret", "clientsecret", "apikey", "xapikey", "privatekey",
        "signature", "connectionstring", "credential", "credentials", "link", "resetlink",
    ];

    private static readonly string[] CredentialSuffixes =
    [
        "password", "token", "secret", "apikey", "privatekey",
        "connectionstring", "cookie", "link", "otp", "credential", "credentials", "sharedkey", "recoverycode",
    ];

    private static readonly HashSet<string> PersonalNames =
    [
        with(StringComparer.Ordinal),
        "email", "emailaddress", "phone", "phonenumber", "mobile",
    ];

    private static readonly string[] PersonalSuffixes =
    [
        "email", "emailaddress", "phone", "phonenumber",
    ];

    private static readonly MessageTemplateParser TemplateParser = new();
    private readonly bool _maskPersonalData = maskPersonalData;

    public LogEvent Redact(LogEvent logEvent)
    {
        ArgumentNullException.ThrowIfNull(logEvent);

        var properties = new List<LogEventProperty>(logEvent.Properties.Count + 2);
        foreach (var (name, value) in logEvent.Properties)
        {
            var redactedValue = IsSensitive(name) ? new ScalarValue(Masked) : RedactValue(value, 0);
            properties.Add(new LogEventProperty(name, redactedValue));
        }

        if (logEvent.Exception is { } exception)
        {
            AddExceptionMetadata(properties, logEvent.Properties, exception);
        }

        return new LogEvent(
            logEvent.Timestamp,
            logEvent.Level,
            exception: null,
            RedactTemplate(logEvent.MessageTemplate),
            properties,
            logEvent.TraceId ?? default,
            logEvent.SpanId ?? default);
    }

    public static bool IsCredentialName(string? name) =>
        !string.IsNullOrWhiteSpace(name) && Matches(Normalize(name), CredentialNames, CredentialSuffixes);

    public static bool IsPersonalDataName(string? name) =>
        !string.IsNullOrWhiteSpace(name) && Matches(Normalize(name), PersonalNames, PersonalSuffixes);

    public string ScrubText(string text)
    {
        ArgumentNullException.ThrowIfNull(text);
        if (text.Length == 0)
        {
            return text;
        }

        var result = text.Length > MaxStringLength
            ? string.Concat(text.AsSpan(0, MaxStringLength), Truncated)
            : text;

        var span = result.AsSpan();
        var hasDelimiters = span.IndexOfAny('=', ':', '?') >= 0;
        var hasAt = _maskPersonalData && span.IndexOf('@') >= 0;
        var hasPlusOrDigits = _maskPersonalData && MayContainPhone(span);
        var hasBearerOrBasic = span.Contains("Bearer", StringComparison.OrdinalIgnoreCase)
            || span.Contains("Basic", StringComparison.OrdinalIgnoreCase);

        if (!hasDelimiters && !hasAt && !hasPlusOrDigits && !hasBearerOrBasic)
        {
            return result;
        }

        if (hasDelimiters)
        {
            result = NamedSecret().Replace(
                result,
                match => $"{match.Groups["name"].Value}{match.Groups["sep"].Value}{match.Groups["quote"].Value}{Masked}");
            result = QueryCode().Replace(result, match => string.Concat(match.ValueSpan[..5], Masked));
            result = SensitiveUrl().Replace(result, Masked);
        }

        if (hasBearerOrBasic)
        {
            result = AuthorizationScheme().Replace(result, match => $"{match.Groups["scheme"].Value} {Masked}");
        }

        if (hasAt)
        {
            result = EmailAddress().Replace(result, Masked);
        }

        if (hasPlusOrDigits)
        {
            result = PhoneNumber().Replace(result, Masked);
            result = BarePhoneNumber().Replace(result, Masked);
        }

        return result;
    }

    private LogEventPropertyValue RedactValue(LogEventPropertyValue value, int depth)
    {
        if (depth >= MaxDepth)
        {
            return new ScalarValue(Truncated);
        }

        return value switch
        {
            ScalarValue scalar => RedactScalar(scalar),
            StructureValue { TypeTag: { } tag } when tag.EndsWith("Exception", StringComparison.Ordinal) =>
                new ScalarValue($"{tag} {DetailsRedacted}"),
            StructureValue structure => RedactStructure(structure, depth),
            SequenceValue sequence => RedactSequence(sequence, depth),
            DictionaryValue dictionary => RedactDictionary(dictionary, depth),
            _ => value,
        };
    }

    private StructureValue RedactStructure(StructureValue structure, int depth)
    {
        var count = Math.Min(structure.Properties.Count, MaxElements);
        var redacted = new List<LogEventProperty>(count);
        for (var i = 0; i < count; i++)
        {
            var property = structure.Properties[i];
            var value = IsSensitive(property.Name)
                ? new ScalarValue(Masked)
                : RedactValue(property.Value, depth + 1);
            redacted.Add(new LogEventProperty(property.Name, value));
        }

        return new StructureValue(redacted, structure.TypeTag);
    }

    private SequenceValue RedactSequence(SequenceValue sequence, int depth)
    {
        var count = Math.Min(sequence.Elements.Count, MaxElements);
        var elements = new List<LogEventPropertyValue>(count + 1);
        for (var i = 0; i < count; i++)
        {
            elements.Add(RedactValue(sequence.Elements[i], depth + 1));
        }

        if (sequence.Elements.Count > MaxElements)
        {
            elements.Add(new ScalarValue(Truncated));
        }

        return new SequenceValue(elements);
    }

    private DictionaryValue RedactDictionary(DictionaryValue dictionary, int depth)
    {
        var entries = new Dictionary<ScalarValue, LogEventPropertyValue>();
        var taken = 0;
        foreach (var pair in dictionary.Elements)
        {
            if (taken >= MaxElements)
            {
                break;
            }

            var key = RedactScalar(pair.Key);
            var value = pair.Key.Value is string rawKey && IsSensitive(rawKey)
                ? new ScalarValue(Masked)
                : RedactValue(pair.Value, depth + 1);
            entries[key] = value;
            taken++;
        }

        return new DictionaryValue(entries);
    }

    private ScalarValue RedactScalar(ScalarValue scalar) => scalar.Value switch
    {
        null => scalar,
        string text => ScrubScalar(scalar, text),
        Exception exception => new ScalarValue(string.Join(" <- ", SafeExceptionDescription.Types(exception))),
        Uri uri => ScrubScalar(scalar, uri.OriginalString),
        bool or char or byte or sbyte or short or ushort or int or uint or long or ulong
            or float or double or decimal or Guid or DateTime or DateTimeOffset or DateOnly
            or TimeOnly or TimeSpan or Enum => scalar,
        var other => ScrubScalar(scalar, Convert.ToString(other, CultureInfo.InvariantCulture) ?? string.Empty),
    };

    private ScalarValue ScrubScalar(ScalarValue original, string text)
    {
        if (ExceptionText().Match(text) is { Success: true } match)
        {
            return new ScalarValue($"{match.Groups["type"].Value} {DetailsRedacted}");
        }

        var scrubbed = ScrubText(text);
        return original.Value is string && ReferenceEquals(scrubbed, text)
            ? original
            : new ScalarValue(scrubbed);
    }

    private MessageTemplate RedactTemplate(MessageTemplate template)
    {
        if (ExceptionText().Match(template.Text) is { Success: true } match)
        {
            return TemplateParser.Parse($"{match.Groups["type"].Value} {DetailsRedacted}");
        }

        var scrubbed = ScrubText(template.Text);
        return ReferenceEquals(scrubbed, template.Text)
            ? template
            : TemplateParser.Parse(scrubbed);
    }

    private static void AddExceptionMetadata(
        List<LogEventProperty> properties,
        IReadOnlyDictionary<string, LogEventPropertyValue> existing,
        Exception exception)
    {
        if (!existing.ContainsKey("ExceptionTypes"))
        {
            var types = SafeExceptionDescription.Types(exception)
                .Select(type => (LogEventPropertyValue)new ScalarValue(type))
                .ToList();
            properties.Add(new LogEventProperty("ExceptionTypes", new SequenceValue(types)));
        }

        if (!existing.ContainsKey("SqlState") && SafeExceptionDescription.SqlState(exception) is { } sqlState)
        {
            properties.Add(new LogEventProperty("SqlState", new ScalarValue(sqlState)));
        }
    }

    private bool IsSensitive(string name)
    {
        var normalized = Normalize(name);
        return Matches(normalized, CredentialNames, CredentialSuffixes)
            || (_maskPersonalData && Matches(normalized, PersonalNames, PersonalSuffixes));
    }

    private static bool Matches(string normalized, HashSet<string> exactNames, string[] suffixes)
    {
        if (normalized.Length == 0)
        {
            return false;
        }

        if (exactNames.Contains(normalized))
        {
            return true;
        }

        foreach (var suffix in suffixes)
        {
            if (normalized.EndsWith(suffix, StringComparison.Ordinal))
            {
                return true;
            }
        }

        return false;
    }

    private static string Normalize(string name)
    {
        Span<char> buffer = name.Length <= 128 ? stackalloc char[name.Length] : new char[name.Length];
        var length = 0;
        foreach (var ch in name)
        {
            if (char.IsAsciiLetterOrDigit(ch))
            {
                buffer[length++] = char.ToLowerInvariant(ch);
            }
        }

        return new string(buffer[..length]);
    }

    private static bool MayContainPhone(ReadOnlySpan<char> text)
    {
        var digits = 0;
        foreach (var ch in text)
        {
            if (char.IsAsciiDigit(ch))
            {
                digits++;
                if (digits >= 8)
                {
                    return true;
                }
            }
        }

        return false;
    }

    [GeneratedRegex(
        """(?<![A-Za-z0-9_])(?<name>[A-Za-z0-9_-]*?(?:token|password|passwd|secret|api[_-]?key|shared[_-]?key)"""
        + """|x[_-]?internal[_-]?service[_-]?key|x[_-]?sankrav[_-]?service[_-]?key|pwd|otp|signature|sig|sid|session[_-]?id"""
        + """|code[_-]?verifier|verifier|step[_-]?up"""
        + """|(?:verification|confirmation|otp|reset|sms|authorization|recovery|totp)[_-]?code)"""
        + """(?<sep>["']?\s*[=:]\s*)(?:(?<quote>["'])(?!\*\*\*)[^"']*|(?!\*\*\*)[^&\s#;,'"{}\]]+)""",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex NamedSecret();

    [GeneratedRegex(@"(?<=[?&#;])code=(?!\*\*\*)[^&\s#'""]+", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex QueryCode();

    [GeneratedRegex(@"https?://[^\s""']+", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex SensitiveUrl();

    [GeneratedRegex(@"^(?<type>[A-Za-z_][\w.+`]*Exception)(?: \((?:0x[0-9A-Fa-f]+|-?\d+)\))?(?::|\r?\n)", RegexOptions.CultureInvariant)]
    private static partial Regex ExceptionText();

    [GeneratedRegex(
        @"\b(?<scheme>Bearer)\s+(?!\*\*\*)[A-Za-z0-9\-._~+/]{16,}=*|\b(?<scheme>Basic)\s+(?!\*\*\*)[A-Za-z0-9+/]{12,}={0,2}",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex AuthorizationScheme();

    [GeneratedRegex(@"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}", RegexOptions.CultureInvariant)]
    private static partial Regex EmailAddress();

    [GeneratedRegex(@"\+[1-9]\d{7,14}\b", RegexOptions.CultureInvariant)]
    private static partial Regex PhoneNumber();

    // Bare 10-digit mobile numbers (e.g., Indian 6-9xxxxxxxxx or dashed 555-010-0001).
    [GeneratedRegex(
        @"(?<![A-Za-z0-9+])[6-9]\d{9}(?![A-Za-z0-9])|(?<!\d)\d{3}[-.\s]\d{3}[-.\s]\d{4}(?!\d)",
        RegexOptions.CultureInvariant)]
    private static partial Regex BarePhoneNumber();
}
