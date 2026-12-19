using System.Collections.Concurrent;
using System.Globalization;
using System.Text.Json;
using System.Text.Json.Serialization;
using Microsoft.Extensions.Options;

namespace Sankrav.Identity.Application.Portal;

public sealed record LocaleOption(string Code, string NativeName, bool IsRightToLeft);

public enum NotificationTemplateKind
{
    EnrollmentEmail = 0,
    PhoneOtpSms = 1,
    PasswordResetEmail = 2,
    ContactChangeCode = 3,
    SecurityNotice = 4,
    FactorAddedNotice = 5,
    FactorRemovedNotice = 6,
    RecoveryCodeUsedNotice = 7,
    ExistingAccountGuidance = 8,
}

public interface IPortalLocalizer
{
    IReadOnlyList<LocaleOption> SupportedLocales { get; }
    string DefaultLocale { get; }
    bool IsSupported(string? locale);
    string Negotiate(string? requestHint, string? accountLanguage, string? acceptLanguageHeader);
    string GetString(string locale, string key);
    string Format(string locale, string key, params object[] args);
    string RenderNotification(string locale, NotificationTemplateKind kind, string? code = null, string? linkUrl = null);
    bool IsRightToLeft(string locale);
    int LoadedCultureCount { get; }
}

[JsonSerializable(typeof(Dictionary<string, string>))]
internal sealed partial class PortalLocaleJsonContext : JsonSerializerContext;

public sealed class PortalLocalizer : IPortalLocalizer
{
    private static readonly Dictionary<string, string> NativeNames = new(StringComparer.OrdinalIgnoreCase)
    {
        ["en-IN"] = "English",
        ["hi-IN"] = "हिंदी",
        ["ta-IN"] = "தமிழ்",
        ["te-IN"] = "తెలుగు",
        ["bn-IN"] = "বাংলা",
        ["ml-IN"] = "മലയാളം",
        ["kn-IN"] = "ಕನ್ನಡ",
        ["mr-IN"] = "मराठी",
        ["gu-IN"] = "ગુજરાતી",
    };

    private readonly Dictionary<string, string> _supportedByCanonical;
    private readonly Dictionary<string, string> _supportedByTwoLetter;
    private readonly LocaleOption[] _localeOptions;
    private readonly ConcurrentDictionary<string, IReadOnlyDictionary<string, string>> _loaded =
        new(StringComparer.OrdinalIgnoreCase);

    public PortalLocalizer(IOptions<PortalOptions> options)
    {
        ArgumentNullException.ThrowIfNull(options);
        var cfg = options.Value;
        var configured = cfg.SupportedLocales is { Length: > 0 } ? cfg.SupportedLocales : ["en-IN"];
        _supportedByCanonical = [with(StringComparer.OrdinalIgnoreCase)];
        _supportedByTwoLetter = [with(StringComparer.OrdinalIgnoreCase)];
        var list = new List<LocaleOption>(configured.Length);
        foreach (var raw in configured)
        {
            if (string.IsNullOrWhiteSpace(raw))
            {
                continue;
            }

            var code = raw.Trim();
            if (!_supportedByCanonical.TryAdd(code, code))
            {
                continue;
            }

            var dash = code.IndexOf('-', StringComparison.Ordinal);
            var lang = dash > 0 ? code[..dash] : code;
            _supportedByTwoLetter.TryAdd(lang, code);
            var native = NativeNames.TryGetValue(code, out var name) ? name : code;
            list.Add(new LocaleOption(code, native, ComputeRtl(code)));
        }

        DefaultLocale = _supportedByCanonical.TryGetValue(cfg.DefaultLocale ?? "en-IN", out var def)
            ? def
            : list[0].Code;
        _localeOptions = [.. list];
    }

    public IReadOnlyList<LocaleOption> SupportedLocales => _localeOptions;
    public string DefaultLocale { get; }
    public int LoadedCultureCount => _loaded.Count;

    public bool IsSupported(string? locale) => TryResolve(locale) is not null;

    public string Negotiate(string? requestHint, string? accountLanguage, string? acceptLanguageHeader)
    {
        if (MatchHintList(requestHint) is { } fromRequest)
        {
            return fromRequest;
        }

        if (TryResolve(accountLanguage) is { } fromAccount)
        {
            return fromAccount;
        }

        if (MatchAcceptLanguage(acceptLanguageHeader) is { } fromBrowser)
        {
            return fromBrowser;
        }

        return DefaultLocale;
    }

    public string GetString(string locale, string key)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(key);
        var resolved = TryResolve(locale) ?? DefaultLocale;
        var table = LoadCulture(resolved);
        if (table.TryGetValue(key, out var value))
        {
            return value;
        }

        if (!string.Equals(resolved, DefaultLocale, StringComparison.OrdinalIgnoreCase))
        {
            var fallback = LoadCulture(DefaultLocale);
            if (fallback.TryGetValue(key, out var fallbackVal))
            {
                return fallbackVal;
            }
        }

        return key;
    }

    public string Format(string locale, string key, params object[] args)
    {
        ArgumentNullException.ThrowIfNull(args);
        var template = GetString(locale, key);
        return args.Length == 0 ? template : string.Format(CultureInfo.InvariantCulture, template, args);
    }

    public string RenderNotification(
        string locale,
        NotificationTemplateKind kind,
        string? code = null,
        string? linkUrl = null)
    {
        return kind switch
        {
            // Keep line 1 ending with 6-digit code and line 2 ending with the verification link URL.
            NotificationTemplateKind.EnrollmentEmail => string.Concat(
                Format(locale, "mail.enrollment.code", code ?? string.Empty),
                "\n",
                Format(locale, "mail.enrollment.link", linkUrl ?? string.Empty)),
            NotificationTemplateKind.PhoneOtpSms =>
                Format(locale, "sms.otp", code ?? string.Empty),
            NotificationTemplateKind.PasswordResetEmail =>
                Format(locale, "mail.reset.link", linkUrl ?? string.Empty),
            NotificationTemplateKind.ContactChangeCode =>
                Format(locale, "mail.change.code", code ?? string.Empty),
            NotificationTemplateKind.SecurityNotice =>
                GetString(locale, "notice.security_changed"),
            NotificationTemplateKind.FactorAddedNotice =>
                GetString(locale, "notice.factor_added"),
            NotificationTemplateKind.FactorRemovedNotice =>
                GetString(locale, "notice.factor_removed"),
            NotificationTemplateKind.RecoveryCodeUsedNotice =>
                GetString(locale, "notice.recovery_used"),
            NotificationTemplateKind.ExistingAccountGuidance =>
                GetString(locale, "mail.existing_guidance"),
            _ => GetString(locale, "notice.security_changed"),
        };
    }

    public bool IsRightToLeft(string locale)
    {
        var resolved = TryResolve(locale) ?? DefaultLocale;
        return ComputeRtl(resolved);
    }

    private string? TryResolve(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw))
        {
            return null;
        }

        var clean = raw.Trim().Replace('_', '-');
        if (_supportedByCanonical.TryGetValue(clean, out var exact))
        {
            return exact;
        }

        var dash = clean.IndexOf('-', StringComparison.Ordinal);
        var primary = dash > 0 ? clean[..dash] : clean;
        return _supportedByTwoLetter.TryGetValue(primary, out var byLang) ? byLang : null;
    }

    private string? MatchHintList(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw))
        {
            return null;
        }

        foreach (var token in raw.Split([' ', ','], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            if (TryResolve(token) is { } matched)
            {
                return matched;
            }
        }

        return null;
    }

    private string? MatchAcceptLanguage(string? header)
    {
        if (string.IsNullOrWhiteSpace(header))
        {
            return null;
        }

        var candidates = new List<(string Tag, double Quality)>();
        foreach (var part in header.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            var segments = part.Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
            if (segments.Length == 0 || segments[0] == "*")
            {
                continue;
            }

            var quality = 1.0;
            for (var i = 1; i < segments.Length; i++)
            {
                if (segments[i].StartsWith("q=", StringComparison.OrdinalIgnoreCase)
                    && double.TryParse(segments[i].AsSpan(2), NumberStyles.Float, CultureInfo.InvariantCulture, out var parsed))
                {
                    quality = parsed;
                }
            }

            if (quality > 0)
            {
                candidates.Add((segments[0], quality));
            }
        }

        foreach (var (tag, _) in candidates.OrderByDescending(c => c.Quality))
        {
            if (TryResolve(tag) is { } matched)
            {
                return matched;
            }
        }

        return null;
    }

    private IReadOnlyDictionary<string, string> LoadCulture(string canonicalLocale) =>
        _loaded.GetOrAdd(canonicalLocale, static locale =>
        {
            var assembly = typeof(PortalLocalizer).Assembly;
            var resourceName = $"Sankrav.Identity.Application.Portal.Locales.{locale}.json";
            using var stream = assembly.GetManifestResourceStream(resourceName);
            if (stream is null)
            {
                return new Dictionary<string, string>(0, StringComparer.Ordinal);
            }

            var parsed = JsonSerializer.Deserialize(stream, PortalLocaleJsonContext.Default.DictionaryStringString);
            return parsed ?? new Dictionary<string, string>(0, StringComparer.Ordinal);
        });

    private static bool ComputeRtl(string code)
    {
        try
        {
            return CultureInfo.GetCultureInfo(code).TextInfo.IsRightToLeft;
        }
        catch (CultureNotFoundException)
        {
            return false;
        }
    }
}
