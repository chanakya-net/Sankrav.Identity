namespace Sankrav.Identity.Application.Portal;

public sealed class PortalOptions
{
    public const string SectionName = "Portal";

    public string DefaultLocale { get; set; } = "en-IN";

    public string[] SupportedLocales { get; set; } =
    [
        "en-IN",
        "hi-IN",
        "ta-IN",
        "te-IN",
        "bn-IN",
        "ml-IN",
        "kn-IN",
        "mr-IN",
        "gu-IN",
    ];

    public int RememberedIdleDays { get; set; } = 14;
    public int RememberedAbsoluteDays { get; set; } = 90;
    public int BrowserAbsoluteHours { get; set; } = 12;
    public int SessionTouchThresholdMinutes { get; set; } = 5;
    public int RecentAuthenticationSeconds { get; set; } = 300;
    public int TotpDigits { get; set; } = 6;
    public int TotpStepSeconds { get; set; } = 30;
    public int TotpDriftSteps { get; set; } = 1;
    public int RecoveryCodeCount { get; set; } = 10;
    public int AlertsPageSize { get; set; } = 20;
    public int DevicesPageSize { get; set; } = 50;
    public string AuthenticatorIssuer { get; set; } = "Sankrav Account";
}
