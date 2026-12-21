namespace Sankrav.Identity.Application.Accounts;

public sealed class AccountOptions
{
    public string[] BoundEnrollmentClients { get; set; } = [];
    public string[] SignInAfterGuidedSetupClients { get; set; } = [];
    public int MinimumLength { get; set; } = 8;
    public int LockoutAttempts { get; set; } = 5;
    public int LockoutMinutes { get; set; } = 5;
    public int CodeSeconds { get; set; } = 300;
    public int Attempts { get; set; } = 5;
    public int CooldownSeconds { get; set; } = 60;
    public int HourlySends { get; set; } = 5;
    public int LinkHours { get; set; } = 24;
    public int ResetMinutes { get; set; } = 30;
    public int RecentSeconds { get; set; } = 300;
    public int NetworkPerMinute { get; set; } = 60;
    public int ClientPerMinute { get; set; } = 300;
    public int AccountPerMinute { get; set; } = 20;
    public int SmsPerDay { get; set; } = 100;
    public bool SmsEnabled { get; set; }
    public int HashConcurrency { get; set; } = 2;
    public int HashQueue { get; set; } = 8;
    public int? LinkPort { get; set; }
    public string Region { get; set; } = "IN";
    public bool FoldEmailCase { get; set; } = true;
    public string BreachFile { get; set; } = "";
}
