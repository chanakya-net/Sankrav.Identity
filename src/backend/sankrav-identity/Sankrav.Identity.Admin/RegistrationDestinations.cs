using Sankrav.Identity.Application.Publishing;
using Sankrav.Identity.Domain.Entities;

namespace Sankrav.Identity.Admin;

internal sealed record Destination(
    string Workload, string Owner, string[] Origins, string Receiver, Guid Version, string Evidence, DateTimeOffset Expires);

internal sealed record SetupFields
{
    public string Product { get; init; } = "";
    public string ClientId { get; init; } = "";
    public string DisplayName { get; init; } = "";
    public string Workload { get; init; } = "";
    public string PublicOrigin { get; init; } = "";
    public string CallbackPath { get; init; } = "/auth/identity/callback";
    public string LogoutPath { get; init; } = "/auth/identity/signed-out";
    public string[] ExtraCallbacks { get; init; } = [];
    public string[] ExtraLogouts { get; init; } = [];
    public string Receiver { get; init; } = "";
    public string EventPath { get; init; } = "/internal/identity/events";
    public string BackchannelPath { get; init; } = "/internal/identity/backchannel-logout";
    public bool Profile { get; init; }
    public bool Email { get; init; }
    public bool SharedDevice { get; init; }
    public bool Invitations { get; init; }
    public int InvitationDays { get; init; } = 1;
    public bool BoundEnrollment { get; init; }
    public bool SignInAfterSetup { get; init; }
    public bool EventConfirmation { get; init; }

    internal ClientRegistrationSpec Registration(Guid applicationId, string environment, string actor, string owner)
    {
        var scopes = new List<string> { "openid" };
        if (Profile)
        {
            scopes.Add("profile");
        }
        if (Email)
        {
            scopes.Add("email");
        }
        return new ClientRegistrationSpec(
            applicationId.ToString("D"), ClientId, Product, "web", environment, "confidential", DisplayName,
            [PublicOrigin + CallbackPath, .. ExtraCallbacks], [PublicOrigin + LogoutPath, .. ExtraLogouts],
            Receiver + BackchannelPath, Receiver + EventPath, scopes, [ClientId], owner, true, actor, SharedDevice);
    }

    internal static SetupFields From(PublishingCandidate candidate)
    {
        var r = candidate.Registration;
        var start = new Uri(r.RedirectUris[0]);
        var events = new Uri(r.EventEndpointUri!);
        return new()
        {
            Product = r.Product,
            ClientId = r.ClientId,
            Workload = candidate.Workload,
            DisplayName = r.DisplayName,
            PublicOrigin = start.GetLeftPart(UriPartial.Authority),
            CallbackPath = start.AbsolutePath,
            LogoutPath = new Uri(r.LogoutUris[0]).AbsolutePath,
            ExtraCallbacks = [.. r.RedirectUris.Skip(1)],
            ExtraLogouts = [.. r.LogoutUris.Skip(1)],
            Receiver = events.GetLeftPart(UriPartial.Authority),
            EventPath = events.AbsolutePath,
            BackchannelPath = new Uri(r.BackchannelLogoutUri!).AbsolutePath,
            Profile = r.Scopes.Contains("profile"),
            Email = r.Scopes.Contains("email"),
            SharedDevice = r.SharedDeviceDefault,
            Invitations = candidate.Invitations,
            InvitationDays = candidate.InvitationDays,
            BoundEnrollment = candidate.BoundEnrollment,
            SignInAfterSetup = candidate.SignInAfterSetup,
            EventConfirmation = candidate.EventConfirmation
        };
    }
}

internal static class RegistrationDestinations
{
    internal static string? Validate(SetupFields value, Destination? target)
    {
        if (!Identifier(value.Product) || value.Product is "admin" or "licensing" or "licensing-admin")
        {
            return "product";
        }
        if (!Identifier(value.ClientId))
        {
            return "clientId";
        }
        if (string.IsNullOrWhiteSpace(value.DisplayName) || value.DisplayName.Trim() != value.DisplayName)
        {
            return "displayName";
        }
        if (target is null || value.Workload != target.Workload)
        {
            return "workload";
        }
        if (!Origin(value.PublicOrigin) || !target.Origins.Contains(value.PublicOrigin, StringComparer.Ordinal))
        {
            return "publicOrigin";
        }
        if (!Origin(value.Receiver) || value.Receiver != target.Receiver || value.Receiver == value.PublicOrigin)
        {
            return "receiver";
        }
        if (!Path(value.CallbackPath))
        {
            return "callbackPath";
        }
        if (!Path(value.LogoutPath) || value.LogoutPath == value.CallbackPath)
        {
            return "logoutPath";
        }
        if (!Path(value.EventPath))
        {
            return "eventPath";
        }
        if (!Path(value.BackchannelPath) || value.EventPath == value.BackchannelPath)
        {
            return "backchannelPath";
        }

        var extras = value.ExtraCallbacks.Concat(value.ExtraLogouts);
        if (extras.Any(endpoint => !Approved(endpoint, value, target)))
        {
            return "extra";
        }
        return null;
    }

    internal static bool Safe(SetupFields value)
    {
        var urls = new[] { value.PublicOrigin, value.CallbackPath, value.LogoutPath,
            value.Receiver, value.EventPath, value.BackchannelPath };
        return SafeText(value.DisplayName, 128) && SafeText(value.Workload, 90) && value.Product.Length <= 64
            && (value.Product == "" || Identifier(value.Product)) && (value.ClientId == "" || Identifier(value.ClientId))
            && value.InvitationDays is >= 1 and <= 30
            && value.ExtraCallbacks.Length <= 9 && value.ExtraLogouts.Length <= 9
            && urls.Concat(value.ExtraCallbacks).Concat(value.ExtraLogouts).All(url =>
                SafeText(url, 1024) && url.IndexOfAny(['?', '#', '*', '\\']) < 0);
    }

    private static bool SafeText(string? value, int limit) =>
        value is not null && value.Length <= limit && !value.Any(char.IsControl) && !value.Contains('@');

    private static bool Approved(string value, SetupFields form, Destination target)
    {
        if (!Uri.TryCreate(value, UriKind.Absolute, out var uri))
        {
            return false;
        }
        var origin = uri.GetLeftPart(UriPartial.Authority);
        return Origin(origin) && value == origin + uri.AbsolutePath && Path(uri.AbsolutePath)
            && target.Origins.Contains(origin, StringComparer.Ordinal) && (!form.Invitations || origin == form.PublicOrigin);
    }

    private static bool Origin(string value) =>
        Uri.TryCreate(value, UriKind.Absolute, out var uri) && !uri.IsLoopback && uri.HostNameType == UriHostNameType.Dns
        && uri.Scheme == "https" && value == uri.GetLeftPart(UriPartial.Authority)
        && uri.UserInfo.Length == 0 && !uri.Host.EndsWith(".localhost", StringComparison.Ordinal);

    private static bool Identifier(string value) => value.Length is > 0 and <= 90
        && value.All(c => char.IsAsciiLetterLower(c) || char.IsAsciiDigit(c) || c == '-');

    private static bool Path(string value) => value.Length is > 1 and <= 256
        && value.StartsWith('/') && !value.StartsWith("//", StringComparison.Ordinal)
        && value.Split('/').All(segment => segment is not ("." or ".."))
        && value.All(c => char.IsAsciiLetterOrDigit(c) || c is '/' or '-' or '_' or '.');
}
