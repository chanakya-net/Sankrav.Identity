using Sankrav.Identity.Application.Portal;

namespace Sankrav.Identity.Host.Pages.Account;

public sealed record AuthenticatorSetup(AccountPage Account, MfaEnrollmentChallenge Challenge, bool AllowExport);
