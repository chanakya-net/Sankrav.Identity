using ErrorOr;
using FluentValidation;
using Sankrav.Identity.Application.Common.Interfaces;
using Sankrav.Identity.Domain.Enums;

namespace Sankrav.Identity.Application.Features.ServiceCredentials.Queries.ResolveServiceCredential;

public sealed record ResolveServiceCredentialQuery(
    ServiceCredentialPurpose Purpose,
    string Scope);

public sealed class ResolveServiceCredentialQueryValidator : AbstractValidator<ResolveServiceCredentialQuery>
{
    public ResolveServiceCredentialQueryValidator()
    {
        RuleFor(x => x.Scope).NotEmpty().MaximumLength(100);
    }
}

public sealed class ResolveServiceCredentialQueryHandler(IServiceCredentialProvider credentials)
{
    public Task<ErrorOr<string>> HandleAsync(
        ResolveServiceCredentialQuery query,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(query);
        return credentials.GetCredentialAsync(query.Purpose, query.Scope, cancellationToken);
    }
}
