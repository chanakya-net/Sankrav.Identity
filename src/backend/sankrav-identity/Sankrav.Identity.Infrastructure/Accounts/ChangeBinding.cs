namespace Sankrav.Identity.Infrastructure.Accounts;

internal readonly record struct ChangeBinding(
    Guid Id,
    DateTimeOffset Now,
    bool Rotate,
    string[] Events,
    string? CurrentSessionId = null,
    string[]? AddAmr = null,
    bool[]? NoticeSms = null,
    byte[][]? NoticePayloads = null,
    Guid? ExcludeNoticeContactId = null);
