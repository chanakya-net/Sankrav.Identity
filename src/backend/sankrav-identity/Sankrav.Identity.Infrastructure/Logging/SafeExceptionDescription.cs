using Npgsql;

namespace Sankrav.Identity.Infrastructure.Logging;

public static class SafeExceptionDescription
{
    public static IReadOnlyList<string> Types(Exception exception)
    {
        ArgumentNullException.ThrowIfNull(exception);
        var types = new List<string>(4);
        var current = exception;
        while (current is not null && types.Count < 8)
        {
            types.Add(current.GetType().FullName ?? current.GetType().Name);
            current = current.InnerException;
        }

        return types;
    }

    public static string? SqlState(Exception exception)
    {
        ArgumentNullException.ThrowIfNull(exception);
        var current = exception;
        while (current is not null)
        {
            if (current is PostgresException pg)
            {
                return pg.SqlState;
            }

            current = current.InnerException;
        }

        return null;
    }
}
