using Npgsql;
using Sankrav.Identity.Infrastructure.Persistence;

namespace Sankrav.Identity.Publisher;

internal static class PublisherDatabase
{
    /// <summary>Signs in with Publisher's Azure identity if that is switched on, otherwise with a password.</summary>
    internal static NpgsqlDataSource Open(IConfiguration config)
    {
        var database = new NpgsqlDataSourceBuilder(config.GetConnectionString("Publisher")!);
        if (config.GetValue("IdentityPlatform:UseEntraDatabaseAuth", false))
        {
            EntraDatabaseLogin.Enable(database, ProductStores.Identity(config));
        }
        return database.Build();
    }
}
