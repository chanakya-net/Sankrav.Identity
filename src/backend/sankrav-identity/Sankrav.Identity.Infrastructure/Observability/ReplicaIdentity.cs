using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;

namespace Sankrav.Identity.Infrastructure.Observability;

public static class ReplicaIdentity
{
    public static string Name(IServiceProvider services)
    {
        ArgumentNullException.ThrowIfNull(services);
        var replica = services.GetService<IConfiguration>()?["CONTAINER_APP_REPLICA_NAME"];
        return string.IsNullOrWhiteSpace(replica) ? Environment.MachineName : replica;
    }
}
