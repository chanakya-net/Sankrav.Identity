using System.Text.Json;
using Json.Schema;
using Sankrav.Identity.Contracts;
using System.Xml.Linq;

namespace Sankrav.Identity.Host.Unit.Tests;

public sealed class ArchitectureAndPinningTests
{
    private static string FindRepoRoot()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null)
        {
            if (File.Exists(Path.Combine(dir.FullName, "src", "Sankrav.Identity.slnx")))
            {
                return dir.FullName;
            }

            dir = dir.Parent;
        }

        throw new InvalidOperationException("Could not locate Sankrav.Identity.slnx from test output directory.");
    }

    [Fact]
    public void LayerBoundaries_EnforceCleanArchitectureAndNoRuntimeMigrationReference()
    {
        var root = FindRepoRoot();
        var domainXml = XDocument.Load(
            Path.Combine(root, "src/backend/sankrav-identity/Sankrav.Identity.Domain/Sankrav.Identity.Domain.csproj"));
        var appXml = XDocument.Load(
            Path.Combine(root, "src/backend/sankrav-identity/Sankrav.Identity.Application/Sankrav.Identity.Application.csproj"));
        var hostXml = XDocument.Load(
            Path.Combine(root, "src/backend/sankrav-identity/Sankrav.Identity.Host/Sankrav.Identity.Host.csproj"));
        var workerXml = XDocument.Load(
            Path.Combine(root, "src/backend/sankrav-identity/Sankrav.Identity.Worker/Sankrav.Identity.Worker.csproj"));

        Assert.DoesNotContain(GetPackageRefs(domainXml), p => p.StartsWith("Microsoft.EntityFrameworkCore", StringComparison.Ordinal));
        Assert.DoesNotContain(GetPackageRefs(domainXml), p => p.StartsWith("Npgsql", StringComparison.Ordinal));
        Assert.DoesNotContain(GetProjectRefs(appXml), p => p.Contains("Infrastructure", StringComparison.Ordinal)
            || p.Contains("Host", StringComparison.Ordinal)
            || p.Contains("Worker", StringComparison.Ordinal)
            || p.Contains("Migrations", StringComparison.Ordinal));
        Assert.DoesNotContain(GetProjectRefs(hostXml), p => p.Contains("Migrations", StringComparison.Ordinal));
        Assert.DoesNotContain(GetProjectRefs(workerXml), p => p.Contains("Migrations", StringComparison.Ordinal));
    }

    [Fact]
    public void LazyLoadingPackages_AreForbiddenAcrossRepository()
    {
        var root = FindRepoRoot();
        var packagesDoc = XDocument.Load(Path.Combine(root, "src", "backend", "Directory.Packages.props"));
        var allPackages = packagesDoc.Descendants("PackageVersion")
            .Select(e => e.Attribute("Include")?.Value ?? string.Empty)
            .ToList();

        Assert.DoesNotContain(allPackages, p => p.Contains("EntityFrameworkCore.Proxies", StringComparison.OrdinalIgnoreCase));

        foreach (var csproj in Directory.EnumerateFiles(Path.Combine(root, "src"), "*.csproj", SearchOption.AllDirectories))
        {
            var doc = XDocument.Load(csproj);
            Assert.DoesNotContain(GetPackageRefs(doc), p => p.Contains("EntityFrameworkCore.Proxies", StringComparison.OrdinalIgnoreCase));
        }
    }

    [Fact]
    public void DependencyVersionPins_MatchStage1LocksAndIntelliBillLibraries()
    {
        var root = FindRepoRoot();
        var packagesDoc = XDocument.Load(Path.Combine(root, "src", "backend", "Directory.Packages.props"));
        var versions = packagesDoc.Descendants("PackageVersion")
            .ToDictionary(
                e => e.Attribute("Include")!.Value,
                e => e.Attribute("Version")!.Value,
                StringComparer.Ordinal);

        var sdk = JsonSerializer.Deserialize<JsonElement>(File.ReadAllText(Path.Combine(root, "global.json")));
        var tools = JsonSerializer.Deserialize<JsonElement>(File.ReadAllText(Path.Combine(root, ".config/dotnet-tools.json")));
        Assert.Equal("11.0.101", sdk.GetProperty("sdk").GetProperty("version").GetString());
        Assert.Equal("disable", sdk.GetProperty("sdk").GetProperty("rollForward").GetString());
        Assert.Equal("11.0.1", tools.GetProperty("tools").GetProperty("dotnet-ef").GetProperty("version").GetString());
        Assert.Equal("11.0.1", versions["Microsoft.AspNetCore.DataProtection.EntityFrameworkCore"]);
        Assert.Equal("11.0.1", versions["Microsoft.EntityFrameworkCore.Design"]);
        Assert.Equal("11.0.1", versions["Microsoft.EntityFrameworkCore.Relational"]);
        Assert.Equal("8.23.0", versions["Microsoft.IdentityModel.JsonWebTokens"]);
        Assert.Equal("8.23.0", versions["Microsoft.IdentityModel.Tokens"]);
        Assert.Equal("7.10.1", versions["OpenIddict.Abstractions"]);
        Assert.Equal("7.10.1", versions["OpenIddict.Core"]);
        Assert.Equal("7.10.1", versions["OpenIddict.Server.AspNetCore"]);
        Assert.Equal("7.10.1", versions["OpenIddict.EntityFrameworkCore"]);
        Assert.Equal("11.0.1", versions["Microsoft.AspNetCore.Identity.EntityFrameworkCore"]);
        Assert.Equal("11.0.1", versions["Microsoft.EntityFrameworkCore"]);
        Assert.Equal("11.0.0", versions["Npgsql"]);
        Assert.Equal("11.0.0", versions["Npgsql.EntityFrameworkCore.PostgreSQL"]);
        Assert.Equal("11.0.1", versions["Microsoft.Bcl.Cryptography"]);
        Assert.Equal("6.66.1", versions["WolverineFx"]);
        Assert.Equal("2.1.1", versions["ErrorOr"]);
    }

    [Fact]
    public void CompiledEfModel_IsGeneratedAndWiredInInfrastructure()
    {
        var root = FindRepoRoot();
        var modelPath = Path.Combine(
            root,
            "src/backend/sankrav-identity/Sankrav.Identity.Infrastructure/Persistence/Generated/CompiledModel/IdentityDbContextModel.cs");
        var diPath = Path.Combine(
            root,
            "src/backend/sankrav-identity/Sankrav.Identity.Infrastructure/DependencyInjection.cs");

        Assert.True(File.Exists(modelPath), "EF Core compiled model must exist under Persistence/Generated/CompiledModel/.");
        var diSource = File.ReadAllText(diPath);
        Assert.Contains(
            "UseModel(Persistence.Generated.CompiledModel.IdentityDbContextModel.Instance)",
            diSource,
            StringComparison.Ordinal);
        Assert.Contains("AddDbContextPool<IdentityDbContext>", diSource, StringComparison.Ordinal);
        Assert.Contains("QueryTrackingBehavior.NoTracking", diSource, StringComparison.Ordinal);
        Assert.NotNull(Infrastructure.Persistence.Generated.CompiledModel.IdentityDbContextModel.Instance);
    }

    [Fact]
    public void PackagedSchemas_ValidateEveryFixtureAndRejectInvalidBoundaries()
    {
        var root = FindRepoRoot();
        var package = Path.Combine(root, "src/backend/shared/Sankrav.Identity.Contracts/v1");
        var fixtures = Path.Combine(root, "src/backend/tests/contracts/v1");
        var files = Directory.GetFiles(fixtures, "*.json");
        Assert.Equal(36, files.Length);
        foreach (var path in files)
        {
            Assert.Equal(File.ReadAllBytes(path), File.ReadAllBytes(Path.Combine(package, Path.GetFileName(path))));
        }

        var schemas = new Dictionary<string, JsonSchema>(StringComparer.Ordinal);
        var examples = Read("examples");
        Assert.Equal(24, examples.GetPropertyCount());
        foreach (var sample in examples.EnumerateObject())
        {
            var schema = Schema(sample.Name);
            Assert.True(schema.Evaluate(sample.Value).IsValid, sample.Name);
        }

        foreach (var name in new[] { "delivery", "snapshot", "status-request", "status-response" })
        {
            var schema = Schema(name);
            Assert.True(schema.Evaluate(Read(name + ".max")).IsValid, name);
            Assert.False(schema.Evaluate(Read(name + ".over")).IsValid, name);
        }

        foreach (var status in Read("statuses").EnumerateObject())
        {
            Assert.True(Schema("status-response").Evaluate(status.Value).IsValid);
        }

        foreach (var signal in Read("signals").EnumerateArray())
        {
            Assert.True(Schema("signal").Evaluate(signal).IsValid);
        }

        Assert.Equal("RS256", Read("defaults").GetProperty("SigningAlgorithm").GetString());
        Type[] contracts =
        [
            typeof(Contracts.Issuer), typeof(Contracts.Client), typeof(IdentityResult), typeof(StatusRequest),
            typeof(StatusResponse), typeof(Contracts.Delivery), typeof(SnapshotRequest), typeof(Snapshot),
            typeof(Signal), typeof(Receipt), typeof(Logout), typeof(Problem), typeof(Proof),
        ];
        foreach (var type in contracts)
        {
            var key = type == typeof(IdentityResult) ? "identity" : JsonNamingPolicy.KebabCaseLower.ConvertName(type.Name);
            var sample = examples.GetProperty(key);
            var info = ContractJson.Default.GetTypeInfo(type)!;
            Assert.True(JsonElement.DeepEquals(sample, JsonSerializer.SerializeToElement(sample.Deserialize(info), info)));
        }

        var identity = examples.GetProperty("identity");
        var result = identity.Deserialize(ContractJson.Default.IdentityResult);
        Assert.Equal("otp", Assert.Single(result!.Amr));
        foreach (var claim in new[] { "exp", "iat", "auth_time", "security_revision", "iss", "aud", "sub", "sid", "nonce", "amr" })
        {
            var invalid = System.Text.Json.Nodes.JsonNode.Parse(identity.GetRawText())!.AsObject();
            Assert.True(invalid.Remove(claim));
            var json = invalid.ToJsonString();
            Assert.False(Schema("identity").Evaluate(JsonSerializer.Deserialize<JsonElement>(json)).IsValid);
            Assert.Throws<JsonException>(() => JsonSerializer.Deserialize(json, ContractJson.Default.IdentityResult));
            Assert.Throws<JsonException>(() => JsonSerializer.Deserialize<IdentityResult>(json, JsonSerializerOptions.Web));
        }

        JsonElement Read(string name) => JsonSerializer.Deserialize<JsonElement>(File.ReadAllText(Path.Combine(fixtures, name + ".json")));
        JsonSchema Schema(string name)
        {
            if (!schemas.TryGetValue(name, out var schema))
            {
                schema = JsonSchema.FromText(File.ReadAllText(Path.Combine(package, name + ".schema.json")));
                schemas.Add(name, schema);
            }

            return schema;
        }
    }

    private static List<string> GetPackageRefs(XDocument doc) =>
        [.. doc.Descendants("PackageReference").Select(e => e.Attribute("Include")?.Value ?? string.Empty)];

    private static List<string> GetProjectRefs(XDocument doc) =>
        [.. doc.Descendants("ProjectReference").Select(e => e.Attribute("Include")?.Value ?? string.Empty)];
}
