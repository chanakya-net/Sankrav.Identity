using System.Text.Json;
using System.Xml.Linq;

namespace Sankrav.Identity.Host.Unit.Tests;

public sealed class ArchitectureAndPinningTests
{
    private static string FindRepoRoot()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null)
        {
            if (File.Exists(Path.Combine(dir.FullName, "Sankrav.Identity.slnx")))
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
        var packagesDoc = XDocument.Load(Path.Combine(root, "Directory.Packages.props"));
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
        var packagesDoc = XDocument.Load(Path.Combine(root, "Directory.Packages.props"));
        var versions = packagesDoc.Descendants("PackageVersion")
            .ToDictionary(
                e => e.Attribute("Include")!.Value,
                e => e.Attribute("Version")!.Value,
                StringComparer.Ordinal);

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
        Assert.NotNull(Infrastructure.Persistence.Generated.CompiledModel.IdentityDbContextModel.Instance);
    }

    [Fact]
    public void Stage1ContractSchemas_AreBundledAndValidJson()
    {
        var root = FindRepoRoot();
        var schemaDir = Path.Combine(root, "src/backend/shared/Sankrav.Identity.Contracts/v1");
        var schemaFiles = Directory.GetFiles(schemaDir, "*.schema.json");
        var allJsonFiles = Directory.GetFiles(schemaDir, "*.json");

        Assert.Equal(24, schemaFiles.Length);
        Assert.True(allJsonFiles.Length >= 24);
        foreach (var file in schemaFiles)
        {
            using var doc = JsonDocument.Parse(File.ReadAllText(file));
            Assert.Equal(JsonValueKind.Object, doc.RootElement.ValueKind);
        }

        foreach (var file in allJsonFiles)
        {
            using var doc = JsonDocument.Parse(File.ReadAllText(file));
            Assert.True(doc.RootElement.ValueKind is JsonValueKind.Object or JsonValueKind.Array);
        }
    }

    private static List<string> GetPackageRefs(XDocument doc) =>
        [.. doc.Descendants("PackageReference").Select(e => e.Attribute("Include")?.Value ?? string.Empty)];

    private static List<string> GetProjectRefs(XDocument doc) =>
        [.. doc.Descendants("ProjectReference").Select(e => e.Attribute("Include")?.Value ?? string.Empty)];
}
