namespace Sankrav.Identity.Host.Unit.Tests;

public sealed class AccountArchitectureTests
{
    [Fact]
    public void AccountSql_RotatesStampAndRevisionTogetherAndAvoidsManagerLookups()
    {
        var directory = new DirectoryInfo(AppContext.BaseDirectory);
        while (directory is not null && !File.Exists(Path.Combine(directory.FullName, "src", "Sankrav.Identity.slnx")))
        {
            directory = directory.Parent;
        }

        Assert.NotNull(directory);
        var root = Path.Combine(directory.FullName, "src/backend/sankrav-identity");
        var files = Directory.EnumerateFiles(root, "*.cs", SearchOption.AllDirectories)
            .Where(f => !f.Contains("Sankrav.Identity.Migrations", StringComparison.Ordinal)
                && !f.Contains("Generated", StringComparison.Ordinal)
                && !f.Contains($"{Path.DirectorySeparatorChar}obj{Path.DirectorySeparatorChar}", StringComparison.Ordinal));
        var writers = new List<string>();
        foreach (var file in files)
        {
            var text = File.ReadAllText(file);
            var compact = string.Concat(text.Where(c => !char.IsWhiteSpace(c)));
            if (compact.Contains("security_revision=security_revision+", StringComparison.Ordinal)
                || compact.Contains("\"SecurityStamp\"=", StringComparison.Ordinal))
            {
                writers.Add(Path.GetFileName(file));
            }

            if (file.Contains("Sankrav.Identity.Host", StringComparison.Ordinal))
            {
                Assert.DoesNotContain("IAccountStore", text);
                Assert.DoesNotContain("AccountStore(", text);
            }

            Assert.DoesNotContain(".UpdateSecurityStampAsync(", text);
            if (!file.Contains($"{Path.DirectorySeparatorChar}Accounts{Path.DirectorySeparatorChar}", StringComparison.Ordinal)
                && !text.Contains("UserManager<", StringComparison.Ordinal))
            {
                continue;
            }

            Assert.DoesNotContain(".FindByEmailAsync(", text);
            Assert.DoesNotContain(".FindByNameAsync(", text);
            Assert.DoesNotContain(".PasswordSignInAsync(", text);
        }

        Assert.Equal("CredentialWriter.cs", Assert.Single(writers));
    }
}
