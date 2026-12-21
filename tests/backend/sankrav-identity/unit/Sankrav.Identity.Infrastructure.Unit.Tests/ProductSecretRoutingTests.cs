using System.Text.Json;
using Azure;
using Azure.Security.KeyVault.Secrets;
using Microsoft.Extensions.Options;
using NSubstitute;
using Sankrav.Identity.Domain.Common.Errors;
using Sankrav.Identity.Infrastructure.Secrets;

namespace Sankrav.Identity.Infrastructure.Unit.Tests;

[CollectionDefinition("Product store environment", DisableParallelization = true)]
public sealed class ProductStoreEnvironment;

[Collection("Product store environment")]
public sealed class ProductSecretRoutingTests
{
    private const string Name = "identity--status-query--inventory--test";
    private const string Padded = "  " + Name + "\t";

    private static AzureKeyVaultSecretStore CreateSut(SecretClient platform, SecretClient products) =>
        new(platform, "health", products);

    [Fact]
    public async Task AzureReadsAndMetadataUseTheSameNormalizedNameAndProductVault()
    {
        var platform = Substitute.For<SecretClient>();
        var products = Substitute.For<SecretClient>();
        var value = Response.FromValue(new KeyVaultSecret(Name, "product-value"), Substitute.For<Response>());
        var metadata = new SecretProperties(Name) { Enabled = true };
        var page = Page<SecretProperties>.FromValues([metadata], null, Substitute.For<Response>());
        products.GetSecretAsync(Name, null, Arg.Any<CancellationToken>()).Returns(value);
        products.GetPropertiesOfSecretVersionsAsync(Name, Arg.Any<CancellationToken>())
            .Returns(AsyncPageable<SecretProperties>.FromPages([page]));
        var store = CreateSut(platform, products);
        Assert.Equal("product-value", (await store.GetSecretAsync(Padded, default)).Value);
        Assert.True(await store.SecretExistsAsync(Padded, default));
        Assert.Empty(platform.ReceivedCalls());
    }

    [Fact]
    public async Task LocalReadsAndMetadataCannotFallBackToAPlatformEntryByPaddingTheName()
    {
        const string setting = "IDENTITY_PRODUCT_STORE";
        var prior = Environment.GetEnvironmentVariable(setting);
        var directory = Directory.CreateTempSubdirectory();
        try
        {
            Environment.SetEnvironmentVariable(setting, directory.FullName);
            var path = Path.Combine(directory.FullName, "platform.json");
            await File.WriteAllTextAsync(path, JsonSerializer.Serialize(new Dictionary<string, string> { [Name] = "platform-value" }));
            var store = new LocalFileSecretStore(Options.Create(new SecretStoreOptions { LocalStorePath = path }));
            Assert.False(await store.SecretExistsAsync(Padded, default));
            Assert.Equal(Errors.KeyCustody.KeyNotFoundCode, (await store.GetSecretAsync(Padded, default)).FirstError.Code);
            await File.WriteAllTextAsync(Path.Combine(directory.FullName, Name), "product-value");
            Assert.True(await store.SecretExistsAsync(Padded, default));
            Assert.Equal("product-value", (await store.GetSecretAsync(Padded, default)).Value);
        }
        finally
        {
            Environment.SetEnvironmentVariable(setting, prior);
            directory.Delete(true);
        }
    }
}
