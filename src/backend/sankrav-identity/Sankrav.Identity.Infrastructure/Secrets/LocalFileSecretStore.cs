using System.Text.Json;
using ErrorOr;
using Microsoft.Extensions.Options;
using Sankrav.Identity.Application.Common.Interfaces;
using Sankrav.Identity.Domain.Common.Errors;

namespace Sankrav.Identity.Infrastructure.Secrets;

public sealed class LocalFileSecretStore(IOptions<SecretStoreOptions> options) : ISecretStore
{
    private static readonly JsonSerializerOptions SerializerOptions = new()
    {
        WriteIndented = true,
    };

    private readonly Lock _gate = new();
    private readonly string _filePath = ResolvePath(options);

    public Task<ErrorOr<string>> GetSecretAsync(string secretName, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        if (string.IsNullOrWhiteSpace(secretName))
        {
            return Task.FromResult<ErrorOr<string>>(Errors.KeyCustody.KeyIdRequired);
        }
        secretName = secretName.Trim();

        lock (_gate)
        {
            Dictionary<string, string> data;
            try
            {
                if (ProductPath(secretName) is string path)
                {
                    return File.Exists(path)
                        ? Task.FromResult<ErrorOr<string>>(File.ReadAllText(path))
                        : Task.FromResult<ErrorOr<string>>(Errors.KeyCustody.KeyNotFound);
                }
                data = ReadDictionary();
            }
            catch (Exception ex) when (ex is IOException or JsonException or UnauthorizedAccessException)
            {
                return Task.FromResult<ErrorOr<string>>(Errors.Platform.SecretStoreUnavailable);
            }

            if (data.TryGetValue(secretName, out var value) && !string.IsNullOrEmpty(value))
            {
                return Task.FromResult<ErrorOr<string>>(value);
            }

            return Task.FromResult<ErrorOr<string>>(Errors.KeyCustody.KeyNotFound);
        }
    }

    public Task<ErrorOr<Success>> SetSecretAsync(
        string secretName,
        string value,
        CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        if (string.IsNullOrWhiteSpace(secretName))
        {
            return Task.FromResult<ErrorOr<Success>>(Errors.KeyCustody.KeyIdRequired);
        }

        if (string.IsNullOrEmpty(value))
        {
            return Task.FromResult<ErrorOr<Success>>(Errors.KeyCustody.KeyMaterialInvalid);
        }

        lock (_gate)
        {
            var data = ReadDictionary();
            data[secretName.Trim()] = value;
            WriteDictionary(data);
        }

        return Task.FromResult<ErrorOr<Success>>(Result.Success);
    }

    public Task<bool> SecretExistsAsync(string secretName, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        if (string.IsNullOrWhiteSpace(secretName))
        {
            return Task.FromResult(false);
        }
        secretName = secretName.Trim();

        lock (_gate)
        {
            try
            {
                if (ProductPath(secretName) is string path)
                {
                    return Task.FromResult(File.Exists(path));
                }
                var data = ReadDictionary();
                return Task.FromResult(
                    data.TryGetValue(secretName, out var value)
                    && !string.IsNullOrEmpty(value));
            }
            catch (IOException)
            {
                return Task.FromResult(false);
            }
            catch (JsonException)
            {
                return Task.FromResult(false);
            }
        }
    }

    public Task<bool> IsHealthyAsync(CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        lock (_gate)
        {
            try
            {
                var directory = Path.GetDirectoryName(_filePath);
                if (!string.IsNullOrEmpty(directory) && !Directory.Exists(directory))
                {
                    return Task.FromResult(false);
                }

                if (!File.Exists(_filePath))
                {
                    return Task.FromResult(false);
                }

                _ = ReadDictionary();
                return Task.FromResult(true);
            }
            catch (IOException)
            {
                return Task.FromResult(false);
            }
            catch (JsonException)
            {
                return Task.FromResult(false);
            }
        }
    }

    private static string? ProductPath(string name) =>
        Environment.GetEnvironmentVariable("IDENTITY_PRODUCT_STORE") is { Length: > 0 } root
        && name.Split("--", 3) is ["identity",
            "code-redemption" or "event-delivery" or "status-query" or "product-signal" or "product-invitation", var scope]
        && scope.Length is > 0 and <= 90 && scope.All(c => char.IsAsciiLetterOrDigit(c) || c == '-')
            ? Path.Combine(root, name)
            : null;

    private Dictionary<string, string> ReadDictionary()
    {
        if (!File.Exists(_filePath))
        {
            return [with(StringComparer.Ordinal)];
        }

        var json = File.ReadAllText(_filePath);
        if (string.IsNullOrWhiteSpace(json))
        {
            return [with(StringComparer.Ordinal)];
        }

        var parsed = JsonSerializer.Deserialize<Dictionary<string, string>>(json, SerializerOptions);
        return parsed is null
            ? [with(StringComparer.Ordinal)]
            : new Dictionary<string, string>(parsed, StringComparer.Ordinal);
    }

    private void WriteDictionary(Dictionary<string, string> data)
    {
        var directory = Path.GetDirectoryName(_filePath);
        if (!string.IsNullOrEmpty(directory))
        {
            Directory.CreateDirectory(directory);
        }

        var tempPath = $"{_filePath}.{Guid.NewGuid():N}.tmp";
        var json = JsonSerializer.Serialize(data, SerializerOptions);
        var settings = new FileStreamOptions { Mode = FileMode.CreateNew, Access = FileAccess.Write, Share = FileShare.None };
        if (!OperatingSystem.IsWindows())
        {
            settings.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
        }

        try
        {
            using (var writer = new StreamWriter(tempPath, settings))
            {
                writer.Write(json);
            }

            File.Move(tempPath, _filePath, overwrite: true);
        }
        finally
        {
            File.Delete(tempPath);
        }
    }

    private static string ResolvePath(IOptions<SecretStoreOptions> options)
    {
        ArgumentNullException.ThrowIfNull(options);
        var configured = options.Value.LocalStorePath;
        return string.IsNullOrWhiteSpace(configured)
            ? Path.GetFullPath(".local-secrets/secrets.json")
            : Path.GetFullPath(configured);
    }
}
