using System.Security.Cryptography;
using System.Text;
using System.Xml.Linq;
using Microsoft.AspNetCore.DataProtection.XmlEncryption;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Sankrav.Identity.Application.Common.Interfaces;
using Sankrav.Identity.Application.Features.Health;

namespace Sankrav.Identity.Infrastructure.Secrets;

public sealed class KeyRingHealthProbe(
    ISecretStore secretStore,
    IOptionsMonitor<SecretStoreOptions> secretOptions,
    TimeProvider clock,
    ReadinessCache? readiness = null) : IKeyRingHealthProbe
{
    private static readonly TimeSpan PositiveCacheTtl = TimeSpan.FromSeconds(60);
    private readonly Lock _cacheGate = new();
    private string? _cachedKeyId;
    private DateTimeOffset _cachedHealthyUntilUtc = DateTimeOffset.MinValue;
    private volatile bool _isHealthy;
    private volatile bool _hasDecryptionFailure;

    public bool IsHealthy => _isHealthy && !_hasDecryptionFailure;
    public bool HasDecryptionFailure => _hasDecryptionFailure;

    public void MarkHealthy() => _isHealthy = true;

    public void MarkUnhealthy() => _isHealthy = false;

    public void RecordDecryptionFailure()
    {
        _hasDecryptionFailure = true;
        _isHealthy = false;
        readiness?.Invalidate();
    }

    public void ResetFailures() => _hasDecryptionFailure = false;

    public async Task<bool> CheckRuntimeHealthAsync(CancellationToken cancellationToken)
    {
        if (!IsHealthy)
        {
            return false;
        }

        var keyId = secretOptions.CurrentValue.ActiveDataProtectionKeyId?.Trim();
        if (string.IsNullOrEmpty(keyId))
        {
            return false;
        }

        var now = clock.GetUtcNow();
        lock (_cacheGate)
        {
            if (_cachedKeyId == keyId && _cachedHealthyUntilUtc > now)
            {
                return true;
            }
        }

        // Metadata-only existence check; never latch _isHealthy=false on a transient Key Vault error
        // so replicas recover automatically once the transient outage or throttle clears.
        var exists = await secretStore.SecretExistsAsync(
            $"{SecretStoreXmlEncryptor.MasterKeyPrefix}{keyId}",
            cancellationToken);
        if (exists)
        {
            lock (_cacheGate)
            {
                _cachedKeyId = keyId;
                _cachedHealthyUntilUtc = now.Add(PositiveCacheTtl);
            }
        }

        return exists;
    }
}

public sealed class KeyMaterialHealthProbe(ReadinessCache? readiness = null) : IKeyMaterialHealthProbe
{
    private volatile bool _isHealthy;

    public bool IsHealthy => _isHealthy;

    public void MarkHealthy()
    {
        if (!_isHealthy)
        {
            _isHealthy = true;
            readiness?.Invalidate();
        }
    }

    public void MarkUnhealthy()
    {
        if (_isHealthy)
        {
            _isHealthy = false;
            readiness?.Invalidate();
        }
    }
}

/// <summary>
/// Encrypts Data Protection key-ring XML using AES-256-GCM with a versioned, keyId-tagged envelope.
/// Rotating <see cref="SecretStoreOptions.ActiveDataProtectionKeyId"/> wraps new keys under the new keyId
/// while older envelopes decrypt seamlessly by reading their recorded keyId.
/// </summary>
public sealed class SecretStoreXmlEncryptor(
    ISecretStore secretStore,
    IOptionsMonitor<SecretStoreOptions> options) : IXmlEncryptor
{
    public const string MasterKeyPrefix = "identity--dp-master-key--";
    private const int NonceBytes = 12;
    private const int TagBytes = 16;

    public EncryptedXmlInfo Encrypt(XElement plaintextElement)
    {
        ArgumentNullException.ThrowIfNull(plaintextElement);
        var keyId = options.CurrentValue.ActiveDataProtectionKeyId;
        if (string.IsNullOrWhiteSpace(keyId))
        {
            throw new CryptographicException("ActiveDataProtectionKeyId is not configured.");
        }

        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        var keyBytes = LoadMasterKeyBytesAsync(secretStore, keyId.Trim(), timeout.Token).GetAwaiter().GetResult();
        var plaintext = Encoding.UTF8.GetBytes(plaintextElement.ToString(SaveOptions.DisableFormatting));
        var nonce = RandomNumberGenerator.GetBytes(NonceBytes);
        var ciphertext = new byte[plaintext.Length];
        var tag = new byte[TagBytes];
        var aad = Encoding.UTF8.GetBytes($"v1:{keyId.Trim()}");

        try
        {
            using var aes = new AesGcm(keyBytes, TagBytes);
            aes.Encrypt(nonce, plaintext, ciphertext, tag, aad);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(keyBytes);
            CryptographicOperations.ZeroMemory(plaintext);
        }

        var envelope = new XElement(
            "encryptedSecret",
            new XAttribute("version", "1"),
            new XAttribute("keyId", keyId.Trim()),
            new XElement("nonce", Convert.ToBase64String(nonce)),
            new XElement("tag", Convert.ToBase64String(tag)),
            new XElement("ciphertext", Convert.ToBase64String(ciphertext)));

        return new EncryptedXmlInfo(envelope, typeof(SecretStoreXmlDecryptor));
    }

    public static async Task<byte[]> LoadMasterKeyBytesAsync(ISecretStore store, string keyId, CancellationToken token)
    {
        ArgumentNullException.ThrowIfNull(store);
        var secretName = $"{MasterKeyPrefix}{keyId}";
        var result = await store.GetSecretAsync(secretName, token).ConfigureAwait(false);
        if (result.IsError)
        {
            throw new CryptographicException($"Data protection master key '{keyId}' is unavailable.");
        }

        var keyBytes = Convert.FromBase64String(result.Value);
        if (keyBytes.Length != 32)
        {
            CryptographicOperations.ZeroMemory(keyBytes);
            throw new CryptographicException("Data protection master key must be exactly 32 bytes.");
        }

        return keyBytes;
    }
}

public sealed class SecretStoreXmlDecryptor(IServiceProvider services) : IXmlDecryptor
{
    private const int TagBytes = 16;

    public XElement Decrypt(XElement encryptedElement)
    {
        // IXmlDecryptor is synchronous. The hosted refresh uses the cancellable async path directly.
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        return DecryptAsync(encryptedElement, timeout.Token).GetAwaiter().GetResult();
    }

    public async Task<XElement> DecryptAsync(XElement encryptedElement, CancellationToken token)
    {
        ArgumentNullException.ThrowIfNull(encryptedElement);
        using var keys = new MasterKeys(services.GetRequiredService<ISecretStore>());
        return await DecryptAsync(encryptedElement, keys, token).ConfigureAwait(false);
    }

    public async Task VerifyKeyRingAsync(IEnumerable<XElement> encryptedKeys, CancellationToken token)
    {
        ArgumentNullException.ThrowIfNull(encryptedKeys);
        using var keys = new MasterKeys(services.GetRequiredService<ISecretStore>());
        foreach (var encrypted in encryptedKeys)
        {
            _ = await DecryptAsync(encrypted, keys, token).ConfigureAwait(false);
        }

        // The active key may not protect a persisted entry yet, especially just after rotation.
        var id = services.GetRequiredService<IOptionsMonitor<SecretStoreOptions>>().CurrentValue.ActiveDataProtectionKeyId;
        if (string.IsNullOrWhiteSpace(id))
        {
            throw new CryptographicException("Active data protection key ID is required.");
        }

        _ = await keys.GetAsync(id.Trim(), token).ConfigureAwait(false);
    }

    private async Task<XElement> DecryptAsync(XElement encryptedElement, MasterKeys keys, CancellationToken token)
    {
        var healthProbe = services.GetRequiredService<KeyRingHealthProbe>();

        try
        {
            var keyId = encryptedElement.Attribute("keyId")?.Value;
            if (string.IsNullOrWhiteSpace(keyId))
            {
                throw new CryptographicException("Missing keyId attribute on protected key element.");
            }

            var nonceValue = encryptedElement.Element("nonce")?.Value
                ?? throw new CryptographicException("Missing nonce in protected key element.");
            var tagValue = encryptedElement.Element("tag")?.Value
                ?? throw new CryptographicException("Missing authentication tag in protected key element.");
            var ciphertextValue = encryptedElement.Element("ciphertext")?.Value
                ?? throw new CryptographicException("Missing ciphertext in protected key element.");

            var nonce = Convert.FromBase64String(nonceValue);
            var tag = Convert.FromBase64String(tagValue);
            var ciphertext = Convert.FromBase64String(ciphertextValue);
            var plaintext = new byte[ciphertext.Length];
            var aad = Encoding.UTF8.GetBytes($"v1:{keyId.Trim()}");

            var keyBytes = await keys.GetAsync(keyId.Trim(), token).ConfigureAwait(false);
            try
            {
                using var aes = new AesGcm(keyBytes, TagBytes);
                aes.Decrypt(nonce, ciphertext, tag, plaintext, aad);
                return XElement.Parse(Encoding.UTF8.GetString(plaintext));
            }
            finally
            {
                CryptographicOperations.ZeroMemory(plaintext);
            }
        }
        catch (CryptographicException)
        {
            healthProbe.RecordDecryptionFailure();
            throw;
        }
        catch (FormatException)
        {
            healthProbe.RecordDecryptionFailure();
            throw;
        }
    }

    // Each verification owns its buffers, including when a registry notification overlaps the periodic refresh.
    private sealed class MasterKeys(ISecretStore store) : IDisposable
    {
        private readonly Dictionary<string, byte[]> _loaded = [];

        public async ValueTask<byte[]> GetAsync(string id, CancellationToken token)
        {
            token.ThrowIfCancellationRequested();
            if (!_loaded.TryGetValue(id, out var bytes))
            {
                bytes = await SecretStoreXmlEncryptor.LoadMasterKeyBytesAsync(store, id, token).ConfigureAwait(false);
                _loaded.Add(id, bytes);
            }

            return bytes;
        }

        public void Dispose()
        {
            foreach (var bytes in _loaded.Values)
            {
                CryptographicOperations.ZeroMemory(bytes);
            }

            _loaded.Clear();
        }
    }
}
