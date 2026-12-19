using System.Security.Cryptography;
using System.Text;
using Sankrav.Identity.Application.Common.Interfaces;

namespace Sankrav.Identity.Infrastructure.Accounts;

public sealed class AccountSecrets(ISecretStore store)
{
    private readonly Key _delivery = new(store, "account-delivery-v1");
    private readonly Key _proof = new(store, "account-proof-v1");
    private readonly Key _mfa = new(store, "account-mfa-v1");

    // One bounded read per key even when multiple synchronous account operations start together.
    private sealed class Key(ISecretStore source, string name)
    {
        private Lazy<Task<byte[]>> _read = new(() => ReadAsync(source, name));

        public byte[] Value
        {
            get
            {
                var current = Volatile.Read(ref _read);
                try
                {
                    return current.Value.GetAwaiter().GetResult();
                }
                catch
                {
                    Interlocked.CompareExchange(ref _read, new Lazy<Task<byte[]>>(() => ReadAsync(source, name)), current);
                    throw;
                }
            }
        }
    }

    private static async Task<byte[]> ReadAsync(ISecretStore store, string name)
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        var key = await store.GetSecretAsync(name, timeout.Token).WaitAsync(timeout.Token).ConfigureAwait(false);
        if (key.IsError)
        {
            throw new InvalidOperationException("Account key unavailable.");
        }

        var bytes = Convert.FromBase64String(key.Value);
        if (bytes.Length != 32)
        {
            CryptographicOperations.ZeroMemory(bytes);
            throw new InvalidOperationException("Invalid account key.");
        }

        return bytes;
    }

    public byte[] Digest(string scope, string value) =>
        HMACSHA256.HashData(_proof.Value, Encoding.UTF8.GetBytes($"{scope}:{value}"));

    public byte[] Seal(string recipient, string body)
    {
        var clear = Encoding.UTF8.GetBytes($"{recipient}\n{body}");
        var data = new byte[28 + clear.Length];
        RandomNumberGenerator.Fill(data.AsSpan(0, 12));
        using var cipher = new AesGcm(_delivery.Value, 16);
        cipher.Encrypt(data.AsSpan(0, 12), clear, data.AsSpan(28), data.AsSpan(12, 16));
        CryptographicOperations.ZeroMemory(clear);
        return data;
    }

    public (string Recipient, string Body) Open(byte[] data)
    {
        ArgumentNullException.ThrowIfNull(data);
        if (data.Length < 29)
        {
            throw new CryptographicException();
        }

        var clear = new byte[data.Length - 28];
        using var cipher = new AesGcm(_delivery.Value, 16);
        cipher.Decrypt(data.AsSpan(0, 12), data.AsSpan(28), data.AsSpan(12, 16), clear);
        var parts = Encoding.UTF8.GetString(clear).Split('\n', 2);
        CryptographicOperations.ZeroMemory(clear);
        return parts.Length == 2 ? (parts[0], parts[1]) : throw new CryptographicException();
    }

    public byte[] ProtectFactorSecret(string base32Secret)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(base32Secret);
        var clear = Encoding.UTF8.GetBytes(base32Secret.Trim());
        var data = new byte[28 + clear.Length];
        RandomNumberGenerator.Fill(data.AsSpan(0, 12));
        using var cipher = new AesGcm(_mfa.Value, 16);
        cipher.Encrypt(data.AsSpan(0, 12), clear, data.AsSpan(28), data.AsSpan(12, 16));
        CryptographicOperations.ZeroMemory(clear);
        return data;
    }

    public string UnprotectFactorSecret(byte[] data)
    {
        ArgumentNullException.ThrowIfNull(data);
        if (data.Length < 29)
        {
            throw new CryptographicException();
        }

        var clear = new byte[data.Length - 28];
        using var cipher = new AesGcm(_mfa.Value, 16);
        cipher.Decrypt(data.AsSpan(0, 12), data.AsSpan(28), data.AsSpan(12, 16), clear);
        var secret = Encoding.UTF8.GetString(clear);
        CryptographicOperations.ZeroMemory(clear);
        return secret;
    }
}
