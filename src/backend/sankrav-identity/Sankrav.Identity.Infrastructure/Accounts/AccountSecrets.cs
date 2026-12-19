using System.Security.Cryptography;
using System.Text;
using Sankrav.Identity.Application.Common.Interfaces;

namespace Sankrav.Identity.Infrastructure.Accounts;

public sealed class AccountSecrets(ISecretStore store)
{
    private readonly Lazy<byte[]> _delivery = new(
        () => Read(store, "account-delivery-v1"), LazyThreadSafetyMode.PublicationOnly);
    private readonly Lazy<byte[]> _proof = new(
        () => Read(store, "account-proof-v1"), LazyThreadSafetyMode.PublicationOnly);

    private static byte[] Read(ISecretStore store, string name)
    {
        var key = store.GetSecretAsync(name, CancellationToken.None).GetAwaiter().GetResult();
        if (key.IsError)
        {
            throw new InvalidOperationException("Account key unavailable.");
        }

        var bytes = Convert.FromBase64String(key.Value);
        return bytes.Length == 32 ? bytes : throw new InvalidOperationException("Invalid account key.");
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
}
