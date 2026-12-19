using System.Buffers.Binary;
using System.Diagnostics.CodeAnalysis;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;

namespace Sankrav.Identity.Application.Portal;

public readonly record struct TotpParameters(int Digits = 6, int StepSeconds = 30, int DriftSteps = 1);

public static class TotpAlgorithm
{
    private const string Base32Alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    private const string RecoveryAlphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";

    public static string GenerateSecretBase32(int byteLength = 20)
    {
        Span<byte> bytes = stackalloc byte[byteLength];
        RandomNumberGenerator.Fill(bytes);
        var encoded = Base32Encode(bytes);
        CryptographicOperations.ZeroMemory(bytes);
        return encoded;
    }

    public static string FormatKeyForDisplay(string base32Key)
    {
        var clean = NormalizeBase32(base32Key);
        var sb = new StringBuilder(clean.Length + (clean.Length / 4));
        for (var i = 0; i < clean.Length; i++)
        {
            if (i > 0 && i % 4 == 0)
            {
                sb.Append(' ');
            }

            sb.Append(clean[i]);
        }

        return sb.ToString();
    }

    public static string BuildOtpAuthUri(string issuer, string accountLabel, string base32Secret, int digits = 6, int period = 30)
    {
        var safeIssuer = Uri.EscapeDataString(string.IsNullOrWhiteSpace(issuer) ? "Sankrav Account" : issuer.Trim());
        var safeLabel = Uri.EscapeDataString(string.IsNullOrWhiteSpace(accountLabel) ? "account" : accountLabel.Trim());
        var secret = NormalizeBase32(base32Secret);
        return string.Create(
            CultureInfo.InvariantCulture,
            $"otpauth://totp/{safeIssuer}:{safeLabel}?secret={secret}&issuer={safeIssuer}&digits={digits}&period={period}&algorithm=SHA1");
    }

    [SuppressMessage(
        "Security",
        "CA5350:Do Not Use Weak Cryptographic Algorithms",
        Justification = "RFC 6238 standard TOTP mandates HMAC-SHA1 for authenticator app interoperability.")]
    public static string ComputeCode(ReadOnlySpan<byte> secretKey, long timeStep, int digits = 6)
    {
        Span<byte> counter = stackalloc byte[8];
        BinaryPrimitives.WriteInt64BigEndian(counter, timeStep);
        Span<byte> hash = stackalloc byte[20];
        HMACSHA1.HashData(secretKey, counter, hash);
        var offset = hash[^1] & 0x0F;
        var binary = ((hash[offset] & 0x7F) << 24)
            | ((hash[offset + 1] & 0xFF) << 16)
            | ((hash[offset + 2] & 0xFF) << 8)
            | (hash[offset + 3] & 0xFF);
        var modulus = digits == 6 ? 1_000_000 : (int)Math.Pow(10, digits);
        var value = binary % modulus;
        return value.ToString(CultureInfo.InvariantCulture).PadLeft(digits, '0');
    }

    public static bool TryVerifyCode(
        string base32Secret,
        string? candidateCode,
        DateTimeOffset nowUtc,
        long? lastUsedStep,
        out long matchedStep,
        TotpParameters parameters = default)
    {
        var digits = parameters.Digits > 0 ? parameters.Digits : 6;
        var stepSeconds = parameters.StepSeconds > 0 ? parameters.StepSeconds : 30;
        var driftSteps = parameters.DriftSteps > 0 ? parameters.DriftSteps : 1;
        matchedStep = 0;
        var clean = NormalizeNumericCode(candidateCode);
        if (clean.Length != digits)
        {
            return false;
        }

        if (!TryBase32Decode(base32Secret, out var keyBytes))
        {
            return false;
        }

        try
        {
            var currentStep = nowUtc.ToUnixTimeSeconds() / Math.Max(1, stepSeconds);
            var candidateBytes = Encoding.ASCII.GetBytes(clean);
            for (var delta = -driftSteps; delta <= driftSteps; delta++)
            {
                var step = currentStep + delta;
                if (step < 0 || (lastUsedStep.HasValue && step <= lastUsedStep.Value))
                {
                    continue;
                }

                var expected = Encoding.ASCII.GetBytes(ComputeCode(keyBytes, step, digits));
                if (CryptographicOperations.FixedTimeEquals(candidateBytes, expected))
                {
                    matchedStep = step;
                    return true;
                }
            }

            return false;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(keyBytes);
        }
    }

    public static string[] GenerateRecoveryCodes(int count = 10)
    {
        var codes = new string[count];
        Span<char> chars = stackalloc char[11];
        for (var i = 0; i < count; i++)
        {
            for (var j = 0; j < 11; j++)
            {
                chars[j] = j == 5 ? '-' : RecoveryAlphabet[RandomNumberGenerator.GetInt32(RecoveryAlphabet.Length)];
            }

            codes[i] = new string(chars);
        }

        return codes;
    }

    public static string NormalizeRecoveryCode(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw))
        {
            return string.Empty;
        }

        Span<char> buf = raw.Length <= 64 ? stackalloc char[raw.Length] : new char[raw.Length];
        var len = 0;
        foreach (var ch in raw)
        {
            if (char.IsAsciiLetterOrDigit(ch))
            {
                buf[len++] = char.ToUpperInvariant(ch);
            }
        }

        return new string(buf[..len]);
    }

    public static string Base32Encode(ReadOnlySpan<byte> data)
    {
        if (data.IsEmpty)
        {
            return string.Empty;
        }

        var outputLen = ((data.Length * 8) + 4) / 5;
        var chars = new char[outputLen];
        var bitBuffer = 0;
        var bitsInBuffer = 0;
        var outIndex = 0;
        foreach (var b in data)
        {
            bitBuffer = (bitBuffer << 8) | b;
            bitsInBuffer += 8;
            while (bitsInBuffer >= 5)
            {
                bitsInBuffer -= 5;
                chars[outIndex++] = Base32Alphabet[(bitBuffer >> bitsInBuffer) & 0x1F];
            }
        }

        if (bitsInBuffer > 0)
        {
            chars[outIndex++] = Base32Alphabet[(bitBuffer << (5 - bitsInBuffer)) & 0x1F];
        }

        return new string(chars, 0, outIndex);
    }

    public static bool TryBase32Decode(string? input, out byte[] bytes)
    {
        bytes = [];
        var clean = NormalizeBase32(input);
        if (clean.Length == 0)
        {
            return false;
        }

        var result = new byte[(clean.Length * 5) / 8];
        var buffer = 0;
        var bits = 0;
        var idx = 0;
        foreach (var ch in clean)
        {
            var val = Base32Alphabet.IndexOf(ch, StringComparison.Ordinal);
            if (val < 0)
            {
                return false;
            }

            buffer = (buffer << 5) | val;
            bits += 5;
            if (bits >= 8)
            {
                bits -= 8;
                result[idx++] = (byte)((buffer >> bits) & 0xFF);
            }
        }

        bytes = result;
        return idx > 0;
    }

    private static string NormalizeBase32(string? input)
    {
        if (string.IsNullOrWhiteSpace(input))
        {
            return string.Empty;
        }

        var sb = new StringBuilder(input.Length);
        foreach (var ch in input)
        {
            if (ch is ' ' or '-' or '=')
            {
                continue;
            }

            sb.Append(char.ToUpperInvariant(ch));
        }

        return sb.ToString();
    }

    private static string NormalizeNumericCode(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw))
        {
            return string.Empty;
        }

        Span<char> buf = raw.Length <= 32 ? stackalloc char[raw.Length] : new char[raw.Length];
        var len = 0;
        foreach (var ch in raw)
        {
            if (char.IsAsciiDigit(ch))
            {
                buf[len++] = ch;
            }
            else if (ch is not (' ' or '-'))
            {
                return string.Empty;
            }
        }

        return new string(buf[..len]);
    }
}
