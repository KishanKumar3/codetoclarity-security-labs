using System.IO.Hashing;
using System.Security.Cryptography;
using System.Text;

namespace CodeToClarity.Security;

public sealed class CodeToClarityApiKeyGenerator
{
    private const string Base62Chars = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
    private const int SecretEntropyBytes = 32;

    public GeneratedApiKeyResult CreateKey(string environmentPrefix = "cc_live_")
    {
        byte[] randomBytes = RandomNumberGenerator.GetBytes(SecretEntropyBytes);
        string secretPayload = EncodeBase62(randomBytes);

        string unchecksummedKey = $"{environmentPrefix}{secretPayload}";
        byte[] keyBytes = Encoding.UTF8.GetBytes(unchecksummedKey);
        byte[] crc32Bytes = Crc32.Hash(keyBytes);
        string checksum = EncodeBase62(crc32Bytes);

        string completeApiKey = $"{unchecksummedKey}_{checksum}";
        string keyHashHex = ComputeSha256Hash(completeApiKey);
        string keyPrefix = completeApiKey[..Math.Min(12, completeApiKey.Length)];

        return new GeneratedApiKeyResult(
            PlaintextKey: completeApiKey,
            KeyHash: keyHashHex,
            KeyPrefix: keyPrefix);
    }

    public bool ValidateKeyFormat(string apiKey, string expectedPrefix = "cc_live_")
    {
        if (string.IsNullOrWhiteSpace(apiKey))
        {
            return false;
        }

        if (!apiKey.StartsWith(expectedPrefix, StringComparison.Ordinal))
        {
            return false;
        }

        int lastUnderscoreIndex = apiKey.LastIndexOf('_');
        if (lastUnderscoreIndex <= expectedPrefix.Length)
        {
            return false;
        }

        string unchecksummedPart = apiKey[..lastUnderscoreIndex];
        string providedChecksum = apiKey[(lastUnderscoreIndex + 1)..];

        byte[] payloadBytes = Encoding.UTF8.GetBytes(unchecksummedPart);
        byte[] computedCrcBytes = Crc32.Hash(payloadBytes);
        string expectedChecksum = EncodeBase62(computedCrcBytes);

        return string.Equals(providedChecksum, expectedChecksum, StringComparison.Ordinal);
    }

    public static string ComputeSha256Hash(string rawKey)
    {
        byte[] inputBytes = Encoding.UTF8.GetBytes(rawKey);
        byte[] hashBytes = SHA256.HashData(inputBytes);
        return Convert.ToHexStringLower(hashBytes);
    }

    private static string EncodeBase62(ReadOnlySpan<byte> data)
    {
        var result = new StringBuilder(data.Length);
        foreach (byte b in data)
        {
            result.Append(Base62Chars[b % 62]);
        }
        return result.ToString();
    }
}

public sealed record GeneratedApiKeyResult(
    string PlaintextKey,
    string KeyHash,
    string KeyPrefix);
