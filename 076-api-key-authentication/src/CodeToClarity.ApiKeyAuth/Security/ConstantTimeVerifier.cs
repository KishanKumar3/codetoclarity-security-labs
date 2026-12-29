using System.Security.Cryptography;
using System.Text;

namespace CodeToClarity.Security;

public static class ConstantTimeVerifier
{
    public static bool FixedTimeHashEquals(string candidateHashHex, string storedHashHex)
    {
        if (candidateHashHex.Length != storedHashHex.Length)
        {
            return false;
        }

        byte[] candidateBytes = Encoding.UTF8.GetBytes(candidateHashHex);
        byte[] storedBytes = Encoding.UTF8.GetBytes(storedHashHex);

        return CryptographicOperations.FixedTimeEquals(candidateBytes, storedBytes);
    }
}
