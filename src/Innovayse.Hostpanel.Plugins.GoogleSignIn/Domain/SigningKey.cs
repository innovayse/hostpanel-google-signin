using System.Security.Cryptography;

namespace Innovayse.Hostpanel.Plugins.GoogleSignIn.Domain;

/// <summary>One RSA public key the provider publishes for checking id_token signatures (a JWK with <c>kty</c> RSA).</summary>
public sealed class SigningKey
{
    /// <summary>The smallest modulus accepted, in bits.</summary>
    public const int MinModulusBits = 2048;

    /// <summary>The modulus, big-endian.</summary>
    private readonly byte[] _modulus;

    /// <summary>The public exponent, big-endian.</summary>
    private readonly byte[] _exponent;

    /// <summary>Initializes a new instance of the <see cref="SigningKey"/> class.</summary>
    /// <param name="keyId">The key id (<c>kid</c>) tokens name it by.</param>
    /// <param name="modulus">The modulus (<c>n</c>), big-endian.</param>
    /// <param name="exponent">The public exponent (<c>e</c>), big-endian.</param>
    public SigningKey(string keyId, byte[] modulus, byte[] exponent)
    {
        ArgumentNullException.ThrowIfNull(keyId);
        ArgumentNullException.ThrowIfNull(modulus);
        ArgumentNullException.ThrowIfNull(exponent);
        KeyId = keyId;
        _modulus = modulus;
        _exponent = exponent;
    }

    /// <summary>Gets the key id (<c>kid</c>).</summary>
    public string KeyId { get; }

    /// <summary>Gets a value indicating whether the modulus is long enough to be trusted.</summary>
    public bool IsStrongEnough => ModulusBits(_modulus) >= MinModulusBits && _exponent.Length > 0;

    /// <summary>Checks an RS256 signature (RSASSA-PKCS1-v1_5 with SHA-256).</summary>
    /// <param name="data">The signed bytes.</param>
    /// <param name="signature">The signature.</param>
    /// <returns><see langword="true"/> when the signature is valid for this key.</returns>
    public bool VerifyRs256(byte[] data, byte[] signature)
    {
        if (!IsStrongEnough)
        {
            return false;
        }

        try
        {
            using var rsa = RSA.Create();
            rsa.ImportParameters(new RSAParameters { Modulus = _modulus, Exponent = _exponent });
            return rsa.VerifyData(data, signature, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        }
        catch (CryptographicException)
        {
            return false;
        }
    }

    /// <summary>Counts the significant bits of a big-endian modulus.</summary>
    /// <param name="modulus">The modulus.</param>
    /// <returns>The bit length, leading zero bytes ignored.</returns>
    private static int ModulusBits(byte[] modulus)
    {
        var start = 0;
        while (start < modulus.Length && modulus[start] == 0)
        {
            start++;
        }

        if (start == modulus.Length)
        {
            return 0;
        }

        var leading = modulus[start];
        var bits = 0;
        while (leading != 0)
        {
            bits++;
            leading >>= 1;
        }

        return ((modulus.Length - start - 1) * 8) + bits;
    }
}
