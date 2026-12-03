using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace Innovayse.Hostpanel.Plugins.GoogleSignIn.Tests.Support;

/// <summary>
/// Stands in for Google's signing service: a fresh RSA key made for the test run, its public half as a JWKS, and
/// id_tokens signed with it.
/// </summary>
internal sealed class TestTokenIssuer : IDisposable
{
    /// <summary>The private key tokens are signed with.</summary>
    private readonly RSA _rsa = RSA.Create(2048);

    /// <summary>Initializes a new instance of the <see cref="TestTokenIssuer"/> class.</summary>
    /// <param name="keyId">The key id the JWKS publishes and the tokens name.</param>
    public TestTokenIssuer(string keyId = "test-key-1")
    {
        KeyId = keyId;
    }

    /// <summary>Gets the key id.</summary>
    public string KeyId { get; }

    /// <summary>Encodes bytes as base64url without padding.</summary>
    /// <param name="bytes">The bytes.</param>
    /// <returns>The text.</returns>
    public static string Encode(byte[] bytes)
    {
        return Convert.ToBase64String(bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_');
    }

    /// <summary>Builds the JWKS that publishes this issuer's public key, shaped like Google's.</summary>
    /// <returns>The JSON body.</returns>
    public string Jwks()
    {
        var parameters = _rsa.ExportParameters(includePrivateParameters: false);
        var key = new Dictionary<string, string>
        {
            ["kty"] = "RSA",
            ["alg"] = "RS256",
            ["use"] = "sig",
            ["kid"] = KeyId,
            ["n"] = Encode(parameters.Modulus!),
            ["e"] = Encode(parameters.Exponent!),
        };
        return JsonSerializer.Serialize(new Dictionary<string, object> { ["keys"] = new[] { key } });
    }

    /// <summary>Signs claims into a compact id_token.</summary>
    /// <param name="claims">The payload claims.</param>
    /// <param name="keyId">The <c>kid</c> to name; this issuer's key id when <see langword="null"/>.</param>
    /// <param name="algorithm">The <c>alg</c> header.</param>
    /// <returns>The token.</returns>
    public string Sign(IDictionary<string, object?> claims, string? keyId = null, string algorithm = "RS256")
    {
        var header = Encode(JsonSerializer.SerializeToUtf8Bytes(new Dictionary<string, string>
        {
            ["alg"] = algorithm,
            ["kid"] = keyId ?? KeyId,
            ["typ"] = "JWT",
        }));
        var payload = Encode(JsonSerializer.SerializeToUtf8Bytes(claims));
        var input = Encoding.ASCII.GetBytes(header + "." + payload);
        var signature = _rsa.SignData(input, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        return header + "." + payload + "." + Encode(signature);
    }

    /// <summary>Builds an unsigned token (<c>alg</c> <c>none</c>) with an empty signature part.</summary>
    /// <param name="claims">The payload claims.</param>
    /// <returns>The token.</returns>
    public string Unsigned(IDictionary<string, object?> claims)
    {
        var header = Encode(JsonSerializer.SerializeToUtf8Bytes(new Dictionary<string, string> { ["alg"] = "none", ["kid"] = KeyId }));
        var payload = Encode(JsonSerializer.SerializeToUtf8Bytes(claims));
        return header + "." + payload + ".";
    }

    /// <inheritdoc/>
    public void Dispose()
    {
        _rsa.Dispose();
    }
}
