using System.Text;
using System.Text.Json;

namespace Innovayse.Hostpanel.Plugins.GoogleSignIn.Domain;

/// <summary>
/// A JSON Web Signature in compact form (<c>header.payload.signature</c>), split and decoded but not yet trusted. Only
/// <see cref="IdTokenValidator"/> decides whether its claims may be used. A class and not a record, so no generated
/// <c>ToString</c> can print the token.
/// </summary>
public sealed class JsonWebToken
{
    /// <summary>The number of dot-separated parts of a compact JWS.</summary>
    private const int PartCount = 3;

    /// <summary>The longest token accepted, in characters; an id_token is a few kilobytes.</summary>
    public const int MaxLength = 16 * 1024;

    /// <summary>Initializes a new instance of the <see cref="JsonWebToken"/> class.</summary>
    /// <param name="algorithm">The <c>alg</c> header value.</param>
    /// <param name="keyId">The <c>kid</c> header value, or <see langword="null"/>.</param>
    /// <param name="signingInput">The ASCII bytes of <c>header.payload</c>, the data the signature covers.</param>
    /// <param name="payload">The decoded payload JSON.</param>
    /// <param name="signature">The decoded signature.</param>
    private JsonWebToken(string algorithm, string? keyId, byte[] signingInput, byte[] payload, byte[] signature)
    {
        Algorithm = algorithm;
        KeyId = keyId;
        SigningInput = signingInput;
        Payload = payload;
        Signature = signature;
    }

    /// <summary>Gets the <c>alg</c> header value, as sent.</summary>
    public string Algorithm { get; }

    /// <summary>Gets the <c>kid</c> header value, or <see langword="null"/> when the header has none.</summary>
    public string? KeyId { get; }

    /// <summary>Gets the ASCII bytes of <c>header.payload</c>, the data the signature covers.</summary>
    public byte[] SigningInput { get; }

    /// <summary>Gets the decoded payload, a JSON object of claims.</summary>
    public byte[] Payload { get; }

    /// <summary>Gets the decoded signature bytes.</summary>
    public byte[] Signature { get; }

    /// <summary>Splits and decodes a compact JWS without checking anything it claims.</summary>
    /// <param name="text">The token text.</param>
    /// <param name="token">The token, or <see langword="null"/> when the text is not a compact JWS with a JSON header.</param>
    /// <returns><see langword="true"/> when the text is a well-formed compact JWS.</returns>
    public static bool TryParse(string? text, out JsonWebToken? token)
    {
        token = null;
        if (string.IsNullOrEmpty(text) || text.Length > MaxLength)
        {
            return false;
        }

        var parts = text.Split('.');
        if (parts.Length != PartCount
            || !Base64Url.TryDecode(parts[0], out var header)
            || !Base64Url.TryDecode(parts[1], out var payload)
            || !Base64Url.TryDecode(parts[2], out var signature)
            || signature.Length == 0)
        {
            return false;
        }

        if (!TryReadHeader(header, out var algorithm, out var keyId))
        {
            return false;
        }

        var signingInput = Encoding.ASCII.GetBytes(parts[0] + "." + parts[1]);
        token = new JsonWebToken(algorithm, keyId, signingInput, payload, signature);
        return true;
    }

    /// <summary>Reads <c>alg</c> and <c>kid</c> from the header JSON.</summary>
    /// <param name="header">The decoded header.</param>
    /// <param name="algorithm">The <c>alg</c> value, or empty when missing.</param>
    /// <param name="keyId">The <c>kid</c> value, or <see langword="null"/>.</param>
    /// <returns><see langword="true"/> when the header is a JSON object with a string <c>alg</c>.</returns>
    private static bool TryReadHeader(byte[] header, out string algorithm, out string? keyId)
    {
        algorithm = string.Empty;
        keyId = null;
        try
        {
            using var document = JsonDocument.Parse(header);
            var root = document.RootElement;
            if (root.ValueKind != JsonValueKind.Object
                || !root.TryGetProperty("alg", out var alg)
                || alg.ValueKind != JsonValueKind.String)
            {
                return false;
            }

            algorithm = alg.GetString() ?? string.Empty;
            if (root.TryGetProperty("kid", out var kid) && kid.ValueKind == JsonValueKind.String)
            {
                keyId = kid.GetString();
            }

            return true;
        }
        catch (JsonException)
        {
            return false;
        }
    }
}
