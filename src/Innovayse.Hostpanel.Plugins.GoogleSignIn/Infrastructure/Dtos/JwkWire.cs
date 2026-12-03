using System.Text.Json.Serialization;

namespace Innovayse.Hostpanel.Plugins.GoogleSignIn.Infrastructure.Dtos;

/// <summary>One JSON Web Key of the published key set (RFC 7517).</summary>
/// <param name="KeyType">The <c>kty</c>; only <c>RSA</c> is used.</param>
/// <param name="KeyId">The <c>kid</c>.</param>
/// <param name="Use">The <c>use</c>; a key for anything but <c>sig</c> is skipped.</param>
/// <param name="Algorithm">The <c>alg</c>; a key for anything but <c>RS256</c> is skipped.</param>
/// <param name="Modulus">The <c>n</c>, base64url.</param>
/// <param name="Exponent">The <c>e</c>, base64url.</param>
internal sealed record JwkWire(
    [property: JsonPropertyName("kty")] string? KeyType,
    [property: JsonPropertyName("kid")] string? KeyId,
    [property: JsonPropertyName("use")] string? Use,
    [property: JsonPropertyName("alg")] string? Algorithm,
    [property: JsonPropertyName("n")] string? Modulus,
    [property: JsonPropertyName("e")] string? Exponent);
