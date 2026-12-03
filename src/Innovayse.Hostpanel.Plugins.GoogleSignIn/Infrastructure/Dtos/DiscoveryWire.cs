using System.Text.Json.Serialization;

namespace Innovayse.Hostpanel.Plugins.GoogleSignIn.Infrastructure.Dtos;

/// <summary>The members of the OpenID Connect discovery document the plugin reads.</summary>
/// <param name="Issuer">The <c>issuer</c>.</param>
/// <param name="TokenEndpoint">The <c>token_endpoint</c>.</param>
/// <param name="JwksUri">The <c>jwks_uri</c>.</param>
internal sealed record DiscoveryWire(
    [property: JsonPropertyName("issuer")] string? Issuer,
    [property: JsonPropertyName("token_endpoint")] string? TokenEndpoint,
    [property: JsonPropertyName("jwks_uri")] string? JwksUri);
