using System.Text.Json.Serialization;

namespace Innovayse.Hostpanel.Plugins.GoogleSignIn.Infrastructure.Dtos;

/// <summary>The member of a successful token endpoint answer the plugin reads; the access token is ignored.</summary>
/// <param name="IdToken">The <c>id_token</c>.</param>
internal sealed record TokenWire([property: JsonPropertyName("id_token")] string? IdToken);
