using System.Text.Json.Serialization;

namespace Innovayse.Hostpanel.Plugins.GoogleSignIn.Infrastructure.Dtos;

/// <summary>The published JSON Web Key Set.</summary>
/// <param name="Keys">The <c>keys</c>.</param>
internal sealed record JwksWire([property: JsonPropertyName("keys")] IReadOnlyList<JwkWire>? Keys);
