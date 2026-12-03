using System.Text.Json.Serialization;

namespace Innovayse.Hostpanel.Plugins.GoogleSignIn.Infrastructure.Dtos;

/// <summary>An OAuth 2.0 error answer of the token endpoint (RFC 6749, section 5.2); the description is never read.</summary>
/// <param name="Error">The <c>error</c> code, such as <c>invalid_grant</c>.</param>
internal sealed record TokenErrorWire([property: JsonPropertyName("error")] string? Error);
