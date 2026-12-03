namespace Innovayse.Hostpanel.Plugins.GoogleSignIn.Infrastructure;

/// <summary>The addresses the discovery document gives, already checked to be absolute https addresses.</summary>
/// <param name="TokenEndpoint">The token endpoint.</param>
/// <param name="JwksUri">The published key set.</param>
internal sealed record ProviderMetadata(Uri TokenEndpoint, Uri JwksUri);
