using Hostpanel.Sdk.Plugins.SignIn;
using Innovayse.Hostpanel.Plugins.GoogleSignIn.Domain;
using Innovayse.Hostpanel.Plugins.GoogleSignIn.Domain.Exceptions;

namespace Innovayse.Hostpanel.Plugins.GoogleSignIn.Application.Interfaces;

/// <summary>The calls the plugin makes to Google's OpenID Connect provider.</summary>
public interface IGoogleOidcApi
{
    /// <summary>Exchanges an authorization code at the token endpoint, with the client secret and the PKCE verifier.</summary>
    /// <param name="context">The callback: the code, the verifier and the redirect address.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <returns>The id_token text, not yet verified.</returns>
    /// <exception cref="GoogleApiException">Google could not be reached or refused the code or the client.</exception>
    Task<string> ExchangeCodeAsync(SignInCallbackContext context, CancellationToken ct);

    /// <summary>Gives Google's published signing keys, from the cache when they are fresh.</summary>
    /// <param name="refresh">
    /// True to read them again because a token named a key the cache does not hold; the cache still refuses to read
    /// more often than its minimum interval, so a flood of unknown key ids cannot flood Google.
    /// </param>
    /// <param name="ct">Cancellation token.</param>
    /// <returns>The keys.</returns>
    /// <exception cref="GoogleApiException">The keys could not be read.</exception>
    Task<SigningKeySet> GetSigningKeysAsync(bool refresh, CancellationToken ct);
}
