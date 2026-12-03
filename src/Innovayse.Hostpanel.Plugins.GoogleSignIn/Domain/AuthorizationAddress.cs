using System.Text;
using Hostpanel.Sdk.Plugins.SignIn;

namespace Innovayse.Hostpanel.Plugins.GoogleSignIn.Domain;

/// <summary>
/// Builds Google's authentication request: the authorization code flow with PKCE S256, the scopes
/// <c>openid email profile</c>, the host's state and nonce, and the optional login hint and Workspace domain hint.
/// </summary>
public static class AuthorizationAddress
{
    /// <summary>The scopes asked for: the id_token, the email and the name.</summary>
    public const string Scope = "openid email profile";

    /// <summary>The response type of the authorization code flow.</summary>
    public const string ResponseType = "code";

    /// <summary>Builds the address the browser is sent to.</summary>
    /// <param name="authorizationEndpoint">Google's authorization endpoint, an absolute https address without a query.</param>
    /// <param name="clientId">The OAuth client id.</param>
    /// <param name="context">The values the host generated for the attempt.</param>
    /// <param name="hostedDomain">The Workspace domain to hint, or <see langword="null"/>.</param>
    /// <returns>The authorization address with every parameter in its query.</returns>
    public static Uri Build(Uri authorizationEndpoint, string clientId, SignInChallengeContext context, string? hostedDomain)
    {
        ArgumentNullException.ThrowIfNull(authorizationEndpoint);
        ArgumentException.ThrowIfNullOrEmpty(clientId);
        ArgumentNullException.ThrowIfNull(context);

        var parameters = new List<KeyValuePair<string, string>>
        {
            new("client_id", clientId),
            new("response_type", ResponseType),
            new("scope", Scope),
            new("redirect_uri", context.RedirectUri.AbsoluteUri),
            new("state", context.State),
            new("nonce", context.Nonce),
            new("code_challenge", context.CodeChallenge),
            new("code_challenge_method", SignInChallengeContext.CodeChallengeMethod),
        };
        if (!string.IsNullOrWhiteSpace(context.LoginHint))
        {
            parameters.Add(new("login_hint", context.LoginHint));
        }

        if (hostedDomain is not null)
        {
            // Only a hint to Google's account chooser; the hd claim is what the validator trusts.
            parameters.Add(new("hd", hostedDomain));
        }

        var query = new StringBuilder();
        foreach (var (name, value) in parameters)
        {
            if (query.Length > 0)
            {
                query.Append('&');
            }

            query.Append(Uri.EscapeDataString(name)).Append('=').Append(Uri.EscapeDataString(value));
        }

        return new UriBuilder(authorizationEndpoint) { Query = query.ToString() }.Uri;
    }
}
