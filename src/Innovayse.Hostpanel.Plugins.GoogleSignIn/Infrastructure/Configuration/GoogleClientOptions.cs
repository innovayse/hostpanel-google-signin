namespace Innovayse.Hostpanel.Plugins.GoogleSignIn.Infrastructure.Configuration;

/// <summary>
/// The OAuth client the plugin signs in with. A class and not a record, so no generated <c>ToString</c> can ever print
/// the client secret.
/// </summary>
public sealed class GoogleClientOptions
{
    /// <summary>Initializes a new instance of the <see cref="GoogleClientOptions"/> class.</summary>
    /// <param name="clientId">The OAuth client id.</param>
    /// <param name="clientSecret">The OAuth client secret.</param>
    /// <param name="hostedDomain">The required Workspace domain in lower case, or <see langword="null"/> for any account.</param>
    public GoogleClientOptions(string clientId, string clientSecret, string? hostedDomain)
    {
        ClientId = clientId;
        ClientSecret = clientSecret;
        HostedDomain = hostedDomain;
    }

    /// <summary>Gets the OAuth client id.</summary>
    public string ClientId { get; }

    /// <summary>Gets the OAuth client secret. Never logged, thrown or returned.</summary>
    public string ClientSecret { get; }

    /// <summary>Gets the required Workspace domain, or <see langword="null"/>.</summary>
    public string? HostedDomain { get; }
}
