namespace Innovayse.Hostpanel.Plugins.GoogleSignIn.Infrastructure.Configuration;

/// <summary>
/// Where Google's OpenID Connect provider lives and the limits of a call to it. Only <see cref="Published"/> is used
/// outside tests; the token endpoint and the key set address are read from the discovery document.
/// </summary>
public sealed class GoogleEndpoints
{
    /// <summary>How long one call may take.</summary>
    public static readonly TimeSpan Timeout = TimeSpan.FromSeconds(15);

    /// <summary>The largest answer read, in bytes.</summary>
    public const int MaxAnswerBytes = 64 * 1024;

    /// <summary>Initializes a new instance of the <see cref="GoogleEndpoints"/> class.</summary>
    /// <param name="authorization">The authorization endpoint the browser is sent to.</param>
    /// <param name="discovery">The OpenID Connect discovery document.</param>
    public GoogleEndpoints(Uri authorization, Uri discovery)
    {
        ArgumentNullException.ThrowIfNull(authorization);
        ArgumentNullException.ThrowIfNull(discovery);
        Authorization = authorization;
        Discovery = discovery;
    }

    /// <summary>Gets Google's published endpoints, as the discovery document names them.</summary>
    public static GoogleEndpoints Published { get; } = new(
        new Uri("https://accounts.google.com/o/oauth2/v2/auth"),
        new Uri("https://accounts.google.com/.well-known/openid-configuration"));

    /// <summary>Gets the authorization endpoint.</summary>
    public Uri Authorization { get; }

    /// <summary>Gets the discovery document address.</summary>
    public Uri Discovery { get; }
}
