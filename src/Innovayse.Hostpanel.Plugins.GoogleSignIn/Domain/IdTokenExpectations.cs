namespace Innovayse.Hostpanel.Plugins.GoogleSignIn.Domain;

/// <summary>What one id_token must match. A class and not a record, so no generated <c>ToString</c> prints the nonce.</summary>
public sealed class IdTokenExpectations
{
    /// <summary>The clock skew allowed on <c>exp</c> and <c>iat</c>.</summary>
    public static readonly TimeSpan DefaultSkew = TimeSpan.FromMinutes(2);

    /// <summary>Initializes a new instance of the <see cref="IdTokenExpectations"/> class.</summary>
    /// <param name="clientId">The OAuth client id the token must be issued to.</param>
    /// <param name="nonce">The attempt's nonce the token must carry.</param>
    /// <param name="hostedDomain">The Workspace domain the account must belong to, or <see langword="null"/> for any account.</param>
    /// <param name="now">The current time.</param>
    /// <param name="skew">The clock skew allowed on <c>exp</c> and <c>iat</c>.</param>
    public IdTokenExpectations(string clientId, string nonce, string? hostedDomain, DateTimeOffset now, TimeSpan skew)
    {
        ArgumentException.ThrowIfNullOrEmpty(clientId);
        ArgumentException.ThrowIfNullOrEmpty(nonce);
        ClientId = clientId;
        Nonce = nonce;
        HostedDomain = hostedDomain;
        Now = now;
        Skew = skew;
    }

    /// <summary>Gets the OAuth client id the token must be issued to.</summary>
    public string ClientId { get; }

    /// <summary>Gets the attempt's nonce.</summary>
    public string Nonce { get; }

    /// <summary>Gets the required Workspace domain, or <see langword="null"/>.</summary>
    public string? HostedDomain { get; }

    /// <summary>Gets the current time.</summary>
    public DateTimeOffset Now { get; }

    /// <summary>Gets the clock skew allowed on <c>exp</c> and <c>iat</c>.</summary>
    public TimeSpan Skew { get; }
}
