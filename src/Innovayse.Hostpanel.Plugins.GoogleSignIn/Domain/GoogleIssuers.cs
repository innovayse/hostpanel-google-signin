namespace Innovayse.Hostpanel.Plugins.GoogleSignIn.Domain;

/// <summary>The issuer values Google's documentation lists for its id_tokens.</summary>
public static class GoogleIssuers
{
    /// <summary>The issuer with the scheme, the one the discovery document names.</summary>
    public const string Https = "https://accounts.google.com";

    /// <summary>The issuer without the scheme, which Google's documentation says an id_token may also carry.</summary>
    public const string Bare = "accounts.google.com";

    /// <summary>Tells whether a value is one of Google's issuers, compared exactly.</summary>
    /// <param name="issuer">The <c>iss</c> claim.</param>
    /// <returns><see langword="true"/> for <see cref="Https"/> or <see cref="Bare"/>.</returns>
    public static bool IsGoogle(string? issuer)
    {
        return string.Equals(issuer, Https, StringComparison.Ordinal) || string.Equals(issuer, Bare, StringComparison.Ordinal);
    }
}
