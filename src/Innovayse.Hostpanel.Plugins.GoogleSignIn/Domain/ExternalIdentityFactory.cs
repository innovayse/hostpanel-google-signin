using Hostpanel.Sdk.Plugins.SignIn;

namespace Innovayse.Hostpanel.Plugins.GoogleSignIn.Domain;

/// <summary>Turns the claims of a verified id_token into the identity the host links by subject.</summary>
public static class ExternalIdentityFactory
{
    /// <summary>Builds the identity from verified claims.</summary>
    /// <param name="claims">Claims that passed <see cref="IdTokenValidator"/>, so the subject is present and short enough.</param>
    /// <returns>
    /// The identity. The email is kept only when the host can store it, and is marked verified only when Google set
    /// <c>email_verified</c>; the host matches an existing client by email only then.
    /// </returns>
    public static ExternalIdentity Create(IdTokenClaims claims)
    {
        ArgumentNullException.ThrowIfNull(claims);

        var email = string.IsNullOrWhiteSpace(claims.Email) || claims.Email.Length > SignInLimits.MaxEmailLength
            ? null
            : claims.Email;
        return new ExternalIdentity(
            claims.Subject ?? string.Empty,
            email,
            email is not null && claims.EmailVerified,
            Blank(claims.GivenName),
            Blank(claims.FamilyName));
    }

    /// <summary>Turns a blank name into <see langword="null"/>.</summary>
    /// <param name="name">The name claim.</param>
    /// <returns>The trimmed name, or <see langword="null"/> when blank.</returns>
    private static string? Blank(string? name)
    {
        return string.IsNullOrWhiteSpace(name) ? null : name.Trim();
    }
}
