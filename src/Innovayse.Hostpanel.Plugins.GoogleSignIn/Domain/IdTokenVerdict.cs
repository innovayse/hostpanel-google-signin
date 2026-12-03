using Innovayse.Hostpanel.Plugins.GoogleSignIn.Domain.Enums;

namespace Innovayse.Hostpanel.Plugins.GoogleSignIn.Domain;

/// <summary>The outcome of checking an id_token: its claims, or why it was refused.</summary>
public sealed class IdTokenVerdict
{
    /// <summary>Initializes a new instance of the <see cref="IdTokenVerdict"/> class.</summary>
    /// <param name="claims">The verified claims, or <see langword="null"/> when refused.</param>
    /// <param name="rejection">Why it was refused, or <see langword="null"/> when accepted.</param>
    private IdTokenVerdict(IdTokenClaims? claims, IdTokenRejection? rejection)
    {
        Claims = claims;
        Rejection = rejection;
    }

    /// <summary>Gets the verified claims; set exactly when <see cref="Rejection"/> is <see langword="null"/>.</summary>
    public IdTokenClaims? Claims { get; }

    /// <summary>Gets why the token was refused; set exactly when <see cref="Claims"/> is <see langword="null"/>.</summary>
    public IdTokenRejection? Rejection { get; }

    /// <summary>An accepted token.</summary>
    /// <param name="claims">The verified claims.</param>
    /// <returns>The verdict.</returns>
    public static IdTokenVerdict Accepted(IdTokenClaims claims)
    {
        ArgumentNullException.ThrowIfNull(claims);
        return new IdTokenVerdict(claims, null);
    }

    /// <summary>A refused token.</summary>
    /// <param name="rejection">Why it was refused.</param>
    /// <returns>The verdict.</returns>
    public static IdTokenVerdict Rejected(IdTokenRejection rejection)
    {
        return new IdTokenVerdict(null, rejection);
    }
}
