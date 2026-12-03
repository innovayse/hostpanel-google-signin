using Innovayse.Hostpanel.Plugins.GoogleSignIn.Domain;
using Innovayse.Hostpanel.Plugins.GoogleSignIn.Tests.Support;

namespace Innovayse.Hostpanel.Plugins.GoogleSignIn.Tests.Domain;

/// <summary>Turning verified claims into the identity the host stores.</summary>
public sealed class ExternalIdentityFactoryTests
{
    /// <summary>Builds claims with the given email values.</summary>
    /// <param name="email">The email claim.</param>
    /// <param name="verified">The email_verified claim.</param>
    /// <returns>The claims.</returns>
    private static IdTokenClaims Claims(string? email, bool verified)
    {
        return new IdTokenClaims(
            "https://accounts.google.com", [GoogleSamples.ClientId], null, GoogleSamples.Subject, null, null, null, null, email, verified, "  ", "Smith");
    }

    /// <summary>An email the host cannot store is dropped, and an absent email is never marked verified.</summary>
    [Fact]
    public void Create_UnstorableOrMissingEmail_IsDroppedAndUnverified()
    {
        var tooLong = new string('a', 250) + "@example.com";

        var longIdentity = ExternalIdentityFactory.Create(Claims(tooLong, verified: true));
        var missing = ExternalIdentityFactory.Create(Claims(null, verified: true));

        Assert.Null(longIdentity.Email);
        Assert.False(longIdentity.EmailVerified);
        Assert.Null(missing.Email);
        Assert.False(missing.EmailVerified);
    }

    /// <summary>A blank name becomes null and the subject is kept as is.</summary>
    [Fact]
    public void Create_BlankName_IsNull()
    {
        var identity = ExternalIdentityFactory.Create(Claims(GoogleSamples.Email, verified: true));

        Assert.Null(identity.GivenName);
        Assert.Equal("Smith", identity.FamilyName);
        Assert.Equal(GoogleSamples.Subject, identity.Subject);
        Assert.True(identity.EmailVerified);
    }
}
