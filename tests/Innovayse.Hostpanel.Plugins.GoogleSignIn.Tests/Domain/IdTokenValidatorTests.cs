using System.Security.Cryptography;
using Innovayse.Hostpanel.Plugins.GoogleSignIn.Domain;
using Innovayse.Hostpanel.Plugins.GoogleSignIn.Domain.Enums;
using Innovayse.Hostpanel.Plugins.GoogleSignIn.Tests.Support;

namespace Innovayse.Hostpanel.Plugins.GoogleSignIn.Tests.Domain;

/// <summary>Each id_token rule on its own, with a key generated for the test.</summary>
public sealed class IdTokenValidatorTests : IDisposable
{
    /// <summary>The issuer that signs the tokens.</summary>
    private readonly TestTokenIssuer _issuer = new();

    /// <summary>The time the tokens are checked at: a minute after they were issued.</summary>
    private static readonly DateTimeOffset Now = DateTimeOffset.FromUnixTimeSeconds(GoogleSamples.IssuedAt + 60);

    /// <summary>Reads the issuer's public key the way the plugin reads a JWKS entry.</summary>
    /// <returns>The key.</returns>
    private SigningKey Key()
    {
        using var document = System.Text.Json.JsonDocument.Parse(_issuer.Jwks());
        var jwk = document.RootElement.GetProperty("keys")[0];
        Assert.True(Base64Url.TryDecode(jwk.GetProperty("n").GetString(), out var n));
        Assert.True(Base64Url.TryDecode(jwk.GetProperty("e").GetString(), out var e));
        return new SigningKey(_issuer.KeyId, n, e);
    }

    /// <summary>Checks a token built from the sample claims with one change.</summary>
    /// <param name="change">Changes the claims.</param>
    /// <param name="hostedDomain">The required Workspace domain, or <see langword="null"/>.</param>
    /// <returns>The verdict.</returns>
    private IdTokenVerdict Check(Action<Dictionary<string, object?>> change, string? hostedDomain = null)
    {
        var claims = GoogleSamples.Claims();
        change(claims);
        Assert.True(JsonWebToken.TryParse(_issuer.Sign(claims), out var token));
        return IdTokenValidator.Validate(token!, Key(), new IdTokenExpectations(GoogleSamples.ClientId, GoogleSamples.Nonce, hostedDomain, Now, IdTokenExpectations.DefaultSkew));
    }

    /// <summary>The sample token passes.</summary>
    [Fact]
    public void Validate_SampleToken_IsAccepted()
    {
        var verdict = Check(_ => { });

        Assert.Null(verdict.Rejection);
        Assert.Equal(GoogleSamples.Subject, verdict.Claims!.Subject);
    }

    /// <summary>Every broken claim is refused with its own reason.</summary>
    /// <param name="claim">The claim.</param>
    /// <param name="value">The new value, or <see langword="null"/> to remove the claim.</param>
    /// <param name="expected">The reason expected.</param>
    [Theory]
    [InlineData("iss", "https://evil.example", IdTokenRejection.WrongIssuer)]
    [InlineData("aud", "other-client", IdTokenRejection.WrongAudience)]
    [InlineData("azp", "other-client", IdTokenRejection.WrongAudience)]
    [InlineData("nonce", "other", IdTokenRejection.WrongNonce)]
    [InlineData("nonce", null, IdTokenRejection.WrongNonce)]
    [InlineData("sub", "", IdTokenRejection.BadSubject)]
    [InlineData("sub", null, IdTokenRejection.BadSubject)]
    [InlineData("exp", null, IdTokenRejection.Expired)]
    [InlineData("iat", null, IdTokenRejection.IssuedInFuture)]
    public void Validate_BrokenClaim_IsRefused(string claim, string? value, IdTokenRejection expected)
    {
        var verdict = Check(c =>
        {
            if (value is null)
            {
                c.Remove(claim);
            }
            else
            {
                c[claim] = value;
            }
        });

        Assert.Equal(expected, verdict.Rejection);
        Assert.Null(verdict.Claims);
    }

    /// <summary>An audience array holding the client passes only when <c>azp</c> is the client.</summary>
    [Fact]
    public void Validate_SeveralAudiences_RequireTheAuthorizedParty()
    {
        Assert.Null(Check(c => c["aud"] = new[] { GoogleSamples.ClientId, "other" }).Rejection);
        Assert.Equal(
            IdTokenRejection.WrongAudience,
            Check(c =>
            {
                c["aud"] = new[] { GoogleSamples.ClientId, "other" };
                c.Remove("azp");
            }).Rejection);
    }

    /// <summary>The expiry is allowed the clock skew and no more.</summary>
    [Fact]
    public void Validate_Expiry_AllowsTheSkewOnly()
    {
        Assert.Null(Check(c => c["exp"] = GoogleSamples.IssuedAt + 60 - 60).Rejection);
        Assert.Equal(IdTokenRejection.Expired, Check(c => c["exp"] = GoogleSamples.IssuedAt + 60 - 121).Rejection);
    }

    /// <summary>A required Workspace domain is compared without case and must be present.</summary>
    [Fact]
    public void Validate_HostedDomain_IsChecked()
    {
        Assert.Null(Check(_ => { }, hostedDomain: "EXAMPLE.com").Rejection);
        Assert.Equal(IdTokenRejection.WrongHostedDomain, Check(c => c.Remove("hd"), hostedDomain: "example.com").Rejection);
    }

    /// <summary>A token whose payload was changed after signing fails the signature check.</summary>
    [Fact]
    public void Validate_TamperedPayload_IsBadSignature()
    {
        var parts = _issuer.Sign(GoogleSamples.Claims()).Split('.');
        var claims = GoogleSamples.Claims();
        claims["sub"] = "someone-else";
        var forged = _issuer.Sign(claims).Split('.')[1];
        Assert.True(JsonWebToken.TryParse(parts[0] + "." + forged + "." + parts[2], out var token));

        var verdict = IdTokenValidator.Validate(token!, Key(), new IdTokenExpectations(GoogleSamples.ClientId, GoogleSamples.Nonce, null, Now, IdTokenExpectations.DefaultSkew));

        Assert.Equal(IdTokenRejection.BadSignature, verdict.Rejection);
    }

    /// <summary>Any algorithm but RS256, <c>none</c> and HMAC included, is refused before the signature is checked.</summary>
    /// <param name="algorithm">The <c>alg</c> header.</param>
    [Theory]
    [InlineData("none")]
    [InlineData("HS256")]
    [InlineData("RS512")]
    [InlineData("rs256")]
    public void Validate_OtherAlgorithm_IsRefused(string algorithm)
    {
        Assert.True(JsonWebToken.TryParse(_issuer.Sign(GoogleSamples.Claims(), algorithm: algorithm), out var token));

        Assert.False(IdTokenValidator.HasAllowedAlgorithm(token!));
        var verdict = IdTokenValidator.Validate(token!, Key(), new IdTokenExpectations(GoogleSamples.ClientId, GoogleSamples.Nonce, null, Now, IdTokenExpectations.DefaultSkew));
        Assert.Equal(IdTokenRejection.UnsupportedAlgorithm, verdict.Rejection);
    }

    /// <summary>A key shorter than 2048 bits is never trusted.</summary>
    [Fact]
    public void SigningKey_ShortModulus_IsNotStrongEnough()
    {
        using var weak = RSA.Create(1024);
        var parameters = weak.ExportParameters(false);

        Assert.False(new SigningKey("weak", parameters.Modulus!, parameters.Exponent!).IsStrongEnough);
    }

    /// <summary>Text that is not a compact JWS does not parse.</summary>
    /// <param name="text">The text.</param>
    [Theory]
    [InlineData("")]
    [InlineData("a.b")]
    [InlineData("a.b.c.d")]
    [InlineData("eyJhbGciOiJSUzI1NiJ9.e30.")]
    public void TryParse_NotACompactJws_Fails(string text)
    {
        Assert.False(JsonWebToken.TryParse(text, out _));
    }

    /// <inheritdoc/>
    public void Dispose()
    {
        _issuer.Dispose();
    }
}
