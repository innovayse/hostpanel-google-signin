using System.Security.Cryptography;
using System.Text;
using Hostpanel.Sdk.Plugins.SignIn;
using Innovayse.Hostpanel.Plugins.GoogleSignIn.Domain.Enums;

namespace Innovayse.Hostpanel.Plugins.GoogleSignIn.Domain;

/// <summary>
/// Checks a Google id_token the way Google's OpenID Connect documentation and OpenID Connect Core 1.0 (section 3.1.3.7)
/// require: an <c>RS256</c> signature by a published key, a Google issuer, the client id as the audience, a time window
/// with a small skew, the attempt's nonce and, when the operator set one, the Workspace domain.
/// </summary>
public static class IdTokenValidator
{
    /// <summary>The only signature algorithm accepted; Google's discovery document lists it alone.</summary>
    public const string Rs256 = "RS256";

    /// <summary>Tells whether the header's algorithm may be checked at all.</summary>
    /// <param name="token">The parsed token.</param>
    /// <returns><see langword="true"/> for <c>RS256</c> exactly; <c>none</c>, HMAC and every other value are refused.</returns>
    public static bool HasAllowedAlgorithm(JsonWebToken token)
    {
        ArgumentNullException.ThrowIfNull(token);
        return string.Equals(token.Algorithm, Rs256, StringComparison.Ordinal);
    }

    /// <summary>Checks a token against the key its header names and the expectations of the attempt.</summary>
    /// <param name="token">The parsed token.</param>
    /// <param name="key">The published key whose id the token's <c>kid</c> names.</param>
    /// <param name="expected">What the token must match.</param>
    /// <returns>The claims, or why the token was refused.</returns>
    public static IdTokenVerdict Validate(JsonWebToken token, SigningKey key, IdTokenExpectations expected)
    {
        ArgumentNullException.ThrowIfNull(token);
        ArgumentNullException.ThrowIfNull(key);
        ArgumentNullException.ThrowIfNull(expected);

        if (!HasAllowedAlgorithm(token))
        {
            return IdTokenVerdict.Rejected(IdTokenRejection.UnsupportedAlgorithm);
        }

        // The signature first: no claim of an unsigned or forged token is looked at.
        if (!string.Equals(token.KeyId, key.KeyId, StringComparison.Ordinal) || !key.VerifyRs256(token.SigningInput, token.Signature))
        {
            return IdTokenVerdict.Rejected(IdTokenRejection.BadSignature);
        }

        if (!IdTokenClaims.TryRead(token.Payload, out var read) || read is null)
        {
            return IdTokenVerdict.Rejected(IdTokenRejection.Malformed);
        }

        var rejection = CheckClaims(read, expected);
        return rejection is { } reason ? IdTokenVerdict.Rejected(reason) : IdTokenVerdict.Accepted(read);
    }

    /// <summary>Checks the claims of a token whose signature verified.</summary>
    /// <param name="claims">The claims.</param>
    /// <param name="expected">What they must match.</param>
    /// <returns>Why they are refused, or <see langword="null"/> when they pass.</returns>
    private static IdTokenRejection? CheckClaims(IdTokenClaims claims, IdTokenExpectations expected)
    {
        if (!GoogleIssuers.IsGoogle(claims.Issuer))
        {
            return IdTokenRejection.WrongIssuer;
        }

        if (!claims.Audiences.Contains(expected.ClientId, StringComparer.Ordinal))
        {
            return IdTokenRejection.WrongAudience;
        }

        // OpenID Connect Core 3.1.3.7: with several audiences, or with an azp at all, azp must be this client.
        if ((claims.Audiences.Count > 1 || claims.AuthorizedParty is not null)
            && !string.Equals(claims.AuthorizedParty, expected.ClientId, StringComparison.Ordinal))
        {
            return IdTokenRejection.WrongAudience;
        }

        if (claims.ExpiresAt is not { } expiresAt || expiresAt + expected.Skew <= expected.Now)
        {
            return IdTokenRejection.Expired;
        }

        if (claims.IssuedAt is not { } issuedAt || issuedAt - expected.Skew > expected.Now)
        {
            return IdTokenRejection.IssuedInFuture;
        }

        if (!SameSecret(claims.Nonce, expected.Nonce))
        {
            return IdTokenRejection.WrongNonce;
        }

        if (expected.HostedDomain is { } domain
            && !string.Equals(claims.HostedDomain, domain, StringComparison.OrdinalIgnoreCase))
        {
            return IdTokenRejection.WrongHostedDomain;
        }

        if (string.IsNullOrEmpty(claims.Subject) || claims.Subject.Length > SignInLimits.MaxSubjectLength)
        {
            return IdTokenRejection.BadSubject;
        }

        return null;
    }

    /// <summary>Compares a claimed value with the expected secret in constant time.</summary>
    /// <param name="actual">The claimed value, or <see langword="null"/>.</param>
    /// <param name="expected">The expected value.</param>
    /// <returns><see langword="true"/> when both are present and equal.</returns>
    private static bool SameSecret(string? actual, string expected)
    {
        if (actual is null)
        {
            return false;
        }

        return CryptographicOperations.FixedTimeEquals(Encoding.UTF8.GetBytes(actual), Encoding.UTF8.GetBytes(expected));
    }
}
