namespace Innovayse.Hostpanel.Plugins.GoogleSignIn.Domain.Enums;

/// <summary>Why an id_token was refused. Logged by name; values are explicit and only ever appended.</summary>
public enum IdTokenRejection
{
    /// <summary>The token is not a compact JWS, or its claims are not a JSON object of the expected types.</summary>
    Malformed = 1,

    /// <summary>The <c>alg</c> header is not <c>RS256</c> (for example <c>none</c> or an HMAC algorithm).</summary>
    UnsupportedAlgorithm = 2,

    /// <summary>No published key has the token's <c>kid</c>, even after reading the keys again.</summary>
    UnknownKey = 3,

    /// <summary>The signature does not verify with the named key.</summary>
    BadSignature = 4,

    /// <summary>The <c>iss</c> claim is not one of Google's issuers.</summary>
    WrongIssuer = 5,

    /// <summary>The <c>aud</c> claim does not hold the client id, or <c>azp</c> names another client.</summary>
    WrongAudience = 6,

    /// <summary>The <c>exp</c> claim has passed, beyond the allowed clock skew.</summary>
    Expired = 7,

    /// <summary>The <c>iat</c> claim lies in the future, beyond the allowed clock skew.</summary>
    IssuedInFuture = 8,

    /// <summary>The <c>nonce</c> claim is missing or differs from the attempt's nonce.</summary>
    WrongNonce = 9,

    /// <summary>A Workspace domain is required and the <c>hd</c> claim is missing or differs.</summary>
    WrongHostedDomain = 10,

    /// <summary>The <c>sub</c> claim is missing, empty or longer than the host stores.</summary>
    BadSubject = 11,
}
