namespace Innovayse.Hostpanel.Plugins.GoogleSignIn.Tests.Support;

/// <summary>
/// Synthetic values and reply bodies shaped like the samples in Google's OpenID Connect documentation and discovery
/// document. No value is a real client, secret, token or person.
/// </summary>
internal static class GoogleSamples
{
    /// <summary>The client id, in the documentation's sample form.</summary>
    public const string ClientId = "1234987819200.apps.googleusercontent.com";

    /// <summary>A synthetic client secret that must never appear in a log, a message or a result.</summary>
    public const string ClientSecret = "GOCSPX-test-secret-never-logged-0001";

    /// <summary>The subject of the documentation's sample id_token.</summary>
    public const string Subject = "10769150350006150715113082367";

    /// <summary>The email of the documentation's sample id_token.</summary>
    public const string Email = "jsmith@example.com";

    /// <summary>The Workspace domain of the documentation's sample id_token.</summary>
    public const string HostedDomain = "example.com";

    /// <summary>The nonce the host generated for the attempt.</summary>
    public const string Nonce = "0394852-3190485-2490358";

    /// <summary>The state the host generated for the attempt.</summary>
    public const string State = "security_token=138r5719ru3e1&url=https://panel.example.com/client";

    /// <summary>A synthetic authorization code that must never appear in a log, a message or a result.</summary>
    public const string Code = "4/P7q7W91a-oMsCeLvIaQm6bTrgtp7-test-code";

    /// <summary>A synthetic PKCE verifier.</summary>
    public const string CodeVerifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";

    /// <summary>The PKCE S256 challenge of <see cref="CodeVerifier"/> (RFC 7636, appendix B).</summary>
    public const string CodeChallenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

    /// <summary>The issue time of the sample tokens, as a Unix time in seconds (the documentation's sample value).</summary>
    public const long IssuedAt = 1353601026;

    /// <summary>The path of the discovery document.</summary>
    public const string DiscoveryPath = "/.well-known/openid-configuration";

    /// <summary>The path of the token endpoint the discovery document names.</summary>
    public const string TokenPath = "/token";

    /// <summary>The path of the key set the discovery document names.</summary>
    public const string JwksPath = "/oauth2/v3/certs";

    /// <summary>The host's callback address for the plugin.</summary>
    public static readonly Uri RedirectUri = new("https://panel.example.com/api/portal/auth/external/google/callback");

    /// <summary>The discovery document, trimmed to the members Google publishes that matter here.</summary>
    public const string Discovery = """
        {
          "issuer": "https://accounts.google.com",
          "authorization_endpoint": "https://accounts.google.com/o/oauth2/v2/auth",
          "device_authorization_endpoint": "https://oauth2.googleapis.com/device/code",
          "token_endpoint": "https://oauth2.googleapis.com/token",
          "userinfo_endpoint": "https://openidconnect.googleapis.com/v1/userinfo",
          "revocation_endpoint": "https://oauth2.googleapis.com/revoke",
          "jwks_uri": "https://www.googleapis.com/oauth2/v3/certs",
          "response_types_supported": ["code", "token", "id_token", "code token", "code id_token", "token id_token", "code token id_token", "none"],
          "response_modes_supported": ["query", "fragment", "form_post"],
          "subject_types_supported": ["public"],
          "id_token_signing_alg_values_supported": ["RS256"],
          "scopes_supported": ["openid", "email", "profile"],
          "token_endpoint_auth_methods_supported": ["client_secret_post", "client_secret_basic"],
          "claims_supported": ["aud", "email", "email_verified", "exp", "family_name", "given_name", "iat", "iss", "name", "picture", "sub"],
          "code_challenge_methods_supported": ["plain", "S256"],
          "grant_types_supported": ["authorization_code", "refresh_token", "urn:ietf:params:oauth:grant-type:device_code", "urn:ietf:params:oauth:grant-type:jwt-bearer"]
        }
        """;

    /// <summary>The error answer of a code that was already used or has expired (RFC 6749, section 5.2).</summary>
    public const string InvalidGrant = """{ "error": "invalid_grant", "error_description": "Bad Request" }""";

    /// <summary>The error answer of a wrong client secret (RFC 6749, section 5.2).</summary>
    public const string InvalidClient = """{ "error": "invalid_client", "error_description": "Unauthorized" }""";

    /// <summary>Builds the success answer of the token endpoint, with the fields Google's documentation lists.</summary>
    /// <param name="idToken">The id_token to answer.</param>
    /// <returns>The JSON body.</returns>
    public static string TokenAnswer(string idToken)
    {
        return "{ \"access_token\": \"ya29.test-access-token\", \"expires_in\": 3599, \"id_token\": \"" + idToken
            + "\", \"scope\": \"openid https://www.googleapis.com/auth/userinfo.email https://www.googleapis.com/auth/userinfo.profile\", \"token_type\": \"Bearer\" }";
    }

    /// <summary>Builds the payload of the documentation's sample id_token, which callers change per test.</summary>
    /// <returns>The claims, by name.</returns>
    public static Dictionary<string, object?> Claims()
    {
        return new Dictionary<string, object?>
        {
            ["iss"] = "https://accounts.google.com",
            ["azp"] = ClientId,
            ["aud"] = ClientId,
            ["sub"] = Subject,
            ["at_hash"] = "HK6E_P6Dh8Y93mRNtsDB1Q",
            ["hd"] = HostedDomain,
            ["email"] = Email,
            ["email_verified"] = "true",
            ["given_name"] = "Jane",
            ["family_name"] = "Smith",
            ["iat"] = IssuedAt,
            ["exp"] = IssuedAt + 3600,
            ["nonce"] = Nonce,
        };
    }
}
