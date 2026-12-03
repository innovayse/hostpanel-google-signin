using System.Net;
using Hostpanel.Sdk.Plugins.SignIn;
using Innovayse.Hostpanel.Plugins.GoogleSignIn.Tests.Support;

namespace Innovayse.Hostpanel.Plugins.GoogleSignIn.Tests.Application;

/// <summary>Completing a sign-in through the plugin's public surface, against the stub Google server.</summary>
public sealed class GoogleSignInCompleteTests
{
    /// <summary>A first sign-in answers the verified subject, the verified email and the names from the id_token.</summary>
    [Fact]
    public async Task CompleteAsync_FirstSignIn_AnswersTheVerifiedIdentity()
    {
        using var harness = new PluginHarness();
        harness.AnswerToken(GoogleSamples.Claims());

        var result = await harness.CompleteAsync();

        Assert.Null(result.Failure);
        var identity = Assert.IsType<ExternalIdentity>(result.Identity);
        Assert.Equal(GoogleSamples.Subject, identity.Subject);
        Assert.Equal(GoogleSamples.Email, identity.Email);
        Assert.True(identity.EmailVerified);
        Assert.Equal("Jane", identity.GivenName);
        Assert.Equal("Smith", identity.FamilyName);
    }

    /// <summary>
    /// A returning sign-in with the same Google account answers the same subject, even when the email changed, and reuses
    /// the cached discovery document and keys.
    /// </summary>
    [Fact]
    public async Task CompleteAsync_ReturningSignIn_AnswersTheSameSubjectFromTheCache()
    {
        using var harness = new PluginHarness();
        harness.AnswerToken(GoogleSamples.Claims());
        var first = await harness.CompleteAsync();

        var claims = GoogleSamples.Claims();
        claims["email"] = "jane.smith@example.com";
        harness.AnswerToken(claims);
        var second = await harness.CompleteAsync();

        Assert.Equal(GoogleSamples.Subject, first.Identity?.Subject);
        Assert.Equal(GoogleSamples.Subject, second.Identity?.Subject);
        Assert.Equal(1, harness.Server.Count(HttpMethod.Get, GoogleSamples.DiscoveryPath));
        Assert.Equal(1, harness.Server.Count(HttpMethod.Get, GoogleSamples.JwksPath));
        Assert.Equal(2, harness.Server.Count(HttpMethod.Post, GoogleSamples.TokenPath));
    }

    /// <summary>The code is exchanged with the client id, the secret, the PKCE verifier and the redirect address.</summary>
    [Fact]
    public async Task CompleteAsync_ExchangesTheCodeWithTheVerifierAndTheSecret()
    {
        using var harness = new PluginHarness();
        harness.AnswerToken(GoogleSamples.Claims());

        await harness.CompleteAsync();

        var request = Assert.Single(harness.Server.Requests, r => r.Path == GoogleSamples.TokenPath);
        Assert.Equal("oauth2.googleapis.com", request.Host);
        var form = request.Body.Split('&')
            .Select(pair => pair.Split('='))
            .ToDictionary(p => Uri.UnescapeDataString(p[0]), p => Uri.UnescapeDataString(p[1].Replace('+', ' ')));
        Assert.Equal("authorization_code", form["grant_type"]);
        Assert.Equal(GoogleSamples.Code, form["code"]);
        Assert.Equal(GoogleSamples.CodeVerifier, form["code_verifier"]);
        Assert.Equal(GoogleSamples.ClientId, form["client_id"]);
        Assert.Equal(GoogleSamples.ClientSecret, form["client_secret"]);
        Assert.Equal(GoogleSamples.RedirectUri.AbsoluteUri, form["redirect_uri"]);
    }

    /// <summary>An id_token whose nonce differs from the attempt's is refused as an invalid token.</summary>
    [Fact]
    public async Task CompleteAsync_WrongNonce_IsInvalidToken()
    {
        using var harness = new PluginHarness();
        harness.AnswerToken(GoogleSamples.Claims());

        var result = await harness.CompleteAsync(nonce: "another-attempts-nonce");

        Assert.Equal(SignInFailureReason.InvalidToken, result.Failure);
        Assert.Null(result.Identity);
    }

    /// <summary>An id_token without a nonce is refused.</summary>
    [Fact]
    public async Task CompleteAsync_MissingNonce_IsInvalidToken()
    {
        using var harness = new PluginHarness();
        var claims = GoogleSamples.Claims();
        claims.Remove("nonce");
        harness.AnswerToken(claims);

        var result = await harness.CompleteAsync();

        Assert.Equal(SignInFailureReason.InvalidToken, result.Failure);
    }

    /// <summary>An id_token that expired more than the allowed skew ago is refused.</summary>
    [Fact]
    public async Task CompleteAsync_ExpiredToken_IsInvalidToken()
    {
        using var harness = new PluginHarness();
        harness.AnswerToken(GoogleSamples.Claims());
        harness.Time.Advance(TimeSpan.FromHours(1) + TimeSpan.FromMinutes(3));

        var result = await harness.CompleteAsync();

        Assert.Equal(SignInFailureReason.InvalidToken, result.Failure);
    }

    /// <summary>An id_token issued in the future, beyond the allowed skew, is refused.</summary>
    [Fact]
    public async Task CompleteAsync_IssuedInTheFuture_IsInvalidToken()
    {
        using var harness = new PluginHarness();
        var claims = GoogleSamples.Claims();
        claims["iat"] = GoogleSamples.IssuedAt + 600;
        harness.AnswerToken(claims);

        var result = await harness.CompleteAsync();

        Assert.Equal(SignInFailureReason.InvalidToken, result.Failure);
    }

    /// <summary>An id_token signed by another key under the published key id is refused.</summary>
    [Fact]
    public async Task CompleteAsync_BadSignature_IsInvalidToken()
    {
        using var harness = new PluginHarness();
        using var forger = new TestTokenIssuer(harness.Issuer.KeyId);
        harness.Server.Reply(HttpMethod.Post, GoogleSamples.TokenPath, HttpStatusCode.OK, GoogleSamples.TokenAnswer(forger.Sign(GoogleSamples.Claims())));

        var result = await harness.CompleteAsync();

        Assert.Equal(SignInFailureReason.InvalidToken, result.Failure);
    }

    /// <summary>An unsigned id_token (<c>alg</c> <c>none</c>) is refused before any key is read.</summary>
    [Fact]
    public async Task CompleteAsync_AlgorithmNone_IsInvalidTokenWithoutReadingKeys()
    {
        using var harness = new PluginHarness();
        harness.Server.Reply(HttpMethod.Post, GoogleSamples.TokenPath, HttpStatusCode.OK, GoogleSamples.TokenAnswer(harness.Issuer.Unsigned(GoogleSamples.Claims())));

        var result = await harness.CompleteAsync();

        Assert.Equal(SignInFailureReason.InvalidToken, result.Failure);
        Assert.Equal(0, harness.Server.Count(HttpMethod.Get, GoogleSamples.JwksPath));
    }

    /// <summary>
    /// A token naming a key id Google does not publish is refused. The key set is read again for it at most once per
    /// refresh interval, so a stream of unknown key ids cannot flood Google.
    /// </summary>
    [Fact]
    public async Task CompleteAsync_UnknownKeyId_IsInvalidTokenAndKeyReadsAreBounded()
    {
        using var harness = new PluginHarness();
        harness.Server.Reply(HttpMethod.Post, GoogleSamples.TokenPath, HttpStatusCode.OK, GoogleSamples.TokenAnswer(harness.Issuer.Sign(GoogleSamples.Claims(), keyId: "rotated-away")));

        var first = await harness.CompleteAsync();
        harness.Time.Advance(TimeSpan.FromMinutes(2));
        var second = await harness.CompleteAsync();
        var third = await harness.CompleteAsync();

        Assert.Equal(SignInFailureReason.InvalidToken, first.Failure);
        Assert.Equal(SignInFailureReason.InvalidToken, second.Failure);
        Assert.Equal(SignInFailureReason.InvalidToken, third.Failure);
        Assert.Equal(2, harness.Server.Count(HttpMethod.Get, GoogleSamples.JwksPath));
    }

    /// <summary>A key Google rotated in after the cache was filled is found by the one refresh, and the sign-in succeeds.</summary>
    [Fact]
    public async Task CompleteAsync_RotatedKey_IsFoundByTheRefresh()
    {
        using var harness = new PluginHarness();
        harness.AnswerToken(GoogleSamples.Claims());
        await harness.CompleteAsync();

        using var rotated = new TestTokenIssuer("test-key-2");
        harness.Server.Replace(HttpMethod.Get, GoogleSamples.JwksPath, HttpStatusCode.OK, rotated.Jwks());
        harness.Server.Replace(HttpMethod.Post, GoogleSamples.TokenPath, HttpStatusCode.OK, GoogleSamples.TokenAnswer(rotated.Sign(GoogleSamples.Claims())));
        harness.Time.Advance(TimeSpan.FromMinutes(2));

        var result = await harness.CompleteAsync();

        Assert.Equal(GoogleSamples.Subject, result.Identity?.Subject);
    }

    /// <summary>An id_token issued to another client, or by another issuer, is refused.</summary>
    /// <param name="claim">The claim to change.</param>
    /// <param name="value">The wrong value.</param>
    [Theory]
    [InlineData("aud", "999999999999.apps.googleusercontent.com")]
    [InlineData("azp", "999999999999.apps.googleusercontent.com")]
    [InlineData("iss", "https://accounts.example.com")]
    [InlineData("iss", "http://accounts.google.com")]
    public async Task CompleteAsync_WrongAudienceOrIssuer_IsInvalidToken(string claim, string value)
    {
        using var harness = new PluginHarness();
        var claims = GoogleSamples.Claims();
        claims[claim] = value;
        harness.AnswerToken(claims);

        var result = await harness.CompleteAsync();

        Assert.Equal(SignInFailureReason.InvalidToken, result.Failure);
    }

    /// <summary>The issuer without the scheme, which Google's documentation allows, is accepted.</summary>
    [Fact]
    public async Task CompleteAsync_BareIssuer_IsAccepted()
    {
        using var harness = new PluginHarness();
        var claims = GoogleSamples.Claims();
        claims["iss"] = "accounts.google.com";
        harness.AnswerToken(claims);

        var result = await harness.CompleteAsync();

        Assert.NotNull(result.Identity);
    }

    /// <summary>An email Google does not mark verified is answered unverified, so the host never matches a client by it.</summary>
    /// <param name="verified">The <c>email_verified</c> value, or <see langword="null"/> to leave it out.</param>
    [Theory]
    [InlineData("false")]
    [InlineData(null)]
    public async Task CompleteAsync_UnverifiedEmail_IsNotMarkedVerified(string? verified)
    {
        using var harness = new PluginHarness();
        var claims = GoogleSamples.Claims();
        if (verified is null)
        {
            claims.Remove("email_verified");
        }
        else
        {
            claims["email_verified"] = verified;
        }

        harness.AnswerToken(claims);

        var result = await harness.CompleteAsync();

        var identity = Assert.IsType<ExternalIdentity>(result.Identity);
        Assert.False(identity.EmailVerified);
        Assert.Equal(GoogleSamples.Subject, identity.Subject);
    }

    /// <summary>A JSON boolean <c>email_verified</c> is accepted as well as the text form of the documentation's sample.</summary>
    [Fact]
    public async Task CompleteAsync_BooleanEmailVerified_IsVerified()
    {
        using var harness = new PluginHarness();
        var claims = GoogleSamples.Claims();
        claims["email_verified"] = true;
        harness.AnswerToken(claims);

        var result = await harness.CompleteAsync();

        Assert.True(result.Identity?.EmailVerified);
    }

    /// <summary>With a Workspace domain set, an account of another domain or of no domain is refused.</summary>
    /// <param name="domain">The <c>hd</c> claim, or <see langword="null"/> to leave it out.</param>
    [Theory]
    [InlineData("other.example")]
    [InlineData(null)]
    public async Task CompleteAsync_WrongHostedDomain_IsInvalidToken(string? domain)
    {
        using var harness = new PluginHarness(("hosted_domain", GoogleSamples.HostedDomain));
        var claims = GoogleSamples.Claims();
        if (domain is null)
        {
            claims.Remove("hd");
        }
        else
        {
            claims["hd"] = domain;
        }

        harness.AnswerToken(claims);

        var result = await harness.CompleteAsync();

        Assert.Equal(SignInFailureReason.InvalidToken, result.Failure);
    }

    /// <summary>With a Workspace domain set, an account of that domain signs in.</summary>
    [Fact]
    public async Task CompleteAsync_MatchingHostedDomain_IsAccepted()
    {
        using var harness = new PluginHarness(("hosted_domain", "Example.COM"));
        harness.AnswerToken(GoogleSamples.Claims());

        var result = await harness.CompleteAsync();

        Assert.NotNull(result.Identity);
    }

    /// <summary>A code Google refuses as <c>invalid_grant</c> (already used or expired) is an invalid token.</summary>
    [Fact]
    public async Task CompleteAsync_ReusedCode_IsInvalidToken()
    {
        using var harness = new PluginHarness();
        harness.Server.Reply(HttpMethod.Post, GoogleSamples.TokenPath, HttpStatusCode.BadRequest, GoogleSamples.InvalidGrant);

        var result = await harness.CompleteAsync();

        Assert.Equal(SignInFailureReason.InvalidToken, result.Failure);
    }

    /// <summary>A client secret Google refuses (<c>invalid_client</c>) is reported as a configuration problem.</summary>
    [Fact]
    public async Task CompleteAsync_InvalidClient_IsNotConfigured()
    {
        using var harness = new PluginHarness();
        harness.Server.Reply(HttpMethod.Post, GoogleSamples.TokenPath, HttpStatusCode.Unauthorized, GoogleSamples.InvalidClient);

        var result = await harness.CompleteAsync();

        Assert.Equal(SignInFailureReason.NotConfigured, result.Failure);
    }

    /// <summary>A server error or a rate limit at the token endpoint is the provider being unavailable.</summary>
    /// <param name="status">The HTTP status Google answers.</param>
    [Theory]
    [InlineData(HttpStatusCode.InternalServerError)]
    [InlineData(HttpStatusCode.ServiceUnavailable)]
    [InlineData(HttpStatusCode.TooManyRequests)]
    public async Task CompleteAsync_TokenEndpointServerError_IsProviderUnavailable(HttpStatusCode status)
    {
        using var harness = new PluginHarness();
        harness.Server.Reply(HttpMethod.Post, GoogleSamples.TokenPath, status, "{}");

        var result = await harness.CompleteAsync();

        Assert.Equal(SignInFailureReason.ProviderUnavailable, result.Failure);
    }

    /// <summary>A token endpoint that cannot be reached is the provider being unavailable.</summary>
    [Fact]
    public async Task CompleteAsync_TokenEndpointUnreachable_IsProviderUnavailable()
    {
        using var harness = new PluginHarness();
        harness.Server.Drop(HttpMethod.Post, GoogleSamples.TokenPath);

        var result = await harness.CompleteAsync();

        Assert.Equal(SignInFailureReason.ProviderUnavailable, result.Failure);
    }

    /// <summary>A discovery document that cannot be read is the provider being unavailable, and no code is sent.</summary>
    [Fact]
    public async Task CompleteAsync_DiscoveryUnreachable_IsProviderUnavailable()
    {
        using var harness = new PluginHarness(serveMetadata: false);
        harness.Server.Drop(HttpMethod.Get, GoogleSamples.DiscoveryPath);

        var result = await harness.CompleteAsync();

        Assert.Equal(SignInFailureReason.ProviderUnavailable, result.Failure);
        Assert.Equal(0, harness.Server.Count(HttpMethod.Post, GoogleSamples.TokenPath));
    }

    /// <summary>A discovery document that does not name Google as its issuer is not trusted.</summary>
    [Fact]
    public async Task CompleteAsync_DiscoveryOfAnotherIssuer_IsProviderUnavailable()
    {
        using var harness = new PluginHarness(serveMetadata: false);
        harness.Server.Reply(HttpMethod.Get, GoogleSamples.DiscoveryPath, HttpStatusCode.OK, GoogleSamples.Discovery.Replace("\"issuer\": \"https://accounts.google.com\"", "\"issuer\": \"https://accounts.example.com\"", StringComparison.Ordinal));

        var result = await harness.CompleteAsync();

        Assert.Equal(SignInFailureReason.ProviderUnavailable, result.Failure);
        Assert.Equal(0, harness.Server.Count(HttpMethod.Post, GoogleSamples.TokenPath));
    }

    /// <summary>A key set that cannot be read is the provider being unavailable.</summary>
    [Fact]
    public async Task CompleteAsync_KeysServerError_IsProviderUnavailable()
    {
        using var harness = new PluginHarness(serveMetadata: false);
        harness.Server.Reply(HttpMethod.Get, GoogleSamples.DiscoveryPath, HttpStatusCode.OK, GoogleSamples.Discovery);
        harness.Server.Reply(HttpMethod.Get, GoogleSamples.JwksPath, HttpStatusCode.ServiceUnavailable, "{}");
        harness.AnswerToken(GoogleSamples.Claims());

        var result = await harness.CompleteAsync();

        Assert.Equal(SignInFailureReason.ProviderUnavailable, result.Failure);
    }

    /// <summary>An answer without an id_token is the provider failing, not an identity.</summary>
    [Fact]
    public async Task CompleteAsync_AnswerWithoutIdToken_IsProviderUnavailable()
    {
        using var harness = new PluginHarness();
        harness.Server.Reply(HttpMethod.Post, GoogleSamples.TokenPath, HttpStatusCode.OK, """{ "access_token": "ya29.x", "token_type": "Bearer", "expires_in": 3599 }""");

        var result = await harness.CompleteAsync();

        Assert.Equal(SignInFailureReason.ProviderUnavailable, result.Failure);
    }

    /// <summary>Without settings the plugin answers not configured and contacts nobody.</summary>
    [Fact]
    public async Task CompleteAsync_NotConfigured_ContactsNobody()
    {
        using var harness = new PluginHarness(("client_secret", null));

        var result = await harness.CompleteAsync();

        Assert.Equal(SignInFailureReason.NotConfigured, result.Failure);
        Assert.Empty(harness.Server.Requests);
    }

    /// <summary>
    /// Across every failure the secret, the code, the verifier, the tokens and the email never reach a log line, and the
    /// results print none of them.
    /// </summary>
    [Fact]
    public async Task CompleteAsync_NeverLogsOrPrintsASecret()
    {
        using var harness = new PluginHarness();
        var token = harness.Issuer.Sign(GoogleSamples.Claims());
        harness.Server.Reply(HttpMethod.Post, GoogleSamples.TokenPath, HttpStatusCode.OK, GoogleSamples.TokenAnswer(token));
        harness.Server.Reply(HttpMethod.Post, GoogleSamples.TokenPath, HttpStatusCode.OK, GoogleSamples.TokenAnswer(token));
        harness.Server.Reply(HttpMethod.Post, GoogleSamples.TokenPath, HttpStatusCode.BadRequest, GoogleSamples.InvalidGrant);
        harness.Server.Reply(HttpMethod.Post, GoogleSamples.TokenPath, HttpStatusCode.InternalServerError, "{\"error\":\"" + GoogleSamples.ClientSecret + "\"}");

        var results = new List<SignInResult>
        {
            await harness.CompleteAsync(),
            await harness.CompleteAsync(nonce: "wrong"),
            await harness.CompleteAsync(),
            await harness.CompleteAsync(),
        };

        var printed = harness.Logger.AllText + string.Join("\n", results.Select(r => r.ToString() + r.Identity?.ToString()))
            + PluginHarness.Callback().ToString();
        Assert.NotEmpty(harness.Logger.Entries);
        foreach (var secret in new[] { GoogleSamples.ClientSecret, GoogleSamples.Code, GoogleSamples.CodeVerifier, GoogleSamples.Nonce, token, GoogleSamples.Email, "ya29." })
        {
            Assert.DoesNotContain(secret, printed, StringComparison.Ordinal);
        }
    }
}
