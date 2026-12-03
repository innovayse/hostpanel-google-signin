using Hostpanel.Sdk.Plugins.SignIn;
using Innovayse.Hostpanel.Plugins.GoogleSignIn.Tests.Support;

namespace Innovayse.Hostpanel.Plugins.GoogleSignIn.Tests.Application;

/// <summary>The provider key, the configured check and the authorization address.</summary>
public sealed class GoogleSignInChallengeTests
{
    /// <summary>Builds the host's challenge context for the sample attempt.</summary>
    /// <param name="loginHint">The login hint, or <see langword="null"/>.</param>
    /// <returns>The context.</returns>
    private static SignInChallengeContext Context(string? loginHint = null)
    {
        return new SignInChallengeContext(GoogleSamples.RedirectUri, GoogleSamples.State, GoogleSamples.Nonce, GoogleSamples.CodeChallenge, loginHint);
    }

    /// <summary>Splits a query into its decoded parameters.</summary>
    /// <param name="url">The address.</param>
    /// <returns>The parameters by name.</returns>
    private static Dictionary<string, string> Query(Uri url)
    {
        return url.Query.TrimStart('?').Split('&')
            .Select(pair => pair.Split('='))
            .ToDictionary(p => Uri.UnescapeDataString(p[0]), p => Uri.UnescapeDataString(p[1]));
    }

    /// <summary>The provider key is <c>google</c>, the segment of the redirect address operators register.</summary>
    [Fact]
    public void ProviderKey_IsGoogle()
    {
        using var harness = new PluginHarness();

        Assert.Equal("google", harness.Plugin.ProviderKey);
        Assert.Matches("^[a-z0-9-]{1,32}$", harness.Plugin.ProviderKey);
    }

    /// <summary>The plugin is configured only with both a client id and a secret, and a usable domain when one is set.</summary>
    /// <param name="key">The setting to change.</param>
    /// <param name="value">The value, or <see langword="null"/> to remove it.</param>
    /// <param name="configured">Whether the plugin then counts as configured.</param>
    [Theory]
    [InlineData("hosted_domain", null, true)]
    [InlineData("client_id", null, false)]
    [InlineData("client_secret", null, false)]
    [InlineData("client_id", "has whitespace.apps.googleusercontent.com", false)]
    [InlineData("hosted_domain", "not a domain", false)]
    public void IsConfigured_FollowsTheSettings(string key, string? value, bool configured)
    {
        using var harness = new PluginHarness((key, value));

        Assert.Equal(configured, harness.Plugin.IsConfigured);
        Assert.Empty(harness.Server.Requests);
    }

    /// <summary>
    /// The authorization address is Google's endpoint with the code flow, the scopes, the redirect address, the host's
    /// state and nonce and the S256 challenge, answered by query, and building it contacts nobody.
    /// </summary>
    [Fact]
    public async Task CreateChallengeAsync_BuildsTheAuthorizationAddress()
    {
        using var harness = new PluginHarness();

        var challenge = await harness.Plugin.CreateChallengeAsync(Context(), CancellationToken.None);

        var url = challenge.AuthorizationUrl;
        Assert.Equal(SignInResponseMode.Query, challenge.ResponseMode);
        Assert.Equal("https", url.Scheme);
        Assert.Equal("accounts.google.com", url.Host);
        Assert.Equal("/o/oauth2/v2/auth", url.AbsolutePath);
        var query = Query(url);
        Assert.Equal(GoogleSamples.ClientId, query["client_id"]);
        Assert.Equal("code", query["response_type"]);
        Assert.Equal("openid email profile", query["scope"]);
        Assert.Equal(GoogleSamples.RedirectUri.AbsoluteUri, query["redirect_uri"]);
        Assert.Equal(GoogleSamples.State, query["state"]);
        Assert.Equal(GoogleSamples.Nonce, query["nonce"]);
        Assert.Equal(GoogleSamples.CodeChallenge, query["code_challenge"]);
        Assert.Equal("S256", query["code_challenge_method"]);
        Assert.False(query.ContainsKey("login_hint"));
        Assert.False(query.ContainsKey("hd"));
        Assert.DoesNotContain(GoogleSamples.ClientSecret, url.AbsoluteUri, StringComparison.Ordinal);
        Assert.Empty(harness.Server.Requests);
    }

    /// <summary>A login hint and a Workspace domain are passed on as <c>login_hint</c> and <c>hd</c>.</summary>
    [Fact]
    public async Task CreateChallengeAsync_PassesTheHints()
    {
        using var harness = new PluginHarness(("hosted_domain", GoogleSamples.HostedDomain));

        var challenge = await harness.Plugin.CreateChallengeAsync(Context(GoogleSamples.Email), CancellationToken.None);

        var query = Query(challenge.AuthorizationUrl);
        Assert.Equal(GoogleSamples.Email, query["login_hint"]);
        Assert.Equal(GoogleSamples.HostedDomain, query["hd"]);
    }
}
