using System.Net;
using Hostpanel.Sdk.Plugins.SignIn;
using Innovayse.Hostpanel.Plugins.GoogleSignIn.Application;
using Innovayse.Hostpanel.Plugins.GoogleSignIn.Infrastructure.Configuration;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Time.Testing;

namespace Innovayse.Hostpanel.Plugins.GoogleSignIn.Tests.Support;

/// <summary>
/// The plugin wired to the stub Google server, a test clock set a minute after the sample tokens were issued, a
/// capturing logger and a fresh signing key. Discovery and the key set are answered by default.
/// </summary>
internal sealed class PluginHarness : IDisposable
{
    /// <summary>Initializes a new instance of the <see cref="PluginHarness"/> class with discovery and keys answered.</summary>
    /// <param name="changes">Settings to change from the valid defaults; a <see langword="null"/> value removes one.</param>
    public PluginHarness(params (string Key, string? Value)[] changes)
        : this(serveMetadata: true, changes)
    {
    }

    /// <summary>Initializes a new instance of the <see cref="PluginHarness"/> class.</summary>
    /// <param name="serveMetadata">True to answer the discovery document and the key set; false leaves both routes to the test.</param>
    /// <param name="changes">Settings to change from the valid defaults; a <see langword="null"/> value removes one.</param>
    public PluginHarness(bool serveMetadata, params (string Key, string? Value)[] changes)
    {
        var settings = new Dictionary<string, string?>
        {
            [GoogleConfigKeys.ClientId] = GoogleSamples.ClientId,
            [GoogleConfigKeys.ClientSecret] = GoogleSamples.ClientSecret,
        };
        foreach (var (key, value) in changes)
        {
            settings[key] = value;
        }

        var configuration = new ConfigurationBuilder()
            .AddInMemoryCollection(settings.Select(s => new KeyValuePair<string, string?>("integration:google-signin:" + s.Key, s.Value)))
            .Build();

        Time.SetUtcNow(DateTimeOffset.FromUnixTimeSeconds(GoogleSamples.IssuedAt + 60));
        if (serveMetadata)
        {
            Server.Reply(HttpMethod.Get, GoogleSamples.DiscoveryPath, HttpStatusCode.OK, GoogleSamples.Discovery);
            Server.Reply(HttpMethod.Get, GoogleSamples.JwksPath, HttpStatusCode.OK, Issuer.Jwks());
        }

        Plugin = new GoogleSignInPlugin(configuration, Logger, new HttpClient(Server), Time, GoogleEndpoints.Published);
    }

    /// <summary>Gets the stub Google server.</summary>
    public StubHttpServer Server { get; } = new();

    /// <summary>Gets the test clock.</summary>
    public FakeTimeProvider Time { get; } = new();

    /// <summary>Gets the logger the plugin writes to.</summary>
    public CapturingLogger<GoogleSignInPlugin> Logger { get; } = new();

    /// <summary>Gets the signing key Google stands for.</summary>
    public TestTokenIssuer Issuer { get; } = new();

    /// <summary>Gets the plugin under test.</summary>
    public GoogleSignInPlugin Plugin { get; }

    /// <summary>Builds the callback context the host would pass for the sample attempt.</summary>
    /// <param name="nonce">The attempt's nonce.</param>
    /// <returns>The context.</returns>
    public static SignInCallbackContext Callback(string nonce = GoogleSamples.Nonce)
    {
        return new SignInCallbackContext(
            GoogleSamples.RedirectUri, GoogleSamples.Code, GoogleSamples.CodeVerifier, nonce, new Dictionary<string, string>());
    }

    /// <summary>Makes the token endpoint answer a token signed with the test key from now on.</summary>
    /// <param name="claims">The claims to sign.</param>
    public void AnswerToken(IDictionary<string, object?> claims)
    {
        Server.Replace(HttpMethod.Post, GoogleSamples.TokenPath, HttpStatusCode.OK, GoogleSamples.TokenAnswer(Issuer.Sign(claims)));
    }

    /// <summary>Completes the sample sign-in.</summary>
    /// <param name="nonce">The attempt's nonce.</param>
    /// <returns>The result.</returns>
    public Task<SignInResult> CompleteAsync(string nonce = GoogleSamples.Nonce)
    {
        return Plugin.CompleteAsync(Callback(nonce), CancellationToken.None);
    }

    /// <inheritdoc/>
    public void Dispose()
    {
        Issuer.Dispose();
    }
}
