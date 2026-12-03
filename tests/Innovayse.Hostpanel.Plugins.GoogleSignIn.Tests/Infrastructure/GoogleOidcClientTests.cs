using System.Net;
using Hostpanel.Sdk.Plugins.Http;
using Innovayse.Hostpanel.Plugins.GoogleSignIn.Domain.Enums;
using Innovayse.Hostpanel.Plugins.GoogleSignIn.Domain.Exceptions;
using Innovayse.Hostpanel.Plugins.GoogleSignIn.Infrastructure;
using Innovayse.Hostpanel.Plugins.GoogleSignIn.Infrastructure.Configuration;
using Innovayse.Hostpanel.Plugins.GoogleSignIn.Tests.Support;
using Microsoft.Extensions.Time.Testing;

namespace Innovayse.Hostpanel.Plugins.GoogleSignIn.Tests.Infrastructure;

/// <summary>The client of Google's provider: what it sends, what it keeps and what a failure reveals.</summary>
public sealed class GoogleOidcClientTests
{
    /// <summary>The stub Google server.</summary>
    private readonly StubHttpServer _server = new();

    /// <summary>The test clock.</summary>
    private readonly FakeTimeProvider _time = new(DateTimeOffset.FromUnixTimeSeconds(GoogleSamples.IssuedAt));

    /// <summary>Builds a client on the stub server.</summary>
    /// <returns>The client.</returns>
    private GoogleOidcClient Client()
    {
        return new GoogleOidcClient(
            new HttpClient(_server),
            new PluginHttp(_time),
            new GoogleClientOptions(GoogleSamples.ClientId, GoogleSamples.ClientSecret, null),
            GoogleEndpoints.Published,
            new ProviderMetadataCache(),
            _time);
    }

    /// <summary>A refused code fails with a message that holds no code, secret, verifier or body.</summary>
    [Fact]
    public async Task ExchangeCodeAsync_Refused_RevealsNoSecret()
    {
        _server.Reply(HttpMethod.Get, GoogleSamples.DiscoveryPath, HttpStatusCode.OK, GoogleSamples.Discovery);
        _server.Reply(HttpMethod.Post, GoogleSamples.TokenPath, HttpStatusCode.BadRequest, GoogleSamples.InvalidGrant);

        var ex = await Assert.ThrowsAsync<GoogleApiException>(() => Client().ExchangeCodeAsync(PluginHarness.Callback(), CancellationToken.None));

        Assert.Equal(GoogleFailureKind.GrantRefused, ex.Kind);
        Assert.Equal(400, ex.Status);
        foreach (var secret in new[] { GoogleSamples.ClientSecret, GoogleSamples.Code, GoogleSamples.CodeVerifier, "invalid_grant", "Bad Request" })
        {
            Assert.DoesNotContain(secret, ex.ToString(), StringComparison.Ordinal);
        }
    }

    /// <summary>The token request goes to the token endpoint the discovery document names, as a form, asking for JSON.</summary>
    [Fact]
    public async Task ExchangeCodeAsync_PostsAFormToTheDiscoveredEndpoint()
    {
        _server.Reply(HttpMethod.Get, GoogleSamples.DiscoveryPath, HttpStatusCode.OK, GoogleSamples.Discovery);
        _server.Reply(HttpMethod.Post, GoogleSamples.TokenPath, HttpStatusCode.OK, GoogleSamples.TokenAnswer("a.b.c"));

        var idToken = await Client().ExchangeCodeAsync(PluginHarness.Callback(), CancellationToken.None);

        Assert.Equal("a.b.c", idToken);
        var request = Assert.Single(_server.Requests, r => r.Method == HttpMethod.Post);
        Assert.Equal("oauth2.googleapis.com", request.Host);
        Assert.StartsWith("application/x-www-form-urlencoded", request.Headers["Content-Type"], StringComparison.Ordinal);
        Assert.Contains("application/json", request.Headers["Accept"], StringComparison.Ordinal);
    }

    /// <summary>Keys that are not RSA signing keys for RS256 are skipped.</summary>
    [Fact]
    public async Task GetSigningKeysAsync_SkipsKeysThatAreNotRs256SigningKeys()
    {
        using var issuer = new TestTokenIssuer("good");
        var good = issuer.Jwks();
        var keys = good.Replace("[", "[{\"kty\":\"EC\",\"kid\":\"ec\",\"crv\":\"P-256\",\"x\":\"AA\",\"y\":\"AA\"},{\"kty\":\"RSA\",\"kid\":\"enc\",\"use\":\"enc\",\"n\":\"AQAB\",\"e\":\"AQAB\"},", StringComparison.Ordinal);
        _server.Reply(HttpMethod.Get, GoogleSamples.DiscoveryPath, HttpStatusCode.OK, GoogleSamples.Discovery);
        _server.Reply(HttpMethod.Get, GoogleSamples.JwksPath, HttpStatusCode.OK, keys);

        var set = await Client().GetSigningKeysAsync(refresh: false, CancellationToken.None);

        Assert.Equal(1, set.Count);
        Assert.True(set.TryFind("good", out _));
        Assert.False(set.TryFind("enc", out _));
    }

    /// <summary>A key set that is not JSON is an unreadable answer.</summary>
    [Fact]
    public async Task GetSigningKeysAsync_NotJson_IsUnreadable()
    {
        _server.Reply(HttpMethod.Get, GoogleSamples.DiscoveryPath, HttpStatusCode.OK, GoogleSamples.Discovery);
        _server.Reply(HttpMethod.Get, GoogleSamples.JwksPath, HttpStatusCode.OK, "<html>");

        var ex = await Assert.ThrowsAsync<GoogleApiException>(() => Client().GetSigningKeysAsync(refresh: false, CancellationToken.None));

        Assert.Equal(GoogleFailureKind.UnreadableAnswer, ex.Kind);
    }
}
