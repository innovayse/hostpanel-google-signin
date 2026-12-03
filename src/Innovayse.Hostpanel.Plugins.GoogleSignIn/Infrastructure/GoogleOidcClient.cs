using System.Net;
using System.Net.Http.Headers;
using System.Text.Json;
using Hostpanel.Sdk.Plugins.Http;
using Hostpanel.Sdk.Plugins.SignIn;
using Innovayse.Hostpanel.Plugins.GoogleSignIn.Application.Interfaces;
using Innovayse.Hostpanel.Plugins.GoogleSignIn.Domain;
using Innovayse.Hostpanel.Plugins.GoogleSignIn.Domain.Enums;
using Innovayse.Hostpanel.Plugins.GoogleSignIn.Domain.Exceptions;
using Innovayse.Hostpanel.Plugins.GoogleSignIn.Infrastructure.Configuration;
using Innovayse.Hostpanel.Plugins.GoogleSignIn.Infrastructure.Dtos;

namespace Innovayse.Hostpanel.Plugins.GoogleSignIn.Infrastructure;

/// <summary>
/// Calls Google's OpenID Connect provider: the discovery document, the published key set and the token endpoint. Every
/// call is bounded in time and size through <see cref="PluginHttp"/>, must answer from the host it was sent to, and fails
/// with a <see cref="GoogleApiException"/> whose message holds no code, secret, token or response body.
/// </summary>
internal sealed class GoogleOidcClient : IGoogleOidcApi
{
    /// <summary>The name of the discovery read in a failure.</summary>
    private const string DiscoveryOperation = "read discovery document";

    /// <summary>The name of the key set read in a failure.</summary>
    private const string KeysOperation = "read signing keys";

    /// <summary>The name of the code exchange in a failure.</summary>
    private const string ExchangeOperation = "exchange code";

    /// <summary>The grant type of the authorization code flow.</summary>
    private const string AuthorizationCodeGrant = "authorization_code";

    /// <summary>The OAuth error of a bad client id or secret.</summary>
    private const string InvalidClient = "invalid_client";

    /// <summary>The OAuth error of a client that may not use this grant.</summary>
    private const string UnauthorizedClient = "unauthorized_client";

    /// <summary>The only key type used.</summary>
    private const string RsaKeyType = "RSA";

    /// <summary>The key use of a signing key.</summary>
    private const string SignatureUse = "sig";

    /// <summary>The most keys read from one key set; Google publishes two or three.</summary>
    private const int MaxKeys = 20;

    /// <summary>HTTP client every call is sent on.</summary>
    private readonly HttpClient _http;

    /// <summary>The SDK helper every call is sent and read through.</summary>
    private readonly PluginHttp _pluginHttp;

    /// <summary>The OAuth client.</summary>
    private readonly GoogleClientOptions _options;

    /// <summary>Where the discovery document is.</summary>
    private readonly GoogleEndpoints _endpoints;

    /// <summary>The discovery addresses and keys kept between sign-ins.</summary>
    private readonly ProviderMetadataCache _cache;

    /// <summary>The clock the cache runs on.</summary>
    private readonly TimeProvider _time;

    /// <summary>Initializes a new instance of the <see cref="GoogleOidcClient"/> class.</summary>
    /// <param name="http">HTTP client every call is sent on.</param>
    /// <param name="pluginHttp">The SDK helper every call is sent and read through.</param>
    /// <param name="options">The OAuth client.</param>
    /// <param name="endpoints">Where the discovery document is.</param>
    /// <param name="cache">The discovery addresses and keys kept between sign-ins.</param>
    /// <param name="time">The clock the cache runs on.</param>
    public GoogleOidcClient(
        HttpClient http,
        PluginHttp pluginHttp,
        GoogleClientOptions options,
        GoogleEndpoints endpoints,
        ProviderMetadataCache cache,
        TimeProvider time)
    {
        _http = http;
        _pluginHttp = pluginHttp;
        _options = options;
        _endpoints = endpoints;
        _cache = cache;
        _time = time;
    }

    /// <inheritdoc/>
    public async Task<string> ExchangeCodeAsync(SignInCallbackContext context, CancellationToken ct)
    {
        var metadata = await _cache.GetMetadataAsync(ReadDiscoveryAsync, _time.GetUtcNow(), ct);
        var form = new List<KeyValuePair<string, string>>
        {
            new("grant_type", AuthorizationCodeGrant),
            new("code", context.Code),
            new("redirect_uri", context.RedirectUri.AbsoluteUri),
            new("client_id", _options.ClientId),
            new("client_secret", _options.ClientSecret),
            new("code_verifier", context.CodeVerifier),
        };
        using var request = new HttpRequestMessage(HttpMethod.Post, metadata.TokenEndpoint)
        {
            Content = new FormUrlEncodedContent(form),
        };
        var (status, answer) = await SendAsync(request, metadata.TokenEndpoint, ExchangeOperation, ct);
        if (status == HttpStatusCode.OK)
        {
            var token = Read<TokenWire>(answer, ExchangeOperation);
            if (string.IsNullOrEmpty(token.IdToken))
            {
                throw new GoogleApiException(ExchangeOperation, GoogleFailureKind.UnreadableAnswer, (int)status);
            }

            return token.IdToken;
        }

        throw new GoogleApiException(ExchangeOperation, KindOfTokenError(status, answer), (int)status);
    }

    /// <inheritdoc/>
    public async Task<SigningKeySet> GetSigningKeysAsync(bool refresh, CancellationToken ct)
    {
        var metadata = await _cache.GetMetadataAsync(ReadDiscoveryAsync, _time.GetUtcNow(), ct);
        return await _cache.GetKeysAsync(token => ReadKeysAsync(metadata.JwksUri, token), refresh, _time.GetUtcNow(), ct);
    }

    /// <summary>Parses a success answer.</summary>
    /// <typeparam name="T">The wire type.</typeparam>
    /// <param name="answer">The answer body.</param>
    /// <param name="operation">The operation, for a failure.</param>
    /// <returns>The parsed document.</returns>
    /// <exception cref="GoogleApiException">The body is not the expected JSON document.</exception>
    private static T Read<T>(byte[] answer, string operation)
        where T : class
    {
        try
        {
            return JsonSerializer.Deserialize<T>(answer)
                ?? throw new GoogleApiException(operation, GoogleFailureKind.UnreadableAnswer);
        }
        catch (JsonException)
        {
            throw new GoogleApiException(operation, GoogleFailureKind.UnreadableAnswer);
        }
    }

    /// <summary>Tells why the token endpoint refused, from its status and OAuth error code.</summary>
    /// <param name="status">The HTTP status, not 200.</param>
    /// <param name="answer">The answer body.</param>
    /// <returns>The kind of failure.</returns>
    private static GoogleFailureKind KindOfTokenError(HttpStatusCode status, byte[] answer)
    {
        if (status == HttpStatusCode.TooManyRequests || (int)status >= (int)HttpStatusCode.InternalServerError)
        {
            return GoogleFailureKind.Unavailable;
        }

        if ((int)status < (int)HttpStatusCode.BadRequest)
        {
            return GoogleFailureKind.UnreadableAnswer;
        }

        string? error;
        try
        {
            error = JsonSerializer.Deserialize<TokenErrorWire>(answer)?.Error;
        }
        catch (JsonException)
        {
            error = null;
        }

        return error is InvalidClient or UnauthorizedClient ? GoogleFailureKind.ClientRefused : GoogleFailureKind.GrantRefused;
    }

    /// <summary>Checks an address the discovery document gave.</summary>
    /// <param name="text">The address text.</param>
    /// <param name="address">The address, or <see langword="null"/>.</param>
    /// <returns><see langword="true"/> for an absolute https address without user info.</returns>
    private static bool TryHttps(string? text, out Uri? address)
    {
        address = null;
        if (!Uri.TryCreate(text, UriKind.Absolute, out var parsed)
            || parsed.Scheme != Uri.UriSchemeHttps
            || parsed.UserInfo.Length > 0)
        {
            return false;
        }

        address = parsed;
        return true;
    }

    /// <summary>Turns a JSON Web Key into a signing key when it is an RSA signing key for RS256.</summary>
    /// <param name="jwk">The key as published.</param>
    /// <returns>The key, or <see langword="null"/> when it is not usable.</returns>
    private static SigningKey? ToSigningKey(JwkWire jwk)
    {
        if (!string.Equals(jwk.KeyType, RsaKeyType, StringComparison.Ordinal)
            || string.IsNullOrEmpty(jwk.KeyId)
            || (jwk.Use is not null && !string.Equals(jwk.Use, SignatureUse, StringComparison.Ordinal))
            || (jwk.Algorithm is not null && !string.Equals(jwk.Algorithm, IdTokenValidator.Rs256, StringComparison.Ordinal))
            || !Base64Url.TryDecode(jwk.Modulus, out var modulus)
            || !Base64Url.TryDecode(jwk.Exponent, out var exponent))
        {
            return null;
        }

        var key = new SigningKey(jwk.KeyId, modulus, exponent);
        return key.IsStrongEnough ? key : null;
    }

    /// <summary>Reads and checks the discovery document.</summary>
    /// <param name="ct">Cancellation token.</param>
    /// <returns>The token endpoint and the key set address.</returns>
    /// <exception cref="GoogleApiException">It could not be read, or it is not Google's.</exception>
    private async Task<ProviderMetadata> ReadDiscoveryAsync(CancellationToken ct)
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, _endpoints.Discovery);
        var (status, answer) = await SendAsync(request, _endpoints.Discovery, DiscoveryOperation, ct);
        if (status != HttpStatusCode.OK)
        {
            throw new GoogleApiException(DiscoveryOperation, GoogleFailureKind.Unavailable, (int)status);
        }

        var wire = Read<DiscoveryWire>(answer, DiscoveryOperation);
        if (!string.Equals(wire.Issuer, GoogleIssuers.Https, StringComparison.Ordinal)
            || !TryHttps(wire.TokenEndpoint, out var tokenEndpoint) || tokenEndpoint is null
            || !TryHttps(wire.JwksUri, out var jwksUri) || jwksUri is null)
        {
            throw new GoogleApiException(DiscoveryOperation, GoogleFailureKind.UnreadableAnswer, (int)status);
        }

        return new ProviderMetadata(tokenEndpoint, jwksUri);
    }

    /// <summary>Reads the published key set.</summary>
    /// <param name="address">The key set address.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <returns>The usable RSA signing keys.</returns>
    /// <exception cref="GoogleApiException">It could not be read.</exception>
    private async Task<SigningKeySet> ReadKeysAsync(Uri address, CancellationToken ct)
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, address);
        var (status, answer) = await SendAsync(request, address, KeysOperation, ct);
        if (status != HttpStatusCode.OK)
        {
            throw new GoogleApiException(KeysOperation, GoogleFailureKind.Unavailable, (int)status);
        }

        var wire = Read<JwksWire>(answer, KeysOperation);
        var keys = (wire.Keys ?? [])
            .Take(MaxKeys)
            .Select(ToSigningKey)
            .OfType<SigningKey>()
            .ToList();
        return new SigningKeySet(keys);
    }

    /// <summary>Sends a request and reads the answer, whatever its status.</summary>
    /// <param name="request">The request.</param>
    /// <param name="address">The address the request was built for.</param>
    /// <param name="operation">The operation, for a failure.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <returns>The status and the body.</returns>
    /// <exception cref="GoogleApiException">No answer came, it came from another host, or it was too large.</exception>
    private async Task<(HttpStatusCode Status, byte[] Body)> SendAsync(
        HttpRequestMessage request, Uri address, string operation, CancellationToken ct)
    {
        request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
        try
        {
            using var response = await _pluginHttp.SendAsync(_http, request, GoogleEndpoints.Timeout, ct);
            PluginHttp.EnsureFinalHost(response, address);
            var body = await _pluginHttp.ReadBoundedAsync(response, GoogleEndpoints.MaxAnswerBytes, GoogleEndpoints.Timeout, ct);
            return (response.StatusCode, body);
        }
        catch (PluginHttpException)
        {
            // A timeout, a dropped connection, a redirect elsewhere or an answer too large; the inner details may hold
            // the address and are not kept.
            throw new GoogleApiException(operation, GoogleFailureKind.Unavailable);
        }
    }
}
