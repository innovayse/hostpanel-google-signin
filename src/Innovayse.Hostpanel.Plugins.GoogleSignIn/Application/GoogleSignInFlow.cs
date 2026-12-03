using Hostpanel.Sdk.Plugins.SignIn;
using Innovayse.Hostpanel.Plugins.GoogleSignIn.Application.Interfaces;
using Innovayse.Hostpanel.Plugins.GoogleSignIn.Domain;
using Innovayse.Hostpanel.Plugins.GoogleSignIn.Domain.Enums;
using Innovayse.Hostpanel.Plugins.GoogleSignIn.Domain.Exceptions;
using Microsoft.Extensions.Logging;

namespace Innovayse.Hostpanel.Plugins.GoogleSignIn.Application;

/// <summary>
/// Completes one sign-in: exchanges the code, verifies the id_token and answers the identity or the reason it failed.
/// It never throws for a provider or token fault and never logs a code, a token, an email or a name.
/// </summary>
public sealed class GoogleSignInFlow
{
    /// <summary>The calls to Google.</summary>
    private readonly IGoogleOidcApi _api;

    /// <summary>The OAuth client id the token must be issued to.</summary>
    private readonly string _clientId;

    /// <summary>The Workspace domain the account must belong to, or <see langword="null"/>.</summary>
    private readonly string? _hostedDomain;

    /// <summary>The clock the token's time window is checked against.</summary>
    private readonly TimeProvider _time;

    /// <summary>Structured logger; it receives failure kinds only.</summary>
    private readonly ILogger _logger;

    /// <summary>Initializes a new instance of the <see cref="GoogleSignInFlow"/> class.</summary>
    /// <param name="api">The calls to Google.</param>
    /// <param name="clientId">The OAuth client id the token must be issued to.</param>
    /// <param name="hostedDomain">The Workspace domain the account must belong to, or <see langword="null"/>.</param>
    /// <param name="time">The clock the token's time window is checked against.</param>
    /// <param name="logger">Structured logger; it receives failure kinds only.</param>
    public GoogleSignInFlow(IGoogleOidcApi api, string clientId, string? hostedDomain, TimeProvider time, ILogger logger)
    {
        ArgumentNullException.ThrowIfNull(api);
        ArgumentException.ThrowIfNullOrEmpty(clientId);
        ArgumentNullException.ThrowIfNull(time);
        ArgumentNullException.ThrowIfNull(logger);
        _api = api;
        _clientId = clientId;
        _hostedDomain = hostedDomain;
        _time = time;
        _logger = logger;
    }

    /// <summary>Completes the sign-in.</summary>
    /// <param name="context">The callback values and the attempt's stored secrets.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <returns>The verified identity, or why it could not be verified.</returns>
    public async Task<SignInResult> CompleteAsync(SignInCallbackContext context, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(context);

        try
        {
            var idToken = await _api.ExchangeCodeAsync(context, ct);
            if (!JsonWebToken.TryParse(idToken, out var token) || token is null)
            {
                return Refuse(IdTokenRejection.Malformed);
            }

            // The algorithm is checked before any key is looked up, so "none" or an HMAC token never reaches a key.
            if (!IdTokenValidator.HasAllowedAlgorithm(token))
            {
                return Refuse(IdTokenRejection.UnsupportedAlgorithm);
            }

            var key = await FindKeyAsync(token.KeyId, ct);
            if (key is null)
            {
                return Refuse(IdTokenRejection.UnknownKey);
            }

            var expected = new IdTokenExpectations(_clientId, context.Nonce, _hostedDomain, _time.GetUtcNow(), IdTokenExpectations.DefaultSkew);
            var verdict = IdTokenValidator.Validate(token, key, expected);
            if (verdict.Claims is not { } claims)
            {
                return Refuse(verdict.Rejection ?? IdTokenRejection.Malformed);
            }

            return SignInResult.Succeeded(ExternalIdentityFactory.Create(claims));
        }
        catch (GoogleApiException ex)
        {
            _logger.LogWarning("Google sign-in failed: {Operation} {Kind} {Status}", ex.Operation, ex.Kind, ex.Status);
            return SignInResult.Failed(ReasonOf(ex.Kind));
        }
    }

    /// <summary>Maps a provider failure to the reason the host shows.</summary>
    /// <param name="kind">How the call failed.</param>
    /// <returns>The failure reason.</returns>
    /// <exception cref="ArgumentOutOfRangeException">An unknown kind; never silently allowed.</exception>
    private static SignInFailureReason ReasonOf(GoogleFailureKind kind)
    {
        return kind switch
        {
            GoogleFailureKind.Unavailable => SignInFailureReason.ProviderUnavailable,
            GoogleFailureKind.UnreadableAnswer => SignInFailureReason.ProviderUnavailable,
            GoogleFailureKind.GrantRefused => SignInFailureReason.InvalidToken,
            GoogleFailureKind.ClientRefused => SignInFailureReason.NotConfigured,
            _ => throw new ArgumentOutOfRangeException(nameof(kind), kind, "Unknown Google failure kind."),
        };
    }

    /// <summary>Finds the key a token names, reading the keys again once when the cached set does not hold it.</summary>
    /// <param name="keyId">The token's <c>kid</c>.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <returns>The key, or <see langword="null"/> when Google publishes none with that id.</returns>
    private async Task<SigningKey?> FindKeyAsync(string? keyId, CancellationToken ct)
    {
        if (keyId is null)
        {
            return null;
        }

        var keys = await _api.GetSigningKeysAsync(refresh: false, ct);
        if (keys.TryFind(keyId, out var key))
        {
            return key;
        }

        // Google rotates its keys; a new kid means the cache is behind. One refresh, bounded by the cache.
        keys = await _api.GetSigningKeysAsync(refresh: true, ct);
        return keys.TryFind(keyId, out key) ? key : null;
    }

    /// <summary>Logs a token refusal by kind and answers an invalid token.</summary>
    /// <param name="rejection">Why the token was refused.</param>
    /// <returns>The failed result.</returns>
    private SignInResult Refuse(IdTokenRejection rejection)
    {
        _logger.LogWarning("Google sign-in refused the id_token: {Rejection}", rejection);
        return SignInResult.Failed(SignInFailureReason.InvalidToken);
    }
}
