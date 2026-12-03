using Hostpanel.Sdk.Plugins.Http;
using Hostpanel.Sdk.Plugins.SignIn;
using Innovayse.Hostpanel.Plugins.GoogleSignIn.Domain;
using Innovayse.Hostpanel.Plugins.GoogleSignIn.Infrastructure;
using Innovayse.Hostpanel.Plugins.GoogleSignIn.Infrastructure.Configuration;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Logging;

namespace Innovayse.Hostpanel.Plugins.GoogleSignIn.Application;

/// <summary>
/// Sign in with Google (the <c>signIn</c> capability). The host owns the flow: it makes the state, the nonce and the PKCE
/// verifier, accepts the callback at <c>/api/portal/auth/external/google/callback</c>, refuses a state it does not know or has
/// already used, and decides every account question. This plugin builds Google's authorization address and, in
/// <see cref="CompleteAsync"/>, exchanges the code and verifies the id_token against Google's published keys.
/// Configured from the admin Integrations page through the <c>integration:google-signin:*</c> settings; the client secret
/// is a secret setting, stored encrypted by the host.
/// </summary>
public sealed class GoogleSignInPlugin : ISignInPlugin
{
    /// <summary>The plugin id as declared in plugin.json.</summary>
    public const string PluginId = "google-signin";

    /// <summary>The provider key the host stores with every linked identity; never changed.</summary>
    public const string GoogleProviderKey = "google";

    /// <summary>Reads the settings.</summary>
    private readonly GoogleSettingsReader _settings;

    /// <summary>Structured logger; it receives failure kinds only.</summary>
    private readonly ILogger<GoogleSignInPlugin> _logger;

    /// <summary>HTTP client used for every call to Google.</summary>
    private readonly HttpClient _http;

    /// <summary>The clock the token checks and the key cache run on.</summary>
    private readonly TimeProvider _time;

    /// <summary>Where Google's endpoints are; the published ones except in tests.</summary>
    private readonly GoogleEndpoints _endpoints;

    /// <summary>The discovery document and signing keys, kept for the life of the plugin.</summary>
    private readonly ProviderMetadataCache _cache;

    /// <summary>Initializes the plugin; called by the plugin activator through its public constructor.</summary>
    /// <param name="configuration">Composed configuration carrying the integration settings.</param>
    /// <param name="logger">Structured logger.</param>
    /// <param name="httpClientFactory">Factory for the outbound HTTP client.</param>
    public GoogleSignInPlugin(
        IConfiguration configuration,
        ILogger<GoogleSignInPlugin> logger,
        IHttpClientFactory httpClientFactory)
        : this(configuration, logger, httpClientFactory.CreateClient(PluginId), TimeProvider.System, GoogleEndpoints.Published)
    {
    }

    /// <summary>
    /// Test seam: initializes the plugin with an explicit HTTP client, clock and endpoints. Internal, so the activator
    /// only ever sees the factory constructor and an operator can never point the plugin elsewhere.
    /// </summary>
    /// <param name="configuration">Composed configuration carrying the integration settings.</param>
    /// <param name="logger">Structured logger.</param>
    /// <param name="httpClient">HTTP client used for Google calls.</param>
    /// <param name="time">The clock the token checks and the key cache run on.</param>
    /// <param name="endpoints">Where Google's endpoints are.</param>
    internal GoogleSignInPlugin(
        IConfiguration configuration,
        ILogger<GoogleSignInPlugin> logger,
        HttpClient httpClient,
        TimeProvider time,
        GoogleEndpoints endpoints)
    {
        ArgumentNullException.ThrowIfNull(configuration);
        ArgumentNullException.ThrowIfNull(logger);
        ArgumentNullException.ThrowIfNull(httpClient);
        ArgumentNullException.ThrowIfNull(time);
        ArgumentNullException.ThrowIfNull(endpoints);

        _settings = new GoogleSettingsReader(configuration);
        _logger = logger;
        _http = httpClient;
        _time = time;
        _endpoints = endpoints;
        _cache = new ProviderMetadataCache();
    }

    /// <inheritdoc/>
    public string ProviderKey => GoogleProviderKey;

    /// <inheritdoc/>
    public bool IsConfigured => _settings.TryReadClient(out _);

    /// <inheritdoc/>
    /// <remarks>Builds the address from the settings alone; it contacts nobody.</remarks>
    /// <exception cref="InvalidOperationException">The plugin is not configured; the host only asks when <see cref="IsConfigured"/> is true.</exception>
    public Task<SignInChallenge> CreateChallengeAsync(SignInChallengeContext context, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(context);
        ct.ThrowIfCancellationRequested();

        var options = _settings.ReadClient();
        var url = AuthorizationAddress.Build(_endpoints.Authorization, options.ClientId, context, options.HostedDomain);
        return Task.FromResult(new SignInChallenge(url, SignInResponseMode.Query));
    }

    /// <inheritdoc/>
    public async Task<SignInResult> CompleteAsync(SignInCallbackContext context, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(context);

        if (!_settings.TryReadClient(out var options) || options is null)
        {
            _logger.LogWarning("Google sign-in is not configured.");
            return SignInResult.Failed(SignInFailureReason.NotConfigured);
        }

        var client = new GoogleOidcClient(_http, new PluginHttp(_time), options, _endpoints, _cache, _time);
        var flow = new GoogleSignInFlow(client, options.ClientId, options.HostedDomain, _time, _logger);
        return await flow.CompleteAsync(context, ct);
    }
}
