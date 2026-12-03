using System.Text.RegularExpressions;
using Microsoft.Extensions.Configuration;

namespace Innovayse.Hostpanel.Plugins.GoogleSignIn.Infrastructure.Configuration;

/// <summary>
/// Reads and checks the plugin settings. A setting that is missing or malformed is an
/// <see cref="InvalidOperationException"/> whose message names the setting and never its value.
/// </summary>
public sealed partial class GoogleSettingsReader
{
    /// <summary>The plugin id, the middle segment of every key.</summary>
    private const string PluginId = "google-signin";

    /// <summary>The longest client id or secret accepted, in characters.</summary>
    private const int MaxCredentialLength = 512;

    /// <summary>The configuration the host gave the plugin.</summary>
    private readonly IConfiguration _configuration;

    /// <summary>Initializes a new instance of the <see cref="GoogleSettingsReader"/> class.</summary>
    /// <param name="configuration">The configuration the host gave the plugin.</param>
    public GoogleSettingsReader(IConfiguration configuration)
    {
        ArgumentNullException.ThrowIfNull(configuration);
        _configuration = configuration;
    }

    /// <summary>Reads the OAuth client.</summary>
    /// <returns>The client options.</returns>
    /// <exception cref="InvalidOperationException">A setting is missing or malformed.</exception>
    public GoogleClientOptions ReadClient()
    {
        var clientId = Read(GoogleConfigKeys.ClientId);
        if (clientId is null || clientId.Length > MaxCredentialLength || clientId.Any(char.IsWhiteSpace))
        {
            throw Invalid("The client ID is missing or malformed.");
        }

        var secret = Read(GoogleConfigKeys.ClientSecret);
        if (secret is null || secret.Length > MaxCredentialLength)
        {
            throw Invalid("The client secret is missing or too long.");
        }

        var domain = Read(GoogleConfigKeys.HostedDomain)?.ToLowerInvariant();
        if (domain is not null && !DomainPattern().IsMatch(domain))
        {
            throw Invalid("The Google Workspace domain is not a domain name.");
        }

        return new GoogleClientOptions(clientId, secret, domain);
    }

    /// <summary>Reads the OAuth client without throwing, for the configured check.</summary>
    /// <param name="options">The client options, or <see langword="null"/> when a setting is missing or malformed.</param>
    /// <returns><see langword="true"/> when the settings are usable.</returns>
    public bool TryReadClient(out GoogleClientOptions? options)
    {
        try
        {
            options = ReadClient();
            return true;
        }
        catch (InvalidOperationException)
        {
            options = null;
            return false;
        }
    }

    /// <summary>Builds the failure of a setting.</summary>
    /// <param name="message">What is wrong, without the value.</param>
    /// <returns>The exception.</returns>
    private static InvalidOperationException Invalid(string message)
    {
        return new InvalidOperationException("Google sign-in: " + message);
    }

    /// <summary>A lower-case DNS name of at least two labels.</summary>
    /// <returns>The pattern.</returns>
    [GeneratedRegex(@"^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$", RegexOptions.CultureInvariant)]
    private static partial Regex DomainPattern();

    /// <summary>Reads a setting, trimmed.</summary>
    /// <param name="key">The key.</param>
    /// <returns>The value, or <see langword="null"/> when it is not set or blank.</returns>
    private string? Read(string key)
    {
        var value = _configuration[$"integration:{PluginId}:{key}"];
        return string.IsNullOrWhiteSpace(value) ? null : value.Trim();
    }
}
