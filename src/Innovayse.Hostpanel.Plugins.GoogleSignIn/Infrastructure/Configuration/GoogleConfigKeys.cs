namespace Innovayse.Hostpanel.Plugins.GoogleSignIn.Infrastructure.Configuration;

/// <summary>The keys of the settings declared in <c>plugin.json</c>, read as <c>integration:google-signin:{key}</c>.</summary>
public static class GoogleConfigKeys
{
    /// <summary>The OAuth client id of a Web application client.</summary>
    public const string ClientId = "client_id";

    /// <summary>The OAuth client secret, a secret setting.</summary>
    public const string ClientSecret = "client_secret";

    /// <summary>The Google Workspace domain an account must belong to; blank allows every account.</summary>
    public const string HostedDomain = "hosted_domain";

    /// <summary>Gets every key the code reads.</summary>
    public static IReadOnlyList<string> All { get; } = [ClientId, ClientSecret, HostedDomain];
}
