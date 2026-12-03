using System.Text.Json;

namespace Innovayse.Hostpanel.Plugins.GoogleSignIn.Domain;

/// <summary>
/// The claims of an id_token payload that the plugin reads. A class and not a record, so no generated <c>ToString</c>
/// can print an email or a name.
/// </summary>
public sealed class IdTokenClaims
{
    /// <summary>Initializes a new instance of the <see cref="IdTokenClaims"/> class.</summary>
    /// <param name="issuer">The <c>iss</c> claim, or <see langword="null"/>.</param>
    /// <param name="audiences">The <c>aud</c> claim, a single string or an array, as a list.</param>
    /// <param name="authorizedParty">The <c>azp</c> claim, or <see langword="null"/>.</param>
    /// <param name="subject">The <c>sub</c> claim, or <see langword="null"/>.</param>
    /// <param name="expiresAt">The <c>exp</c> claim, or <see langword="null"/>.</param>
    /// <param name="issuedAt">The <c>iat</c> claim, or <see langword="null"/>.</param>
    /// <param name="nonce">The <c>nonce</c> claim, or <see langword="null"/>.</param>
    /// <param name="hostedDomain">The <c>hd</c> claim, or <see langword="null"/>.</param>
    /// <param name="email">The <c>email</c> claim, or <see langword="null"/>.</param>
    /// <param name="emailVerified">The <c>email_verified</c> claim; true only for JSON <c>true</c> or the text <c>"true"</c>.</param>
    /// <param name="givenName">The <c>given_name</c> claim, or <see langword="null"/>.</param>
    /// <param name="familyName">The <c>family_name</c> claim, or <see langword="null"/>.</param>
    public IdTokenClaims(
        string? issuer,
        IReadOnlyList<string> audiences,
        string? authorizedParty,
        string? subject,
        DateTimeOffset? expiresAt,
        DateTimeOffset? issuedAt,
        string? nonce,
        string? hostedDomain,
        string? email,
        bool emailVerified,
        string? givenName,
        string? familyName)
    {
        Issuer = issuer;
        Audiences = audiences;
        AuthorizedParty = authorizedParty;
        Subject = subject;
        ExpiresAt = expiresAt;
        IssuedAt = issuedAt;
        Nonce = nonce;
        HostedDomain = hostedDomain;
        Email = email;
        EmailVerified = emailVerified;
        GivenName = givenName;
        FamilyName = familyName;
    }

    /// <summary>Gets the <c>iss</c> claim.</summary>
    public string? Issuer { get; }

    /// <summary>Gets the <c>aud</c> claim as a list; empty when missing.</summary>
    public IReadOnlyList<string> Audiences { get; }

    /// <summary>Gets the <c>azp</c> claim.</summary>
    public string? AuthorizedParty { get; }

    /// <summary>Gets the <c>sub</c> claim, Google's stable id of the person.</summary>
    public string? Subject { get; }

    /// <summary>Gets the <c>exp</c> claim.</summary>
    public DateTimeOffset? ExpiresAt { get; }

    /// <summary>Gets the <c>iat</c> claim.</summary>
    public DateTimeOffset? IssuedAt { get; }

    /// <summary>Gets the <c>nonce</c> claim.</summary>
    public string? Nonce { get; }

    /// <summary>Gets the <c>hd</c> claim, the Google Workspace domain of the account.</summary>
    public string? HostedDomain { get; }

    /// <summary>Gets the <c>email</c> claim.</summary>
    public string? Email { get; }

    /// <summary>Gets a value indicating whether Google asserts that the email is verified.</summary>
    public bool EmailVerified { get; }

    /// <summary>Gets the <c>given_name</c> claim.</summary>
    public string? GivenName { get; }

    /// <summary>Gets the <c>family_name</c> claim.</summary>
    public string? FamilyName { get; }

    /// <summary>Reads the claims from a decoded payload.</summary>
    /// <param name="payload">The payload JSON.</param>
    /// <param name="claims">The claims, or <see langword="null"/> when the payload is not a JSON object of the expected types.</param>
    /// <returns><see langword="true"/> when the payload was read.</returns>
    public static bool TryRead(byte[] payload, out IdTokenClaims? claims)
    {
        claims = null;
        try
        {
            using var document = JsonDocument.Parse(payload);
            var root = document.RootElement;
            if (root.ValueKind != JsonValueKind.Object)
            {
                return false;
            }

            if (!TryReadAudiences(root, out var audiences)
                || !TryReadTime(root, "exp", out var expiresAt)
                || !TryReadTime(root, "iat", out var issuedAt))
            {
                return false;
            }

            claims = new IdTokenClaims(
                Text(root, "iss"),
                audiences,
                Text(root, "azp"),
                Text(root, "sub"),
                expiresAt,
                issuedAt,
                Text(root, "nonce"),
                Text(root, "hd"),
                Text(root, "email"),
                IsTrue(root, "email_verified"),
                Text(root, "given_name"),
                Text(root, "family_name"));
            return true;
        }
        catch (JsonException)
        {
            return false;
        }
    }

    /// <summary>Reads a string claim.</summary>
    /// <param name="root">The payload object.</param>
    /// <param name="name">The claim name.</param>
    /// <returns>The value, or <see langword="null"/> when missing or not a string.</returns>
    private static string? Text(JsonElement root, string name)
    {
        return root.TryGetProperty(name, out var value) && value.ValueKind == JsonValueKind.String ? value.GetString() : null;
    }

    /// <summary>Reads a boolean claim that some issuers send as the text <c>"true"</c>.</summary>
    /// <param name="root">The payload object.</param>
    /// <param name="name">The claim name.</param>
    /// <returns><see langword="true"/> only for JSON <c>true</c> or the text <c>true</c> in any case.</returns>
    private static bool IsTrue(JsonElement root, string name)
    {
        if (!root.TryGetProperty(name, out var value))
        {
            return false;
        }

        return value.ValueKind switch
        {
            JsonValueKind.True => true,
            JsonValueKind.String => string.Equals(value.GetString(), "true", StringComparison.OrdinalIgnoreCase),
            _ => false,
        };
    }

    /// <summary>Reads the audience claim, a string or an array of strings.</summary>
    /// <param name="root">The payload object.</param>
    /// <param name="audiences">The audiences; empty when missing.</param>
    /// <returns><see langword="false"/> when the claim has another type.</returns>
    private static bool TryReadAudiences(JsonElement root, out IReadOnlyList<string> audiences)
    {
        audiences = [];
        if (!root.TryGetProperty("aud", out var aud))
        {
            return true;
        }

        if (aud.ValueKind == JsonValueKind.String)
        {
            audiences = [aud.GetString() ?? string.Empty];
            return true;
        }

        if (aud.ValueKind != JsonValueKind.Array)
        {
            return false;
        }

        var list = new List<string>();
        foreach (var item in aud.EnumerateArray())
        {
            if (item.ValueKind != JsonValueKind.String)
            {
                return false;
            }

            list.Add(item.GetString() ?? string.Empty);
        }

        audiences = list;
        return true;
    }

    /// <summary>Reads a NumericDate claim (seconds since the Unix epoch).</summary>
    /// <param name="root">The payload object.</param>
    /// <param name="name">The claim name.</param>
    /// <param name="time">The time, or <see langword="null"/> when missing.</param>
    /// <returns><see langword="false"/> when the claim is present but not a number in range.</returns>
    private static bool TryReadTime(JsonElement root, string name, out DateTimeOffset? time)
    {
        time = null;
        if (!root.TryGetProperty(name, out var value))
        {
            return true;
        }

        if (value.ValueKind != JsonValueKind.Number || !value.TryGetDouble(out var seconds))
        {
            return false;
        }

        // A NumericDate may carry a fraction; anything outside DateTimeOffset's range is refused.
        const double MaxSeconds = 253402300799d;
        if (double.IsNaN(seconds) || seconds < 0 || seconds > MaxSeconds)
        {
            return false;
        }

        time = DateTimeOffset.FromUnixTimeSeconds((long)Math.Floor(seconds));
        return true;
    }
}
