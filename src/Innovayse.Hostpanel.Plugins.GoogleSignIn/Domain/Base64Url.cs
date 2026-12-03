namespace Innovayse.Hostpanel.Plugins.GoogleSignIn.Domain;

/// <summary>The base64url encoding without padding (RFC 7515, section 2) that JSON Web Tokens and JSON Web Keys use.</summary>
public static class Base64Url
{
    /// <summary>Decodes base64url text.</summary>
    /// <param name="text">The text, without padding; standard base64 characters (<c>+</c>, <c>/</c>, <c>=</c>) are refused.</param>
    /// <param name="bytes">The decoded bytes, or an empty array when the text is not base64url.</param>
    /// <returns><see langword="true"/> when the text decoded.</returns>
    public static bool TryDecode(string? text, out byte[] bytes)
    {
        bytes = [];
        if (text is null)
        {
            return false;
        }

        foreach (var c in text)
        {
            // Only the base64url alphabet; padding and the standard alphabet's + and / are not base64url.
            var allowed = c is (>= 'A' and <= 'Z') or (>= 'a' and <= 'z') or (>= '0' and <= '9') or '-' or '_';
            if (!allowed)
            {
                return false;
            }
        }

        if (text.Length % 4 == 1)
        {
            return false;
        }

        var standard = text.Replace('-', '+').Replace('_', '/');
        standard = standard.PadRight(standard.Length + ((4 - (standard.Length % 4)) % 4), '=');
        try
        {
            bytes = Convert.FromBase64String(standard);
            return true;
        }
        catch (FormatException)
        {
            bytes = [];
            return false;
        }
    }
}
