using Innovayse.Hostpanel.Plugins.GoogleSignIn.Domain;

namespace Innovayse.Hostpanel.Plugins.GoogleSignIn.Tests.Domain;

/// <summary>Decoding base64url.</summary>
public sealed class Base64UrlTests
{
    /// <summary>Unpadded base64url with both URL-safe characters decodes.</summary>
    [Fact]
    public void TryDecode_UrlSafeText_Decodes()
    {
        Assert.True(Base64Url.TryDecode("-_8", out var bytes));
        Assert.Equal(new byte[] { 0xFB, 0xFF }, bytes);
    }

    /// <summary>Padding, the standard alphabet, an impossible length and null are refused.</summary>
    /// <param name="text">The text.</param>
    [Theory]
    [InlineData("AQ==")]
    [InlineData("+/8")]
    [InlineData("A")]
    [InlineData(null)]
    public void TryDecode_NotBase64Url_IsRefused(string? text)
    {
        Assert.False(Base64Url.TryDecode(text, out var bytes));
        Assert.Empty(bytes);
    }
}
