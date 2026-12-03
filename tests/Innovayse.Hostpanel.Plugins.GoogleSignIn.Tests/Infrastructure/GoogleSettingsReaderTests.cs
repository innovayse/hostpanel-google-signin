using Innovayse.Hostpanel.Plugins.GoogleSignIn.Infrastructure.Configuration;
using Innovayse.Hostpanel.Plugins.GoogleSignIn.Tests.Support;
using Microsoft.Extensions.Configuration;

namespace Innovayse.Hostpanel.Plugins.GoogleSignIn.Tests.Infrastructure;

/// <summary>Reading and checking the settings.</summary>
public sealed class GoogleSettingsReaderTests
{
    /// <summary>Builds a reader on valid settings with some changed.</summary>
    /// <param name="changes">The settings to change; a <see langword="null"/> value removes one.</param>
    /// <returns>The reader.</returns>
    private static GoogleSettingsReader Reader(params (string Key, string? Value)[] changes)
    {
        var settings = new Dictionary<string, string?>
        {
            ["client_id"] = GoogleSamples.ClientId,
            ["client_secret"] = GoogleSamples.ClientSecret,
        };
        foreach (var (key, value) in changes)
        {
            settings[key] = value;
        }

        var configuration = new ConfigurationBuilder()
            .AddInMemoryCollection(settings.Select(s => new KeyValuePair<string, string?>("integration:google-signin:" + s.Key, s.Value)))
            .Build();
        return new GoogleSettingsReader(configuration);
    }

    /// <summary>Valid settings read; the domain is optional and is kept in lower case.</summary>
    [Fact]
    public void ReadClient_ValidSettings_AreRead()
    {
        var plain = Reader().ReadClient();
        var withDomain = Reader(("hosted_domain", " Example.COM ")).ReadClient();

        Assert.Equal(GoogleSamples.ClientId, plain.ClientId);
        Assert.Equal(GoogleSamples.ClientSecret, plain.ClientSecret);
        Assert.Null(plain.HostedDomain);
        Assert.Equal("example.com", withDomain.HostedDomain);
    }

    /// <summary>A bad setting fails with a message that never echoes the value, and the options never print the secret.</summary>
    /// <param name="key">The setting.</param>
    /// <param name="value">The bad value.</param>
    [Theory]
    [InlineData("client_id", null)]
    [InlineData("client_id", "with space-secretish")]
    [InlineData("client_secret", null)]
    [InlineData("hosted_domain", "bad_domain!value")]
    public void ReadClient_BadValue_FailsWithoutEchoingIt(string key, string? value)
    {
        var ex = Assert.Throws<InvalidOperationException>(() => Reader((key, value)).ReadClient());

        if (value is not null)
        {
            Assert.DoesNotContain(value, ex.Message, StringComparison.Ordinal);
        }

        Assert.DoesNotContain(GoogleSamples.ClientSecret, ex.Message, StringComparison.Ordinal);
        Assert.False(Reader((key, value)).TryReadClient(out var options));
        Assert.Null(options);
    }

    /// <summary>The options type prints no secret.</summary>
    [Fact]
    public void Options_ToString_HoldsNoSecret()
    {
        Assert.DoesNotContain(GoogleSamples.ClientSecret, Reader().ReadClient().ToString(), StringComparison.Ordinal);
    }
}
