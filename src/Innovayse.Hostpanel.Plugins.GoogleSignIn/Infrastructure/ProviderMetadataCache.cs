using Innovayse.Hostpanel.Plugins.GoogleSignIn.Domain;

namespace Innovayse.Hostpanel.Plugins.GoogleSignIn.Infrastructure;

/// <summary>
/// Keeps the discovery document and the signing keys for the life of the plugin, so a sign-in normally makes one call to
/// Google (the code exchange). Keys are read again when they are older than <see cref="KeyLifetime"/>, or when a token
/// names an unknown key, but never more often than <see cref="MinKeyRefreshInterval"/>.
/// </summary>
internal sealed class ProviderMetadataCache
{
    /// <summary>How long the discovery document is kept.</summary>
    public static readonly TimeSpan MetadataLifetime = TimeSpan.FromHours(24);

    /// <summary>How long a key set is kept before it is read again.</summary>
    public static readonly TimeSpan KeyLifetime = TimeSpan.FromHours(1);

    /// <summary>The shortest time between two reads of the key set, so unknown key ids cannot flood Google.</summary>
    public static readonly TimeSpan MinKeyRefreshInterval = TimeSpan.FromMinutes(1);

    /// <summary>Lets one caller at a time read or replace the cached values. It never allocates a wait handle, so it needs no disposal.</summary>
    private readonly SemaphoreSlim _gate = new(1, 1);

    /// <summary>The cached discovery addresses, or <see langword="null"/> before the first read.</summary>
    private ProviderMetadata? _metadata;

    /// <summary>When the discovery document was read.</summary>
    private DateTimeOffset _metadataReadAt;

    /// <summary>The cached keys, or <see langword="null"/> before the first read.</summary>
    private SigningKeySet? _keys;

    /// <summary>When the keys were read.</summary>
    private DateTimeOffset _keysReadAt;

    /// <summary>Gives the discovery addresses, reading them when none are cached or they are stale.</summary>
    /// <param name="fetch">Reads the discovery document.</param>
    /// <param name="now">The current time.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <returns>The addresses.</returns>
    public async Task<ProviderMetadata> GetMetadataAsync(
        Func<CancellationToken, Task<ProviderMetadata>> fetch, DateTimeOffset now, CancellationToken ct)
    {
        await _gate.WaitAsync(ct);
        try
        {
            if (_metadata is null || now - _metadataReadAt >= MetadataLifetime)
            {
                _metadata = await fetch(ct);
                _metadataReadAt = now;
            }

            return _metadata;
        }
        finally
        {
            _gate.Release();
        }
    }

    /// <summary>Gives the signing keys, reading them when none are cached, they are stale, or a refresh is asked for.</summary>
    /// <param name="fetch">Reads the key set.</param>
    /// <param name="refresh">True when a token named a key the cached set does not hold.</param>
    /// <param name="now">The current time.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <returns>The keys.</returns>
    public async Task<SigningKeySet> GetKeysAsync(
        Func<CancellationToken, Task<SigningKeySet>> fetch, bool refresh, DateTimeOffset now, CancellationToken ct)
    {
        await _gate.WaitAsync(ct);
        try
        {
            var age = now - _keysReadAt;
            var fresh = _keys is not null && (refresh ? age < MinKeyRefreshInterval : age < KeyLifetime);
            if (!fresh)
            {
                _keys = await fetch(ct);
                _keysReadAt = now;
            }

            return _keys ?? SigningKeySet.Empty;
        }
        finally
        {
            _gate.Release();
        }
    }
}
