namespace Innovayse.Hostpanel.Plugins.GoogleSignIn.Domain;

/// <summary>The provider's published signing keys, by key id, as read at one moment.</summary>
public sealed class SigningKeySet
{
    /// <summary>The keys by <c>kid</c>, compared exactly.</summary>
    private readonly Dictionary<string, SigningKey> _keys;

    /// <summary>Initializes a new instance of the <see cref="SigningKeySet"/> class.</summary>
    /// <param name="keys">The keys; a later key with the same id is ignored.</param>
    public SigningKeySet(IEnumerable<SigningKey> keys)
    {
        ArgumentNullException.ThrowIfNull(keys);
        _keys = new Dictionary<string, SigningKey>(StringComparer.Ordinal);
        foreach (var key in keys)
        {
            _keys.TryAdd(key.KeyId, key);
        }
    }

    /// <summary>Gets an empty set.</summary>
    public static SigningKeySet Empty { get; } = new([]);

    /// <summary>Gets the number of keys.</summary>
    public int Count => _keys.Count;

    /// <summary>Finds a key by id.</summary>
    /// <param name="keyId">The <c>kid</c> of a token header, or <see langword="null"/>.</param>
    /// <param name="key">The key, or <see langword="null"/> when none has that id.</param>
    /// <returns><see langword="true"/> when the key is in the set.</returns>
    public bool TryFind(string? keyId, out SigningKey? key)
    {
        key = null;
        if (keyId is null)
        {
            return false;
        }

        if (_keys.TryGetValue(keyId, out var found))
        {
            key = found;
            return true;
        }

        return false;
    }
}
