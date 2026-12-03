using Innovayse.Hostpanel.Plugins.GoogleSignIn.Domain.Enums;

namespace Innovayse.Hostpanel.Plugins.GoogleSignIn.Domain.Exceptions;

/// <summary>
/// A failed call to Google. The message names the operation, the kind and the HTTP status only: never a code, a secret,
/// a token or a response body.
/// </summary>
public sealed class GoogleApiException : Exception
{
    /// <summary>Initializes a new instance of the <see cref="GoogleApiException"/> class.</summary>
    /// <param name="operation">The operation that failed, such as <c>exchange code</c>.</param>
    /// <param name="kind">How it failed.</param>
    /// <param name="status">The HTTP status, or <see langword="null"/> when no answer came.</param>
    public GoogleApiException(string operation, GoogleFailureKind kind, int? status = null)
        : base(BuildMessage(operation, kind, status))
    {
        Operation = operation;
        Kind = kind;
        Status = status;
    }

    /// <summary>Gets the operation that failed.</summary>
    public string Operation { get; }

    /// <summary>Gets how the call failed.</summary>
    public GoogleFailureKind Kind { get; }

    /// <summary>Gets the HTTP status, or <see langword="null"/> when no answer came.</summary>
    public int? Status { get; }

    /// <summary>Builds the message from the safe parts only.</summary>
    /// <param name="operation">The operation.</param>
    /// <param name="kind">The kind.</param>
    /// <param name="status">The HTTP status, or <see langword="null"/>.</param>
    /// <returns>The message.</returns>
    private static string BuildMessage(string operation, GoogleFailureKind kind, int? status)
    {
        return status is { } code
            ? $"Google: {operation} failed ({kind}, HTTP {code})."
            : $"Google: {operation} failed ({kind}).";
    }
}
