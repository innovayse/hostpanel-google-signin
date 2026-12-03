namespace Innovayse.Hostpanel.Plugins.GoogleSignIn.Domain.Enums;

/// <summary>How a call to Google failed. Values are explicit and only ever appended.</summary>
public enum GoogleFailureKind
{
    /// <summary>Google could not be reached, timed out, or answered a server error or a rate limit.</summary>
    Unavailable = 1,

    /// <summary>Google refused the grant (for example <c>invalid_grant</c>: a code that is expired, used or not ours).</summary>
    GrantRefused = 2,

    /// <summary>Google refused the client credentials (<c>invalid_client</c> or <c>unauthorized_client</c>).</summary>
    ClientRefused = 3,

    /// <summary>Google answered something that is not the documented JSON document.</summary>
    UnreadableAnswer = 4,
}
