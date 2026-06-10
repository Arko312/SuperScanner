namespace SuperScanner.Core.Consent;

/// <summary>
/// Layered, opt-in permission levels. The scanner performs NO file access until
/// the user explicitly grants at least <see cref="UserFiles"/>. Each higher level
/// is a separate, explicit grant — never assumed, never silent.
/// </summary>
public enum ConsentLevel
{
    /// <summary>Nothing is accessed. Default state on launch.</summary>
    None = 0,

    /// <summary>Scan only files the current user can already read. No elevation.</summary>
    UserFiles = 1,

    /// <summary>Full-disk scan including system files. Requires admin/root elevation.</summary>
    FullDisk = 2,

    /// <summary>Real-time kernel interception (future, optional). Heavily disclosed opt-in.</summary>
    Kernel = 3,
}
