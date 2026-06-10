namespace SuperScanner.Core.Consent;

/// <summary>
/// Tracks the consent the user has explicitly granted this session and gates
/// every privileged operation. Nothing in the engine touches the filesystem
/// or network without first passing through <see cref="EnsureAllowed"/>.
/// </summary>
public sealed class ConsentManager
{
    private readonly object _lock = new();

    public ConsentLevel Granted { get; private set; } = ConsentLevel.None;

    /// <summary>Raised whenever the granted level changes, so a UI can reflect it.</summary>
    public event Action<ConsentLevel>? Changed;

    public void Grant(ConsentLevel level)
    {
        lock (_lock)
        {
            Granted = level;
        }
        Changed?.Invoke(level);
    }

    public void Revoke() => Grant(ConsentLevel.None);

    public bool Allows(ConsentLevel required) => Granted >= required;

    /// <summary>Throws <see cref="ConsentDeniedException"/> if the required level was not granted.</summary>
    public void EnsureAllowed(ConsentLevel required)
    {
        if (!Allows(required))
            throw new ConsentDeniedException(required, Granted);
    }
}

public sealed class ConsentDeniedException : Exception
{
    public ConsentLevel Required { get; }
    public ConsentLevel Granted { get; }

    public ConsentDeniedException(ConsentLevel required, ConsentLevel granted)
        : base($"This operation requires consent level '{required}', but only '{granted}' was granted.")
    {
        Required = required;
        Granted = granted;
    }
}
