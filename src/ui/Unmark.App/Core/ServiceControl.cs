using Unmark.Client;

namespace Unmark.App.Core;

public enum ServiceStartOutcome
{
    Started,
    AlreadyRunning,
    AccessDenied,
    Disabled,
    NotInstalled,
    Failed,
}

/// <summary>Pure rules for starting the registered UnmarkSvc Windows service on demand through System32\sc.exe.</summary>
public static class ServiceControl
{
    public const string ServiceName = ServerVerifier.ServiceName;
    public const string ScExeName = "sc.exe";
    /// <summary>ShellExecute error when the user declines the UAC prompt.</summary>
    public const int ErrorCancelled = InstallLayout.ErrorCancelled;
    public const int ErrorAccessDenied = 5;
    public const int ErrorServiceAlreadyRunning = 1056;
    public const int ErrorServiceDisabled = 1058;
    public const int ErrorServiceDoesNotExist = 1060;

    /// <summary>Absolute path to System32\sc.exe; rejects relative or empty directories.</summary>
    public static string ScPath(string systemDirectory)
    {
        if (string.IsNullOrWhiteSpace(systemDirectory) || !Path.IsPathFullyQualified(systemDirectory))
        {
            throw new ArgumentException("System directory must be a fully qualified path.", nameof(systemDirectory));
        }
        return Path.Combine(Path.TrimEndingDirectorySeparator(Path.GetFullPath(systemDirectory)), ScExeName);
    }

    /// <summary>Fixed argument list for starting UnmarkSvc through sc.exe.</summary>
    public static string StartArguments() => $"start {ServiceName}";

    /// <summary>True only when the real service pipe is disconnected because UnmarkSvc is stopped.</summary>
    public static bool CanOfferStart(bool isConnected, bool isDevPipe, WindowsServiceState serviceState) =>
        !isConnected && !isDevPipe && serviceState == WindowsServiceState.Stopped;

    /// <summary>Classifies sc.exe's Win32 exit code from "sc.exe start UnmarkSvc".</summary>
    public static ServiceStartOutcome ClassifyExitCode(int exitCode) => exitCode switch
    {
        0 => ServiceStartOutcome.Started,
        ErrorServiceAlreadyRunning => ServiceStartOutcome.AlreadyRunning,
        ErrorAccessDenied => ServiceStartOutcome.AccessDenied,
        ErrorServiceDisabled => ServiceStartOutcome.Disabled,
        ErrorServiceDoesNotExist => ServiceStartOutcome.NotInstalled,
        _ => ServiceStartOutcome.Failed,
    };

    /// <summary>Resource key for a failed start outcome, or null when the service started or was already running.</summary>
    public static string? OutcomeMessageKey(ServiceStartOutcome outcome) => outcome switch
    {
        ServiceStartOutcome.AccessDenied => "ServiceStart_AccessDenied",
        ServiceStartOutcome.Disabled => "ServiceStart_Disabled",
        ServiceStartOutcome.NotInstalled => "ServiceStart_NotInstalled",
        ServiceStartOutcome.Failed => "ServiceStart_Failed",
        _ => null,
    };
}
