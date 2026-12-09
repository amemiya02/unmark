using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Security.Principal;
using Microsoft.Win32.SafeHandles;
using Windows.Win32;
using Windows.Win32.Foundation;
using Windows.Win32.Security;
using Windows.Win32.System.Threading;

namespace Unmark.Client;

/// <summary>Status of the registered UnmarkSvc Windows service as reported by the Service Control Manager.</summary>
public enum WindowsServiceState
{
    Unknown = 0,
    NotInstalled = 1,
    Stopped = 2,
    StartPending = 3,
    StopPending = 4,
    Running = 5,
    ContinuePending = 6,
    PausePending = 7,
    Paused = 8,
}

/// <summary>What a client found out about the pipe server; <see cref="ServerVerifier.Evaluate"/> decides on it.</summary>
/// <param name="Pid">GetNamedPipeServerProcessId.</param>
/// <param name="ProcessImage">The server's image path; null when OpenProcess was denied (always so for the LocalSystem
/// service and a non-elevated caller).</param>
/// <param name="ProcessUserSid">The user of the server's token, when readable.</param>
/// <param name="ServicePid">SCM: the process of the running UnmarkSvc service; null when it is not running.</param>
/// <param name="ServiceBinaryPath">SCM: the service's lpBinaryPathName.</param>
/// <param name="ServiceAccount">SCM: the service's lpServiceStartName.</param>
public sealed record ServerFacts(
    uint Pid,
    string? ProcessImage,
    string? ProcessUserSid,
    uint? ServicePid,
    string? ServiceBinaryPath,
    string? ServiceAccount);

/// <summary>
/// Anti pipe-squatting check, run on a freshly connected pipe before any data is sent:
/// the server PID must be the PID the Service Control Manager reports for the running
/// UnmarkSvc service (a squatter cannot fake that), its image must be unmark-service.exe and it must run
/// as LocalSystem. Windows never lets a standard or UAC-filtered token open a service process (not even with
/// PROCESS_QUERY_LIMITED_INFORMATION), so for such callers the image and the account come from the service's SCM
/// configuration, which the PID match ties to the pipe server.
/// </summary>
public static class ServerVerifier
{
    public const string ExpectedImageName = "unmark-service.exe";
    public const string ServiceName = "UnmarkSvc";
    private const string LocalSystemSid = "S-1-5-18";
    private const int ErrorAccessDenied = 5;
    private const int ErrorServiceDoesNotExist = 1060;
    private const uint ServiceRunningState = 4; // SERVICE_RUNNING

    public static void Verify(PipeStream pipe)
    {
        if (!PInvoke.GetNamedPipeServerProcessId(pipe.SafePipeHandle, out var pid))
        {
            throw new ServerIdentityException(
                $"Could not determine the pipe server process (error {Marshal.GetLastWin32Error()}).");
        }
        Evaluate(GatherFacts(pid));
    }

    /// <summary>
    /// The decision (pure). In order: the SCM anchor (pipe server PID == service PID); the image file name, from the
    /// process or, when the process could not be opened and only with the anchor, from the SCM configuration;
    /// LocalSystem, from the token or else from the SCM account.
    /// </summary>
    /// <param name="requireRegisteredService">Always true in the app; false only to test the decision without the anchor.</param>
    public static void Evaluate(ServerFacts facts, bool requireRegisteredService = true)
    {
        if (requireRegisteredService)
        {
            if (facts.ServicePid is not { } servicePid)
            {
                throw new ServerIdentityException($"The {ServiceName} service is not running; refusing to talk to the pipe.");
            }
            if (servicePid != facts.Pid)
            {
                throw new ServerIdentityException(
                    $"The pipe is served by process {facts.Pid}, but the {ServiceName} service runs as process {servicePid}. Refusing to talk to it.");
            }
        }

        var image = facts.ProcessImage;
        if (image is null)
        {
            if (!requireRegisteredService)
            {
                throw new ServerIdentityException(
                    $"Cannot inspect pipe server process {facts.Pid} (access denied) and no registered service vouches for it; refusing to connect.");
            }
            image = ImageFromServiceBinaryPath(facts.ServiceBinaryPath) ?? throw new ServerIdentityException(
                $"Cannot determine the executable of the {ServiceName} service from its configuration ('{facts.ServiceBinaryPath}'). Refusing to talk to it.");
        }
        if (!IsExpectedImage(image))
        {
            throw new ServerIdentityException(
                $"The pipe is served by '{image}', not {ExpectedImageName}. Refusing to talk to it.");
        }

        if (facts.ProcessUserSid is { } sid)
        {
            if (!string.Equals(sid, LocalSystemSid, StringComparison.OrdinalIgnoreCase))
            {
                throw new ServerIdentityException(
                    $"The pipe server '{image}' is running as {sid}, not LocalSystem. Refusing to talk to it.");
            }
        }
        else if (!requireRegisteredService)
        {
            throw new ServerIdentityException(
                $"Cannot read the account of pipe server process {facts.Pid} and no registered service vouches for it; refusing to connect.");
        }
        else if (!IsLocalSystemAccount(facts.ServiceAccount))
        {
            // The token of a SYSTEM process is unreadable for standard users (always): the account the service is
            // configured to run as decides, and only the anchor makes that configuration the server's.
            throw new ServerIdentityException(
                $"The {ServiceName} service is configured to run as '{facts.ServiceAccount}', not LocalSystem. Refusing to talk to it.");
        }
    }

    /// <summary>
    /// The executable of an SCM lpBinaryPathName: the text inside the first pair of quotes, or (unquoted) everything up to
    /// the first whitespace. Null for empty, unterminated, relative or otherwise malformed values.
    /// </summary>
    public static string? ImageFromServiceBinaryPath(string? binaryPath)
    {
        if (string.IsNullOrEmpty(binaryPath))
        {
            return null;
        }
        string image;
        if (binaryPath[0] == '"')
        {
            var close = binaryPath.IndexOf('"', 1);
            if (close < 0)
            {
                return null;
            }
            image = binaryPath[1..close];
        }
        else
        {
            var end = binaryPath.IndexOfAny([' ', '\t']);
            image = end < 0 ? binaryPath : binaryPath[..end];
            if (image.Contains('"'))
            {
                return null;
            }
        }
        return image.Length > 0 && Path.IsPathFullyQualified(image) ? image : null;
    }

    /// <summary>
    /// True when the service start name is LocalSystem (case-insensitive); the same spellings as the C++ client:
    /// LocalSystem, .\LocalSystem and NT AUTHORITY\SYSTEM.
    /// </summary>
    public static bool IsLocalSystemAccount(string? startName) =>
        startName?.Trim() is { } name &&
        (string.Equals(name, "LocalSystem", StringComparison.OrdinalIgnoreCase) ||
         string.Equals(name, @".\LocalSystem", StringComparison.OrdinalIgnoreCase) ||
         string.Equals(name, @"NT AUTHORITY\SYSTEM", StringComparison.OrdinalIgnoreCase));

    /// <summary>True when the file name of <paramref name="imagePath"/> is unmark-service.exe (case-insensitive).</summary>
    public static bool IsExpectedImage(string imagePath) =>
        string.Equals(Path.GetFileName(imagePath), ExpectedImageName, StringComparison.OrdinalIgnoreCase);

    /// <summary>Collects the facts <see cref="Evaluate"/> decides on; only OS failures throw here.</summary>
    private static ServerFacts GatherFacts(uint pid)
    {
        var servicePid = QueryServicePid();
        if (servicePid != pid)
        {
            return new ServerFacts(pid, null, null, servicePid, null, null); // rejected by Evaluate; a squatter is never inspected
        }
        var (binaryPath, account) = QueryServiceConfig();
        var (image, sid) = QueryProcess(pid);
        return new ServerFacts(pid, image, sid, servicePid, binaryPath, account);
    }

    /// <summary>The process of the running UnmarkSvc service, or null when it is not running.</summary>
    private static unsafe uint? QueryServicePid()
    {
        const uint SC_MANAGER_CONNECT = 0x0001;
        const uint SERVICE_QUERY_STATUS = 0x0004;
        using var scm = PInvoke.OpenSCManager(null, null, SC_MANAGER_CONNECT);
        if (scm.IsInvalid)
        {
            throw new ServerIdentityException($"Cannot open the Service Control Manager (error {Marshal.GetLastWin32Error()}).");
        }
        using var service = PInvoke.OpenService(scm, ServiceName, SERVICE_QUERY_STATUS);
        if (service.IsInvalid)
        {
            throw new ServerIdentityException(
                $"The {ServiceName} service is not installed (error {Marshal.GetLastWin32Error()}); refusing to talk to the pipe.");
        }
        var status = default(Windows.Win32.System.Services.SERVICE_STATUS_PROCESS);
        var bytes = new Span<byte>(&status, sizeof(Windows.Win32.System.Services.SERVICE_STATUS_PROCESS));
        if (!PInvoke.QueryServiceStatusEx(service, Windows.Win32.System.Services.SC_STATUS_TYPE.SC_STATUS_PROCESS_INFO, bytes, out _))
        {
            throw new ServerIdentityException($"Cannot query the {ServiceName} service (error {Marshal.GetLastWin32Error()}).");
        }
        return RunningServicePid((uint)status.dwCurrentState, status.dwProcessId);
    }

    /// <summary>
    /// The PID to trust from SERVICE_STATUS_PROCESS: only that of a RUNNING service (as the C++ client does). A service
    /// in START_PENDING may not own its pipe yet: it creates the first instance exclusively and fails to start when a
    /// squatter holds the name, so while it is pending a squatter's instance can carry a reused PID equal to the service's.
    /// </summary>
    public static uint? RunningServicePid(uint currentState, uint processId) =>
        currentState == ServiceRunningState && processId != 0 ? processId : null;

    /// <summary>Maps SERVICE_STATUS_PROCESS.dwCurrentState (1..7) to <see cref="WindowsServiceState"/>.</summary>
    public static WindowsServiceState ServiceStateFromStatus(uint currentState) => currentState switch
    {
        1 => WindowsServiceState.Stopped,
        2 => WindowsServiceState.StartPending,
        3 => WindowsServiceState.StopPending,
        4 => WindowsServiceState.Running,
        5 => WindowsServiceState.ContinuePending,
        6 => WindowsServiceState.PausePending,
        7 => WindowsServiceState.Paused,
        _ => WindowsServiceState.Unknown,
    };

    /// <summary>Best-effort SCM query for UnmarkSvc's current state (readable by standard users); never throws.</summary>
    public static unsafe WindowsServiceState QueryServiceState()
    {
        const uint SC_MANAGER_CONNECT = 0x0001;
        const uint SERVICE_QUERY_STATUS = 0x0004;
        using var scm = PInvoke.OpenSCManager(null, null, SC_MANAGER_CONNECT);
        if (scm.IsInvalid)
        {
            return WindowsServiceState.Unknown;
        }
        using var service = PInvoke.OpenService(scm, ServiceName, SERVICE_QUERY_STATUS);
        if (service.IsInvalid)
        {
            return Marshal.GetLastWin32Error() == ErrorServiceDoesNotExist
                ? WindowsServiceState.NotInstalled
                : WindowsServiceState.Unknown;
        }
        var status = default(Windows.Win32.System.Services.SERVICE_STATUS_PROCESS);
        var bytes = new Span<byte>(&status, sizeof(Windows.Win32.System.Services.SERVICE_STATUS_PROCESS));
        if (!PInvoke.QueryServiceStatusEx(service, Windows.Win32.System.Services.SC_STATUS_TYPE.SC_STATUS_PROCESS_INFO, bytes, out _))
        {
            return WindowsServiceState.Unknown;
        }
        return ServiceStateFromStatus((uint)status.dwCurrentState);
    }

    /// <summary>The service's configured binary (lpBinaryPathName) and account (lpServiceStartName); readable by standard users.</summary>
    private static unsafe (string BinaryPath, string Account) QueryServiceConfig()
    {
        const uint SC_MANAGER_CONNECT = 0x0001;
        const uint SERVICE_QUERY_CONFIG = 0x0001;
        using var scm = PInvoke.OpenSCManager(null, null, SC_MANAGER_CONNECT);
        if (scm.IsInvalid)
        {
            throw new ServerIdentityException($"Cannot open the Service Control Manager (error {Marshal.GetLastWin32Error()}).");
        }
        using var service = PInvoke.OpenService(scm, ServiceName, SERVICE_QUERY_CONFIG);
        if (service.IsInvalid)
        {
            throw new ServerIdentityException(
                $"Cannot read the configuration of the {ServiceName} service (error {Marshal.GetLastWin32Error()}); refusing to connect.");
        }
        PInvoke.QueryServiceConfig(service, null, 0, out var needed);
        if (needed == 0 || needed > 64 * 1024)
        {
            throw new ServerIdentityException($"Cannot query the {ServiceName} service configuration (error {Marshal.GetLastWin32Error()}).");
        }
        var buffer = new byte[needed];
        fixed (byte* b = buffer)
        {
            var config = (Windows.Win32.System.Services.QUERY_SERVICE_CONFIGW*)b;
            if (!PInvoke.QueryServiceConfig(service, config, needed, out _))
            {
                throw new ServerIdentityException($"Cannot query the {ServiceName} service configuration (error {Marshal.GetLastWin32Error()}).");
            }
            return (config->lpBinaryPathName.ToString(), config->lpServiceStartName.ToString());
        }
    }

    /// <summary>The server's image and token user; (null, null) when the process cannot be opened (access denied).</summary>
    private static (string? Image, string? UserSid) QueryProcess(uint pid)
    {
        using var process = PInvoke.OpenProcess_SafeHandle(PROCESS_ACCESS_RIGHTS.PROCESS_QUERY_LIMITED_INFORMATION, false, pid);
        if (process.IsInvalid)
        {
            var error = Marshal.GetLastWin32Error();
            if (error == ErrorAccessDenied)
            {
                return (null, null); // a non-elevated caller and a service process: the SCM facts must do
            }
            throw new ServerIdentityException($"Cannot inspect pipe server process {pid} (error {error}); refusing to connect.");
        }

        var buffer = new char[32768];
        uint size = (uint)buffer.Length;
        if (!PInvoke.QueryFullProcessImageName(process, PROCESS_NAME_FORMAT.PROCESS_NAME_WIN32, buffer, ref size))
        {
            throw new ServerIdentityException(
                $"Cannot read the image path of pipe server process {pid} (error {Marshal.GetLastWin32Error()}).");
        }
        return (new string(buffer, 0, (int)size), TryGetProcessUserSid(process)?.Value);
    }

    private static unsafe SecurityIdentifier? TryGetProcessUserSid(SafeHandle process)
    {
        if (!PInvoke.OpenProcessToken(process, TOKEN_ACCESS_MASK.TOKEN_QUERY, out SafeFileHandle token))
        {
            return null; // access denied for non-admin callers: the SCM account decides
        }
        using (token)
        {
            uint needed = 0;
            PInvoke.GetTokenInformation(token, TOKEN_INFORMATION_CLASS.TokenUser, null, 0, out needed);
            if (needed == 0 || needed > 4096)
            {
                return null;
            }
            var buf = new byte[needed];
            fixed (byte* b = buf)
            {
                if (!PInvoke.GetTokenInformation(token, TOKEN_INFORMATION_CLASS.TokenUser, b, needed, out needed))
                {
                    return null;
                }
                var user = (TOKEN_USER*)b;
                return new SecurityIdentifier((IntPtr)user->User.Sid.Value);
            }
        }
    }
}
