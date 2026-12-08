using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Security.Principal;
using Microsoft.Win32.SafeHandles;
using Windows.Win32;
using Windows.Win32.Foundation;
using Windows.Win32.Security;
using Windows.Win32.System.Threading;

namespace Unmark.Client;

/// <summary>
/// Anti pipe-squatting check, run on a freshly connected pipe before any data is sent:
/// the server PID must be the PID the Service Control Manager reports for the running
/// UnmarkSvc service (a squatter cannot fake that), its image must be unmark-service.exe and it must run
/// as LocalSystem (from its token when readable, otherwise from the service configuration).
/// </summary>
public static class ServerVerifier
{
    public const string ExpectedImageName = "unmark-service.exe";
    public const string ServiceName = "UnmarkSvc";

    public static void Verify(PipeStream pipe)
    {
        if (!PInvoke.GetNamedPipeServerProcessId(pipe.SafePipeHandle, out var pid))
        {
            throw new ServerIdentityException(
                $"Could not determine the pipe server process (error {Marshal.GetLastWin32Error()}).");
        }
        VerifyRegisteredService(pid);
        VerifyProcess(pid);
    }

    /// <summary>The pipe server must be the process of the running UnmarkSvc service.</summary>
    public static unsafe void VerifyRegisteredService(uint pid)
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
        if (status.dwProcessId == 0 || status.dwProcessId != pid)
        {
            throw new ServerIdentityException(
                $"The pipe is served by process {pid}, but the {ServiceName} service runs as process {status.dwProcessId}. Refusing to talk to it.");
        }
    }

    public static unsafe void VerifyProcess(uint pid)
    {
        using var process = PInvoke.OpenProcess_SafeHandle(PROCESS_ACCESS_RIGHTS.PROCESS_QUERY_LIMITED_INFORMATION, false, pid);
        if (process.IsInvalid)
        {
            throw new ServerIdentityException(
                $"Cannot inspect pipe server process {pid} (error {Marshal.GetLastWin32Error()}); refusing to connect.");
        }

        var buffer = new char[32768];
        uint size = (uint)buffer.Length;
        if (!PInvoke.QueryFullProcessImageName(process, PROCESS_NAME_FORMAT.PROCESS_NAME_WIN32, buffer, ref size))
        {
            throw new ServerIdentityException(
                $"Cannot read the image path of pipe server process {pid} (error {Marshal.GetLastWin32Error()}).");
        }
        var image = new string(buffer, 0, (int)size);
        if (!IsExpectedImage(image))
        {
            throw new ServerIdentityException(
                $"The pipe is served by '{image}', not {ExpectedImageName}. Refusing to talk to it.");
        }

        var sid = TryGetProcessUserSid(process);
        if (sid is null)
        {
            // The token of a SYSTEM process is unreadable for standard users (always): ask the SCM which account the
            // service is configured to run as instead.
            VerifyServiceAccount();
        }
        else if (!sid.IsWellKnown(WellKnownSidType.LocalSystemSid))
        {
            throw new ServerIdentityException(
                $"The pipe server '{image}' is running as {sid.Value}, not LocalSystem. Refusing to talk to it.");
        }
    }

    /// <summary>The service's configured account (lpServiceStartName) must be LocalSystem.</summary>
    public static unsafe void VerifyServiceAccount()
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
            var account = config->lpServiceStartName.ToString();
            if (!IsLocalSystemAccount(account))
            {
                throw new ServerIdentityException(
                    $"The {ServiceName} service is configured to run as '{account}', not LocalSystem. Refusing to talk to it.");
            }
        }
    }

    /// <summary>True when the service start name is LocalSystem (case-insensitive).</summary>
    public static bool IsLocalSystemAccount(string? startName) =>
        string.Equals(startName?.Trim(), "LocalSystem", StringComparison.OrdinalIgnoreCase);

    /// <summary>True when the file name of <paramref name="imagePath"/> is unmark-service.exe (case-insensitive).</summary>
    public static bool IsExpectedImage(string imagePath) =>
        string.Equals(Path.GetFileName(imagePath), ExpectedImageName, StringComparison.OrdinalIgnoreCase);

    private static unsafe SecurityIdentifier? TryGetProcessUserSid(SafeHandle process)
    {
        if (!PInvoke.OpenProcessToken(process, TOKEN_ACCESS_MASK.TOKEN_QUERY, out SafeFileHandle token))
        {
            return null; // access denied for non-admin callers: rely on the image check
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
