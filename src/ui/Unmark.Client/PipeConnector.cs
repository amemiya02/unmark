using System.IO.Pipes;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;
using Windows.Win32;
using Windows.Win32.Storage.FileSystem;

namespace Unmark.Client;

/// <summary>
/// Opens the service pipe with explicit access rights. The server DACL grants clients only
/// FILE_GENERIC_READ | FILE_WRITE_DATA and withholds FILE_APPEND_DATA (= FILE_CREATE_PIPE_INSTANCE), so the
/// GENERIC_WRITE that NamedPipeClientStream requests would be denied.
/// </summary>
internal static class PipeConnector
{
    // FILE_READ_DATA | FILE_WRITE_DATA | FILE_READ_ATTRIBUTES | SYNCHRONIZE
    private const uint DesiredAccess = 0x00000001 | 0x00000002 | 0x00000080 | 0x00100000;
    private const uint FlagOverlapped = 0x40000000;
    private const uint SecuritySqosPresent = 0x00100000;
    private const uint SecurityIdentification = 0x00010000;
    private const int ErrorFileNotFound = 2;
    private const int ErrorAccessDenied = 5;
    private const int ErrorPipeBusy = 231;

    public static async Task<NamedPipeClientStream> OpenAsync(string pipeName, TimeSpan timeout, CancellationToken ct)
    {
        var path = @"\\.\pipe\" + pipeName;
        var deadline = DateTime.UtcNow + timeout;
        while (true)
        {
            ct.ThrowIfCancellationRequested();
            var handle = PInvoke.CreateFile(path, DesiredAccess, 0, null, FILE_CREATION_DISPOSITION.OPEN_EXISTING,
                (FILE_FLAGS_AND_ATTRIBUTES)(FlagOverlapped | SecuritySqosPresent | SecurityIdentification), null);
            if (!handle.IsInvalid)
            {
                var safe = new SafePipeHandle(handle.DangerousGetHandle(), ownsHandle: true);
                handle.SetHandleAsInvalid(); // ownership moved
                return new NamedPipeClientStream(PipeDirection.InOut, isAsync: true, isConnected: true, safe);
            }

            var error = Marshal.GetLastWin32Error();
            var remaining = deadline - DateTime.UtcNow;
            if (remaining <= TimeSpan.Zero)
            {
                throw new TimeoutException($"Timed out opening {path} (last error {error}).");
            }
            switch (error)
            {
                case ErrorPipeBusy:
                    // All instances are busy: block (off the UI thread) until one is free, then retry.
                    var wait = (uint)Math.Min(remaining.TotalMilliseconds, 500);
                    await Task.Run(() => PInvoke.WaitNamedPipe(path, wait), ct).ConfigureAwait(false);
                    break;
                case ErrorFileNotFound:
                    await Task.Delay((int)Math.Min(remaining.TotalMilliseconds, 100), ct).ConfigureAwait(false);
                    break;
                case ErrorAccessDenied:
                    throw new UnauthorizedAccessException($"Access to {path} was denied.");
                default:
                    throw new IOException($"Could not open {path} (error {error}).", new System.ComponentModel.Win32Exception(error));
            }
        }
    }
}
