using System.ComponentModel;
using System.Diagnostics;
using Microsoft.UI.Xaml;

namespace Unmark.App.Services;

/// <summary>Restarts Unmark (language change) or hands over to a newly installed copy (update), then exits this one.</summary>
public static class AppRestart
{
    /// <summary>Starts this executable again and exits. Returns false (and keeps running) when the new process cannot start.</summary>
    public static bool Restart() => Environment.ProcessPath is { } exe && StartAndExit(exe);

    /// <summary>
    /// Starts <paramref name="exePath"/> without elevation (this process is never elevated, and UseShellExecute=false
    /// inherits its token) and exits this instance.
    /// </summary>
    public static bool StartAndExit(string exePath)
    {
        try
        {
            using var p = Process.Start(new ProcessStartInfo(exePath)
            {
                UseShellExecute = false,
                WorkingDirectory = Path.GetDirectoryName(exePath) ?? AppContext.BaseDirectory,
            });
            if (p is null) return false;
        }
        catch (Exception ex) when (ex is Win32Exception or InvalidOperationException or IOException)
        {
            AppLog.Error($"Could not start '{exePath}'", ex);
            return false;
        }
        Application.Current.Exit();
        return true;
    }
}
