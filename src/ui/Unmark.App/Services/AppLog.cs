using System.Diagnostics;

namespace Unmark.App.Services;

/// <summary>Best-effort diagnostics: System.Diagnostics.Trace plus a daily file under %LOCALAPPDATA%\Unmark\logs.</summary>
public static class AppLog
{
    private static readonly object Gate = new();

    public static string LogDirectory { get; } =
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Unmark", "logs");

    public static void Error(string context, Exception? ex)
    {
        var line = $"{DateTime.Now:yyyy-MM-dd HH:mm:ss.fff} ERROR {context}: {ex}";
        Trace.TraceError(line);
        Append(line);
    }

    public static void Warn(string message)
    {
        var line = $"{DateTime.Now:yyyy-MM-dd HH:mm:ss.fff} WARN  {message}";
        Trace.TraceWarning(line);
        Append(line);
    }

    public static void Info(string message)
    {
        var line = $"{DateTime.Now:yyyy-MM-dd HH:mm:ss.fff} INFO  {message}";
        Trace.TraceInformation(line);
        Append(line);
    }

    private static void Append(string line)
    {
        try
        {
            lock (Gate)
            {
                Directory.CreateDirectory(LogDirectory);
                File.AppendAllText(Path.Combine(LogDirectory, $"unmark-{DateTime.Now:yyyyMMdd}.log"), line + Environment.NewLine);
            }
        }
        catch (Exception) { /* logging must never throw */ }
    }
}
