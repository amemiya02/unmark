using System.Text.RegularExpressions;

namespace Unmark.App.Core;

/// <summary>
/// Layout written by unmark-setup: %ProgramFiles%\Unmark\ holds unmark-setup.exe, unmark-service.exe,
/// unmark.exe and app\Unmark.exe (legacy 0.1.x used %ProgramFiles%\Unmark\&lt;version&gt;\);
/// HKLM\SOFTWARE\Unmark\Install "CurrentDir" names the active folder.
/// </summary>
public static partial class InstallLayout
{
    public const string SetupExeName = "unmark-setup.exe";
    public const string InstallKey = @"SOFTWARE\Unmark\Install";
    public const string CurrentDirValue = "CurrentDir";
    public const string CurrentVersionValue = "CurrentVersion";
    public const string PolicyKey = @"SOFTWARE\Unmark\Policy";
    public const string DisableUpdateCheckValue = "DisableUpdateCheck";
    /// <summary>ShellExecute error when the user declines the UAC prompt.</summary>
    public const int ErrorCancelled = 1223;

    /// <summary>%ProgramFiles%\Unmark, normalized.</summary>
    public static string Root(string programFiles) => Path.TrimEndingDirectorySeparator(Path.GetFullPath(Path.Combine(programFiles, "Unmark")));

    /// <summary>True when <paramref name="path"/> is strictly inside %ProgramFiles%\Unmark (case-insensitive, after normalizing).</summary>
    public static bool IsUnderRoot(string? path, string programFiles)
    {
        if (string.IsNullOrWhiteSpace(path)) return false;
        string full;
        try { full = Path.TrimEndingDirectorySeparator(Path.GetFullPath(path)); }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException) { return false; }
        return full.StartsWith(Root(programFiles) + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>True when <paramref name="path"/> is %ProgramFiles%\Unmark itself or strictly inside it (case-insensitive, after normalizing).</summary>
    public static bool IsAtOrUnderRoot(string? path, string programFiles)
    {
        if (string.IsNullOrWhiteSpace(path)) return false;
        string full;
        try { full = Path.TrimEndingDirectorySeparator(Path.GetFullPath(path)); }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException) { return false; }
        var root = Root(programFiles);
        return string.Equals(full, root, StringComparison.OrdinalIgnoreCase)
            || full.StartsWith(root + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>
    /// The installed updater next to this app (…\unmark-setup.exe for an app in %ProgramFiles%\Unmark\app\ or a
    /// legacy %ProgramFiles%\Unmark\&lt;version&gt;\app\), or null when the app does not run from %ProgramFiles%\Unmark.
    /// Existence is not checked.
    /// </summary>
    public static string? SetupPathFor(string appBaseDirectory, string programFiles)
    {
        if (!IsUnderRoot(appBaseDirectory, programFiles)) return null;
        var setup = Path.GetFullPath(Path.Combine(appBaseDirectory, "..", SetupExeName));
        return IsUnderRoot(setup, programFiles) ? setup : null;
    }

    /// <summary>CurrentDir\app\Unmark.exe when CurrentDir is %ProgramFiles%\Unmark (or a legacy subfolder inside it); otherwise null. Existence is not checked.</summary>
    public static string? AppExeFromCurrentDir(string? currentDir, string programFiles)
    {
        if (!IsAtOrUnderRoot(currentDir, programFiles)) return null;
        var exe = Path.GetFullPath(Path.Combine(currentDir!, "app", "Unmark.exe"));
        return IsUnderRoot(exe, programFiles) ? exe : null;
    }

    /// <summary>
    /// The installed app to hand over to after an update (or when a newer version is already installed): CurrentDir\app\Unmark.exe
    /// when CurrentDir is inside %ProgramFiles%\Unmark, the exe exists, CurrentVersion is a version of at least
    /// <paramref name="minimum"/>, and the installed app is not this very copy (<paramref name="appBaseDirectory"/>). Otherwise null.
    /// </summary>
    public static (string Exe, SemVer Version)? HandOverTarget(string? currentDir, string? currentVersion, SemVer minimum,
        string appBaseDirectory, string programFiles, Func<string, bool> fileExists)
    {
        if (!SemVer.TryParse(currentVersion, out var installed) || installed < minimum) return null;
        if (AppExeFromCurrentDir(currentDir, programFiles) is not { } exe || !fileExists(exe)) return null;
        string own;
        try { own = Path.TrimEndingDirectorySeparator(Path.GetFullPath(appBaseDirectory)); }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException) { return null; }
        if (string.Equals(Path.GetDirectoryName(exe), own, StringComparison.OrdinalIgnoreCase)) return null;
        return (exe, installed);
    }

    /// <summary>
    /// Exit codes after which the requested version may be installed after all: 0 (installed), 7 (an older updater's code
    /// for a late registration failure after the switch), 8 (already installed, e.g. by another copy of the app) and 9
    /// (installed with warnings). The app then looks at the install record instead of trusting the code alone.
    /// </summary>
    public static bool MayHaveInstalled(int exitCode) => exitCode is 0 or 7 or 8 or 9;

    // unmark-setup's own rule (src/setup/src/version.cpp): each part "0" or [1-9][0-9]*, at most 5 digits and 65535.
    [GeneratedRegex(@"\A(0|[1-9][0-9]{0,4})\.(0|[1-9][0-9]{0,4})\.(0|[1-9][0-9]{0,4})\z", RegexOptions.CultureInvariant)]
    private static partial Regex UpdateVersionPattern();

    /// <summary>The updater only accepts plain MAJOR.MINOR.PATCH (ASCII digits, no leading zeros, each part at most 65535).</summary>
    public static bool IsValidUpdateVersion(string? version) =>
        version is not null && UpdateVersionPattern().Match(version) is { Success: true } m
        && m.Groups.Values.Skip(1).All(g => int.Parse(g.Value, System.Globalization.CultureInfo.InvariantCulture) <= 65535);

    /// <summary>Arguments for "unmark-setup.exe update"; throws for an invalid version.</summary>
    public static string UpdateArguments(string version) =>
        IsValidUpdateVersion(version) ? $"update --version {version} --no-pause --launch" : throw new ArgumentException("Invalid version.", nameof(version));

    /// <summary>Resource key describing an unmark-setup exit code (see the updater contract in src/ui/README.md).</summary>
    public static string ExitCodeMessageKey(int exitCode) => exitCode switch
    {
        0 => "UpdateExit_Success",
        1 => "UpdateExit_Usage",
        2 => "UpdateExit_NotElevated",
        3 => "UpdateExit_Network",
        4 => "UpdateExit_Integrity",
        5 => "UpdateExit_Busy",
        6 => "UpdateExit_ServiceRestored",
        7 => "UpdateExit_InstallFailed",
        8 => "UpdateExit_UpToDate",
        9 => "UpdateExit_InstalledWithWarnings",
        _ => "UpdateExit_Unknown",
    };
}
