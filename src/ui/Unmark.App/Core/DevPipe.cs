#if UNMARK_DEV_HARNESS
namespace Unmark.App.Core;

/// <summary>
/// Developer harness only (MSBuild property UnmarkDevHarness, on in Debug, off in Release; Release builds do not contain
/// this type): UNMARK_DEV_PIPE names a "unmark-service.exe --console --sandbox" pipe to use instead of the real service.
/// </summary>
public static class DevPipe
{
    public const string EnvironmentVariable = "UNMARK_DEV_PIPE";
    private const string PipePrefix = @"\\.\pipe\";
    private const string RequiredNamePrefix = "unmark-dev-";

    /// <summary>Returns the pipe name (without \\.\pipe\) when <paramref name="value"/> is a full \\.\pipe\unmark-dev-… path.</summary>
    public static bool TryParse(string? value, out string pipeName)
    {
        pipeName = "";
        var v = value?.Trim();
        if (string.IsNullOrEmpty(v) || !v.StartsWith(PipePrefix + RequiredNamePrefix, StringComparison.OrdinalIgnoreCase)) return false;
        var name = v[PipePrefix.Length..];
        if (name.Length <= RequiredNamePrefix.Length || name.Length > 200 || name.Any(c => char.IsControl(c) || c is '\\' or '/')) return false;
        pipeName = name;
        return true;
    }
}
#endif
