namespace Unmark.App.Core;

/// <summary>
/// Display-only registry path shortening: keys in the current user's own hive (HKU\&lt;SID&gt;\… or HKEY_USERS\&lt;SID&gt;\…)
/// read as HKCU\…, and the user's classes hive (&lt;SID&gt;_Classes) as HKCU\Software\Classes\…. Never use the result
/// for anything sent to the service.
/// </summary>
public static class RegistryDisplay
{
    private static readonly string[] UserHivePrefixes = [@"HKU\", @"HKEY_USERS\"];

    public static string ToDisplay(string? path, string? currentUserSid)
    {
        if (string.IsNullOrEmpty(path) || string.IsNullOrEmpty(currentUserSid)) return path ?? "";
        foreach (var prefix in UserHivePrefixes)
        {
            if (!path.StartsWith(prefix, StringComparison.OrdinalIgnoreCase)) continue;
            var rest = path[prefix.Length..];
            if (TryStrip(rest, currentUserSid + "_Classes", out var classes))
            {
                return classes.Length == 0 ? @"HKCU\Software\Classes" : @"HKCU\Software\Classes\" + classes;
            }
            if (TryStrip(rest, currentUserSid, out var tail))
            {
                return tail.Length == 0 ? "HKCU" : @"HKCU\" + tail;
            }
            return path;
        }
        return path;
    }

    /// <summary>Matches "&lt;segment&gt;" or "&lt;segment&gt;\tail" exactly (SIDs compare case-insensitively).</summary>
    private static bool TryStrip(string rest, string segment, out string tail)
    {
        tail = "";
        if (!rest.StartsWith(segment, StringComparison.OrdinalIgnoreCase)) return false;
        if (rest.Length == segment.Length) return true;
        if (rest[segment.Length] != '\\') return false;
        tail = rest[(segment.Length + 1)..];
        return true;
    }
}
