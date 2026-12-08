using System.Globalization;

namespace Unmark.App.Core;

/// <summary>
/// Semantic version (MAJOR.MINOR.PATCH[-prerelease][+build]) as used by release tags ("v0.2.0").
/// Build metadata is accepted and ignored; precedence follows semver.org section 11.
/// </summary>
public readonly record struct SemVer(int Major, int Minor, int Patch, string? Prerelease = null) : IComparable<SemVer>
{
    public bool IsPrerelease => !string.IsNullOrEmpty(Prerelease);

    /// <summary>Parses "1.2.3", "v1.2.3", "1.2.3-rc.1" or "1.2.3+build"; rejects anything else (including leading zeros).</summary>
    public static bool TryParse(string? text, out SemVer version)
    {
        version = default;
        if (string.IsNullOrWhiteSpace(text)) return false;
        var s = text.Trim();
        if (s[0] is 'v' or 'V') s = s[1..];

        var plus = s.IndexOf('+');
        if (plus >= 0)
        {
            if (!ValidIdentifiers(s[(plus + 1)..], numericRules: false)) return false;
            s = s[..plus];
        }
        string? pre = null;
        var dash = s.IndexOf('-');
        if (dash >= 0)
        {
            pre = s[(dash + 1)..];
            if (!ValidIdentifiers(pre, numericRules: true)) return false;
            s = s[..dash];
        }

        var parts = s.Split('.');
        if (parts.Length != 3) return false;
        if (!TryNumber(parts[0], out var major) || !TryNumber(parts[1], out var minor) || !TryNumber(parts[2], out var patch)) return false;
        version = new SemVer(major, minor, patch, pre);
        return true;
    }

    private static bool TryNumber(string s, out int value)
    {
        value = 0;
        if (s.Length == 0 || (s.Length > 1 && s[0] == '0') || !s.All(char.IsAsciiDigit)) return false;
        return int.TryParse(s, NumberStyles.None, CultureInfo.InvariantCulture, out value);
    }

    private static bool ValidIdentifiers(string s, bool numericRules)
    {
        if (s.Length == 0) return false;
        foreach (var id in s.Split('.'))
        {
            if (id.Length == 0 || !id.All(c => char.IsAsciiLetterOrDigit(c) || c == '-')) return false;
            if (numericRules && id.Length > 1 && id[0] == '0' && id.All(char.IsAsciiDigit)) return false;
        }
        return true;
    }

    public int CompareTo(SemVer other)
    {
        var c = Major.CompareTo(other.Major);
        if (c == 0) c = Minor.CompareTo(other.Minor);
        if (c == 0) c = Patch.CompareTo(other.Patch);
        return c != 0 ? c : ComparePrerelease(Prerelease, other.Prerelease);
    }

    private static int ComparePrerelease(string? a, string? b)
    {
        var hasA = !string.IsNullOrEmpty(a);
        var hasB = !string.IsNullOrEmpty(b);
        if (!hasA || !hasB) return hasA == hasB ? 0 : hasA ? -1 : 1; // a release ranks above any of its prereleases
        var x = a!.Split('.');
        var y = b!.Split('.');
        for (var i = 0; i < Math.Min(x.Length, y.Length); i++)
        {
            var xNum = x[i].All(char.IsAsciiDigit);
            var yNum = y[i].All(char.IsAsciiDigit);
            int c;
            if (xNum && yNum)
            {
                c = x[i].Length != y[i].Length ? x[i].Length.CompareTo(y[i].Length) : string.CompareOrdinal(x[i], y[i]);
            }
            else
            {
                c = xNum ? -1 : yNum ? 1 : string.CompareOrdinal(x[i], y[i]);
            }
            if (c != 0) return Math.Sign(c);
        }
        return x.Length.CompareTo(y.Length);
    }

    public static bool operator <(SemVer a, SemVer b) => a.CompareTo(b) < 0;
    public static bool operator >(SemVer a, SemVer b) => a.CompareTo(b) > 0;
    public static bool operator <=(SemVer a, SemVer b) => a.CompareTo(b) <= 0;
    public static bool operator >=(SemVer a, SemVer b) => a.CompareTo(b) >= 0;

    /// <summary>"1.2.3" or "1.2.3-rc.1" (no leading "v").</summary>
    public override string ToString() =>
        string.Create(CultureInfo.InvariantCulture, $"{Major}.{Minor}.{Patch}") + (IsPrerelease ? "-" + Prerelease : "");

    /// <summary>Version of the running app (assembly version, e.g. 0.1.0).</summary>
    public static SemVer FromAssembly(System.Reflection.Assembly assembly)
    {
        var v = assembly.GetName().Version ?? new Version(0, 0, 0);
        return new SemVer(v.Major, v.Minor, Math.Max(0, v.Build));
    }
}
