using System.Globalization;
using Microsoft.Windows.ApplicationModel.Resources;
using Unmark.App.Services;

namespace Unmark.App.Helpers;

/// <summary>
/// Localized strings from Strings\&lt;language&gt;\Resources.resw (MRT Core). The language follows
/// Microsoft.Windows.Globalization.ApplicationLanguages.PrimaryLanguageOverride, which App sets before the first lookup.
/// </summary>
public static class Loc
{
    private static readonly Lazy<ResourceLoader> Loader = new(() => new ResourceLoader());

    /// <summary>The string for <paramref name="key"/>; the key itself when it is missing (logged), so the gap is visible.</summary>
    public static string Get(string key) => TryGet(key) ?? Missing(key);

    /// <summary>The string for <paramref name="key"/>, or null when there is no such resource.</summary>
    public static string? TryGet(string key)
    {
        try
        {
            var s = Loader.Value.GetString(key);
            return string.IsNullOrEmpty(s) ? null : s;
        }
        catch (Exception ex) when (ex is System.Runtime.InteropServices.COMException or ArgumentException)
        {
            return null; // MRT Core reports a missing resource as an error
        }
    }

    /// <summary>string.Format with the current culture over the localized pattern.</summary>
    public static string Format(string key, params object?[] args) => string.Format(CultureInfo.CurrentCulture, Get(key), args);

    /// <summary>
    /// Count-dependent text: "&lt;key&gt;_One" when <paramref name="count"/> is 1, otherwise "&lt;key&gt;_Other". The count is {0};
    /// further arguments follow as {1}, {2}… (languages without plural forms use the same text for both keys).
    /// </summary>
    public static string Plural(string key, long count, params object?[] args) =>
        Format(key + (count == 1 ? "_One" : "_Other"), [count, .. args]);

    /// <summary>
    /// Joins sentences: a space between them, except after full-width punctuation (Chinese text needs none).
    /// Empty parts are skipped.
    /// </summary>
    public static string Sentences(params string?[] parts)
    {
        var sb = new System.Text.StringBuilder();
        foreach (var part in parts)
        {
            if (string.IsNullOrEmpty(part)) continue;
            if (sb.Length > 0 && sb[^1] is not ('。' or '！' or '？' or '）' or '：' or '\n')) sb.Append(' ');
            sb.Append(part);
        }
        return sb.ToString();
    }

    private static string Missing(string key)
    {
        AppLog.Warn($"Missing string resource '{key}'.");
        return key;
    }
}
