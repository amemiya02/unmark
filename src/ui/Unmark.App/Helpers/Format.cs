using System.Globalization;
using System.Security.Principal;
using System.Text.Json;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Media;
using Unmark.App.Core;

namespace Unmark.App.Helpers;

/// <summary>Formatting helpers (culture- and language-aware); also used as static function bindings from XAML (x:Bind).</summary>
public static class Format
{
    public static string Bytes(long? bytes)
    {
        if (bytes is null) return "";
        double v = bytes.Value;
        string[] units = ["B", "KB", "MB", "GB", "TB"];
        var i = 0;
        while (v >= 1024 && i < units.Length - 1) { v /= 1024; i++; }
        return i == 0 ? Loc.Format("Size_Bytes", bytes.Value) : Loc.Format("Size_Units", v.ToString("0.#", CultureInfo.CurrentCulture), units[i]);
    }

    public static string Time(DateTimeOffset? t) =>
        t is null || t.Value == default ? "" : t.Value.ToLocalTime().ToString("g", CultureInfo.CurrentCulture);

    /// <summary>Fallback for wire values without a translation: "partially_uninstalled" -> "Partially uninstalled".</summary>
    public static string Title(string? snake) =>
        string.IsNullOrEmpty(snake) ? "" : char.ToUpperInvariant(snake[0]) + snake[1..].Replace('_', ' ');

    /// <summary>
    /// Localized text for a wire enumeration value: resource "Enum_&lt;kind&gt;_&lt;value&gt;" (e.g. Enum_State_completed), or
    /// <see cref="Title"/> for values this version does not know yet.
    /// </summary>
    public static string Enum(string kind, string? value) =>
        string.IsNullOrEmpty(value) ? "" : Loc.TryGet($"Enum_{kind}_{value}") ?? Title(value);

    public static string Compact(JsonElement? e, int max = 240)
    {
        if (e is not { } v || v.ValueKind is JsonValueKind.Null or JsonValueKind.Undefined) return "";
        var s = v.GetRawText();
        return s.Length <= max ? s : s[..max] + "...";
    }

    public static string Duration(long seconds)
    {
        var t = TimeSpan.FromSeconds(seconds);
        return t.TotalDays >= 1
            ? Loc.Format("Duration_Days", (int)t.TotalDays, t.Hours, t.Minutes)
            : Loc.Format("Duration_Hours", (int)t.TotalHours, t.Minutes, t.Seconds);
    }

    private static readonly Lazy<string?> CurrentUserSid = new(() =>
    {
        try { return WindowsIdentity.GetCurrent().User?.Value; }
        catch (System.Security.SecurityException) { return null; }
    });

    /// <summary>Display form of a path: the current user's own hive (HKU\&lt;SID&gt;\…) reads as HKCU\…. Display only.</summary>
    public static string RegistryPath(string? path) => RegistryDisplay.ToDisplay(path, CurrentUserSid.Value);

    private static readonly System.Collections.Concurrent.ConcurrentDictionary<string, string> ServerTextCache = new(StringComparer.Ordinal);

    /// <summary>
    /// Free text from the service (reasons, results, progress notes) with its known fixed phrases translated
    /// (<see cref="Core.ServerText"/>); everything else as sent. Display only: never send the result back.
    /// </summary>
    public static string ServerText(string? text)
    {
        if (string.IsNullOrEmpty(text)) return "";
        if (ServerTextCache.TryGetValue(text, out var cached)) return cached;
        var translated = Core.ServerText.Translate(text, Loc.TryGet);
        if (ServerTextCache.Count < 4096) ServerTextCache[text] = translated; // reasons repeat a lot in large plans
        return translated;
    }

    // ---- x:Bind helpers ----

    public static Visibility Vis(bool b) => b ? Visibility.Visible : Visibility.Collapsed;
    public static Visibility VisNot(bool b) => b ? Visibility.Collapsed : Visibility.Visible;
    public static Visibility VisText(string? s) => string.IsNullOrEmpty(s) ? Visibility.Collapsed : Visibility.Visible;
    public static Microsoft.UI.Xaml.Controls.InfoBarSeverity ChainSeverity(bool valid) =>
        valid ? Microsoft.UI.Xaml.Controls.InfoBarSeverity.Success : Microsoft.UI.Xaml.Controls.InfoBarSeverity.Error;
    public static bool Not(bool b) => !b;
    public static bool HasText(string? s) => !string.IsNullOrEmpty(s);
    public static bool NotNull(object? o) => o is not null;
    public static bool Positive(int n) => n > 0;

    private static Brush? Res(string key) =>
        Application.Current.Resources.TryGetValue(key, out var v) ? v as Brush : null;

    public static Brush? ConfidenceBrush(string? confidence) => Res(confidence switch
    {
        "high" => "SystemFillColorSuccessBackgroundBrush",
        "medium" => "SystemFillColorCautionBackgroundBrush",
        _ => "SystemFillColorCriticalBackgroundBrush",
    });

    public static Brush? OutcomeBrush(string? outcome) => Res(outcome switch
    {
        "success" => "SystemFillColorSuccessBackgroundBrush",
        "failure" => "SystemFillColorCriticalBackgroundBrush",
        "warning" or "scheduled_reboot" => "SystemFillColorCautionBackgroundBrush",
        _ => "SystemFillColorNeutralBackgroundBrush",
    });
}
