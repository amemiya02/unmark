using System.Text.Json;
using System.Text.Json.Serialization;

namespace Unmark.App.Core;

/// <summary>Per-user app settings, stored in %LOCALAPPDATA%\Unmark\settings.json (unpackaged: no ApplicationData).</summary>
public sealed class AppSettings
{
    /// <summary>One of <see cref="AppLanguages"/> values.</summary>
    public string Language { get; set; } = AppLanguages.System;
    public bool CheckForUpdates { get; set; } = true;
    public DateTimeOffset? LastUpdateCheckUtc { get; set; }
    /// <summary>Version (without "v") the user chose to skip; no banner is shown for it.</summary>
    public string? SkippedVersion { get; set; }
}

[JsonSourceGenerationOptions(
    PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase,
    WriteIndented = true,
    PropertyNameCaseInsensitive = true)]
[JsonSerializable(typeof(AppSettings))]
public sealed partial class SettingsJsonContext : JsonSerializerContext;

public static class SettingsStore
{
    public static string DefaultPath { get; } =
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Unmark", "settings.json");

    /// <summary>Reads the settings; a missing or unreadable file yields defaults (the error is returned for logging).</summary>
    public static AppSettings Load(string path, out Exception? error)
    {
        error = null;
        try
        {
            if (!File.Exists(path)) return new AppSettings();
            var s = JsonSerializer.Deserialize(File.ReadAllText(path), SettingsJsonContext.Default.AppSettings) ?? new AppSettings();
            s.Language = AppLanguages.Normalize(s.Language);
            return s;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException)
        {
            error = ex;
            return new AppSettings();
        }
    }

    /// <summary>Writes atomically: a temp file in the same folder, flushed, then renamed over the old file.</summary>
    public static void Save(AppSettings settings, string path)
    {
        var dir = Path.GetDirectoryName(path)!;
        Directory.CreateDirectory(dir);
        var temp = Path.Combine(dir, $".{Path.GetFileName(path)}.{Environment.ProcessId}.tmp");
        try
        {
            using (var fs = new FileStream(temp, FileMode.Create, FileAccess.Write, FileShare.None))
            {
                JsonSerializer.Serialize(fs, settings, SettingsJsonContext.Default.AppSettings);
                fs.Flush(flushToDisk: true);
            }
            File.Move(temp, path, overwrite: true); // MoveFileEx(REPLACE_EXISTING): readers see the old or the new file
        }
        catch
        {
            try { File.Delete(temp); } catch (IOException) { } catch (UnauthorizedAccessException) { }
            throw;
        }
    }
}

/// <summary>UI languages the app ships. Resource languages are BCP-47 tags matching the Strings\&lt;tag&gt; folders.</summary>
public static class AppLanguages
{
    public const string System = "system";
    public const string English = "en-US";
    public const string ChineseSimplified = "zh-Hans";

    public static readonly string[] All = [System, English, ChineseSimplified];

    public static string Normalize(string? value) =>
        All.FirstOrDefault(l => string.Equals(l, value?.Trim(), StringComparison.OrdinalIgnoreCase)) ?? System;

    /// <summary>The PrimaryLanguageOverride for a setting, or null to follow Windows.</summary>
    public static string? ResourceLanguage(string? setting) => Normalize(setting) switch
    {
        English => English,
        ChineseSimplified => ChineseSimplified,
        _ => null,
    };

    /// <summary>The specific culture used for dates and numbers for a setting, or null to keep the Windows formats.</summary>
    public static string? FormattingCulture(string? setting) => Normalize(setting) switch
    {
        English => "en-US",
        ChineseSimplified => "zh-CN",
        _ => null,
    };
}
