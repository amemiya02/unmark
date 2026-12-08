using System.Globalization;
using Unmark.App.Core;

namespace Unmark.App.Services;

/// <summary>The user's settings (settings.json) and the UI language chosen for this run.</summary>
public static class UserSettings
{
    private static readonly object Gate = new();

    public static AppSettings Current { get; } = Load();

    /// <summary>The language setting applied at startup; a different <see cref="AppSettings.Language"/> needs a restart.</summary>
    public static string StartupLanguage { get; private set; } = AppLanguages.System;

    private static AppSettings Load()
    {
        var s = SettingsStore.Load(SettingsStore.DefaultPath, out var error);
        if (error is not null) AppLog.Error("Could not read settings; using defaults", error);
        return s;
    }

    public static void Save()
    {
        try
        {
            lock (Gate) SettingsStore.Save(Current, SettingsStore.DefaultPath);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            AppLog.Error("Could not save settings", ex);
        }
    }

    /// <summary>
    /// Applies the language setting. Must run before any resource is loaded (before App.InitializeComponent): MRT Core
    /// and XAML x:Uid read the override when they first load resources, and for unpackaged apps it is not persisted.
    /// </summary>
    public static void ApplyLanguageAtStartup()
    {
        StartupLanguage = AppLanguages.Normalize(Current.Language);
        if (AppLanguages.ResourceLanguage(StartupLanguage) is not { } tag) return; // follow the Windows display language
        try
        {
            Microsoft.Windows.Globalization.ApplicationLanguages.PrimaryLanguageOverride = tag;
        }
        catch (Exception ex)
        {
            AppLog.Error($"Could not apply the UI language override '{tag}'", ex);
            return;
        }
        if (AppLanguages.FormattingCulture(StartupLanguage) is { } name)
        {
            var culture = CultureInfo.GetCultureInfo(name);
            CultureInfo.DefaultThreadCurrentCulture = culture;
            CultureInfo.DefaultThreadCurrentUICulture = culture;
            CultureInfo.CurrentCulture = culture;
            CultureInfo.CurrentUICulture = culture;
        }
    }
}
