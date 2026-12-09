using System.Runtime.InteropServices;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using Unmark.App.Core;
using Unmark.App.Helpers;
using Unmark.App.Services;
using Unmark.Client;

namespace Unmark.App.ViewModels;

public sealed partial class SettingsViewModel : PageViewModel
{
    [ObservableProperty] public partial string ConnectionText { get; set; } = "";
    [ObservableProperty] public partial string PipePath { get; set; } = "";
    [ObservableProperty] public partial string ProtocolText { get; set; } = "";
    [ObservableProperty] public partial string ServiceVersionText { get; set; } = "";
    [ObservableProperty] public partial string ServerTimeText { get; set; } = "";
    [ObservableProperty] public partial string AccessText { get; set; } = "";
    [ObservableProperty] public partial string LastErrorText { get; set; } = "";

    public UpdateService Updates => AppServices.Updates;

    public string AppVersion { get; } = typeof(SettingsViewModel).Assembly.GetName().Version?.ToString(3) ?? "0.1.2";
    public string AppVersionText => Loc.Format("About_Version", AppVersion);
    public string RuntimeText { get; } = Loc.Format("About_Runtime", RuntimeInformation.FrameworkDescription, RuntimeInformation.OSDescription, RuntimeInformation.ProcessArchitecture);

    // ---- language ----

    /// <summary>Choices in <see cref="AppLanguages.All"/> order; each language is named in its own language.</summary>
    public string[] LanguageNames { get; } = [Loc.Get("Settings_LanguageSystem"), "English", "简体中文"];

    [ObservableProperty, NotifyPropertyChangedFor(nameof(NeedsRestart))]
    public partial int LanguageIndex { get; set; } = Math.Max(0, Array.IndexOf(AppLanguages.All, AppLanguages.Normalize(UserSettings.Current.Language)));

    /// <summary>The saved language differs from the one this window was started with.</summary>
    public bool NeedsRestart => AppLanguages.All[Math.Clamp(LanguageIndex, 0, AppLanguages.All.Length - 1)] != UserSettings.StartupLanguage;

    partial void OnLanguageIndexChanged(int value)
    {
        if (value < 0 || value >= AppLanguages.All.Length) return;
        UserSettings.Current.Language = AppLanguages.All[value];
        UserSettings.Save();
    }

    [RelayCommand]
    private void RestartApp()
    {
        if (!AppRestart.Restart()) AppLog.Warn("Restart requested, but Unmark could not start a new instance.");
    }

    // ---- connection ----

    public void Update()
    {
        var c = Service;
        ConnectionText = Format.Enum("Connection", c.State.ToString());
        PipePath = c.PipePath;
        LastErrorText = c.LastConnectError ?? "";
        if (c.Ping is { } p)
        {
            ProtocolText = p.ProtocolVersion.ToString(System.Globalization.CultureInfo.CurrentCulture);
            ServiceVersionText = p.ServiceVersion;
            ServerTimeText = Format.Time(p.ServerTime);
            AccessText = p.ClientIsAdmin == true ? Loc.Get("Settings_AccessAdmin")
                : p.ClientAuthorized == true ? Loc.Get("Settings_AccessAuthorized") : Loc.Get("Settings_AccessStandard");
        }
        else
        {
            ProtocolText = ServiceVersionText = ServerTimeText = AccessText = Loc.Get("Settings_NotConnected");
        }
    }

    [RelayCommand]
    private async Task ReconnectAsync(CancellationToken ct)
    {
        ClearError();
        IsBusy = true;
        try { await Service.TryConnectAsync(ct); }
        finally { IsBusy = false; Update(); }
    }
}
