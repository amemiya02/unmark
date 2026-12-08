using System.ComponentModel;
using System.Diagnostics;
using System.Globalization;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using Microsoft.UI.Xaml.Controls;
using Microsoft.Win32;
using Unmark.App.Core;
using Unmark.App.Helpers;
using Unmark.Client;

namespace Unmark.App.Services;

public enum UpdateState { Idle, Checking, UpToDate, NoReleases, Available, Failed }

/// <summary>
/// Update checks against GitHub releases and "Update and restart" through the installed, elevated unmark-setup.exe.
/// This app never elevates itself: only the updater runs elevated (Windows asks first).
/// </summary>
public sealed partial class UpdateService : ObservableObject
{
    private static readonly Lazy<HttpClient> Http = new(() => UpdateChecker.CreateHttpClient());
    private static readonly string ProgramFiles = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
    private static readonly string SetupLogPath =
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "Unmark", "logs", "setup.log");
    private ReleaseInfo? _release;
    private bool _bannerDismissed;
    private UpdateCheckError _lastError;

    public UpdateService()
    {
        IsPolicyDisabled = ReadPolicyDisabled();
        SetupPath = InstallLayout.SetupPathFor(AppContext.BaseDirectory, ProgramFiles) is { } s && File.Exists(s) ? s : null;
        RefreshTexts();
    }

    public SemVer CurrentVersion { get; } = SemVer.FromAssembly(typeof(UpdateService).Assembly);
    public string CurrentVersionText => CurrentVersion.ToString();
    /// <summary>HKLM\SOFTWARE\Unmark\Policy DisableUpdateCheck = 1: GitHub is never contacted.</summary>
    public bool IsPolicyDisabled { get; }
    /// <summary>The installed updater next to this app, when this copy runs from %ProgramFiles%\Unmark\&lt;version&gt;\app.</summary>
    public string? SetupPath { get; }
    public bool CanInstallInPlace => SetupPath is not null;

    [ObservableProperty, NotifyPropertyChangedFor(nameof(IsAvailable), nameof(IsChecking), nameof(CanCheck), nameof(ShowInstallButton),
        nameof(ShowDownloadLink), nameof(ShowRestartIntoInstalled))]
    public partial UpdateState State { get; set; }

    [ObservableProperty, NotifyPropertyChangedFor(nameof(CanCheck), nameof(ShowInstallButton), nameof(IsIdleBanner), nameof(ShowRestartIntoInstalled))]
    public partial bool IsInstalling { get; set; }

    [ObservableProperty] public partial string LatestVersion { get; set; } = "";
    /// <summary>
    /// The version in HKLM\SOFTWARE\Unmark\Install when it is at least the latest release and not this copy (e.g. this is an
    /// older app from a kept previous version folder): the banner offers "restart into it" instead of an update. Else "".
    /// </summary>
    [ObservableProperty, NotifyPropertyChangedFor(nameof(IsInstalledNewer), nameof(ShowInstallButton), nameof(ShowDownloadLink),
        nameof(ShowRestartIntoInstalled))]
    public partial string InstalledNewerVersion { get; set; } = "";
    [ObservableProperty] public partial string StatusText { get; set; } = "";
    [ObservableProperty] public partial string LastCheckedText { get; set; } = "";
    [ObservableProperty] public partial string NotInstalledText { get; set; } = "";
    [ObservableProperty] public partial bool IsBannerOpen { get; set; }
    [ObservableProperty] public partial string BannerTitle { get; set; } = "";
    [ObservableProperty] public partial string BannerMessage { get; set; } = "";
    [ObservableProperty] public partial InfoBarSeverity BannerSeverity { get; set; } = InfoBarSeverity.Informational;
    /// <summary>Outcome of the last "Update and restart" attempt (cancelled, refused, updater error).</summary>
    [ObservableProperty] public partial string ResultText { get; set; } = "";
    [ObservableProperty] public partial InfoBarSeverity ResultSeverity { get; set; } = InfoBarSeverity.Informational;
    [ObservableProperty] public partial bool HasResult { get; set; }

    public bool IsAvailable => State == UpdateState.Available;
    public bool IsChecking => State == UpdateState.Checking;
    public bool CanCheck => !IsPolicyDisabled && !IsChecking && !IsInstalling;
    public bool IsInstalledNewer => InstalledNewerVersion.Length > 0;
    public bool ShowInstallButton => IsAvailable && CanInstallInPlace && !IsInstalling && !IsInstalledNewer;
    public bool ShowDownloadLink => IsAvailable && !CanInstallInPlace && !IsInstalledNewer;
    public bool ShowRestartIntoInstalled => IsAvailable && IsInstalledNewer && !IsInstalling;
    /// <summary>The banner shows its buttons (and can be closed) unless an update is being installed.</summary>
    public bool IsIdleBanner => !IsInstalling;
    public string ReleasePage => UpdateChecker.SafeReleasePage(_release);

    public bool AutoCheck
    {
        get => UserSettings.Current.CheckForUpdates;
        set
        {
            if (value == UserSettings.Current.CheckForUpdates) return;
            UserSettings.Current.CheckForUpdates = value;
            UserSettings.Save();
            OnPropertyChanged();
        }
    }

    partial void OnIsBannerOpenChanged(bool value)
    {
        if (!value && !IsInstalling) _bannerDismissed = true; // closed by the user: not again this session
    }

    partial void OnHasResultChanged(bool value)
    {
        if (!value) RefreshTexts(); // result dismissed in Settings: the banner goes back to its normal text
    }

    // ---- checking --------------------------------------------------------------------------

    /// <summary>Background check a few seconds after startup, at most once per 24 hours; failures are only logged.</summary>
    public async Task AutoCheckAsync()
    {
        if (IsPolicyDisabled)
        {
            AppLog.Info("Update checks are disabled by machine policy.");
            return;
        }
        if (!AutoCheck) return;
        var now = DateTimeOffset.UtcNow;
        if (UserSettings.Current.LastUpdateCheckUtc is { } last && last <= now && now - last < TimeSpan.FromHours(24)) return;
        await Task.Delay(TimeSpan.FromSeconds(5));
        await CheckCoreAsync(manual: false);
    }

    [RelayCommand]
    private Task CheckNowAsync() => CheckCoreAsync(manual: true);

    private async Task CheckCoreAsync(bool manual)
    {
        if (!CanCheck) return;
        var previous = State;
        State = UpdateState.Checking;
        RefreshTexts();
        UpdateCheckResult r;
        try
        {
            r = await UpdateChecker.CheckAsync(Http.Value, CurrentVersion);
        }
        catch (Exception ex) when (ex is InvalidOperationException or IOException)
        {
            AppLog.Error("Update check failed", ex);
            r = new UpdateCheckResult(UpdateCheckStatus.Failed, CurrentVersion, Error: UpdateCheckError.Network, Detail: ex.Message);
        }

        if (r.Status == UpdateCheckStatus.Failed)
        {
            AppLog.Warn($"Update check failed: {r.Error} {r.Detail}");
            _lastError = r.Error;
            State = manual ? UpdateState.Failed : previous; // automatic checks fail silently
            RefreshTexts();
            return;
        }

        UserSettings.Current.LastUpdateCheckUtc = DateTimeOffset.UtcNow;
        UserSettings.Save();
        _release = r.Release;
        OnPropertyChanged(nameof(ReleasePage));
        LatestVersion = r.Latest?.ToString() ?? "";
        State = r.Status switch
        {
            UpdateCheckStatus.UpdateAvailable => UpdateState.Available,
            UpdateCheckStatus.NoReleases => UpdateState.NoReleases,
            _ => UpdateState.UpToDate,
        };
        InstalledNewerVersion = State == UpdateState.Available && r.Latest is { } latest && FindInstalledApp(latest) is { } installed
            && installed.Version != CurrentVersion ? installed.Version.ToString() : "";
        if (State == UpdateState.Available)
        {
            AppLog.Info(IsInstalledNewer
                ? $"Unmark {InstalledNewerVersion} is installed (latest release {LatestVersion}, running {CurrentVersion})."
                : $"Unmark {LatestVersion} is available (running {CurrentVersion}).");
            if (!_bannerDismissed && !IsSkipped) IsBannerOpen = true;
        }
        RefreshTexts();
    }

    private bool IsSkipped => string.Equals(UserSettings.Current.SkippedVersion, LatestVersion, StringComparison.Ordinal);

    private void RefreshTexts()
    {
        StatusText = IsPolicyDisabled ? Loc.Get("Update_DisabledByPolicy") : State switch
        {
            UpdateState.Checking => Loc.Get("Update_Status_Checking"),
            UpdateState.UpToDate => Loc.Get("Update_Status_UpToDate"),
            UpdateState.NoReleases => Loc.Get("Update_Status_NoReleases"),
            UpdateState.Available when IsInstalledNewer => Loc.Format("Update_Status_InstalledNewer", InstalledNewerVersion, CurrentVersion),
            UpdateState.Available => Loc.Format(IsSkipped ? "Update_Status_AvailableSkipped" : "Update_Status_Available", LatestVersion),
            UpdateState.Failed => Loc.Format("Update_Status_Failed", ErrorText(_lastError)),
            _ => "",
        };
        LastCheckedText = UserSettings.Current.LastUpdateCheckUtc is { } t ? Format.Time(t) : Loc.Get("Update_NeverChecked");
        NotInstalledText = CanInstallInPlace ? "" : Loc.Get("Update_NotInstalledWithSetup");

        if (IsInstalling)
        {
            BannerTitle = Loc.Get("Update_Installing_Title");
            BannerMessage = Loc.Get("Update_Installing_Message");
            BannerSeverity = InfoBarSeverity.Informational;
            return;
        }
        BannerTitle = IsInstalledNewer ? Loc.Get("Update_InstalledNewer_Title") : Loc.Format("Update_Banner_Title", LatestVersion);
        BannerSeverity = HasResult ? ResultSeverity : InfoBarSeverity.Informational;
        BannerMessage = HasResult ? ResultText
            : IsInstalledNewer ? Loc.Format("Update_InstalledNewer_Message", InstalledNewerVersion, CurrentVersion)
            : !CanInstallInPlace ? NotInstalledText
            : _release?.PublishedAt is { } published
                ? Loc.Format("Update_Banner_Released", published.ToLocalTime().ToString("d", CultureInfo.CurrentCulture)) : "";
    }

    private static string ErrorText(UpdateCheckError e) => Loc.Get(e switch
    {
        UpdateCheckError.Timeout => "UpdateError_Timeout",
        UpdateCheckError.RateLimited => "UpdateError_RateLimited",
        UpdateCheckError.HttpStatus => "UpdateError_HttpStatus",
        UpdateCheckError.InvalidResponse => "UpdateError_InvalidResponse",
        _ => "UpdateError_Network",
    });

    // ---- banner actions --------------------------------------------------------------------

    [RelayCommand]
    private void SkipVersion()
    {
        if (LatestVersion.Length == 0) return;
        UserSettings.Current.SkippedVersion = LatestVersion;
        UserSettings.Save();
        IsBannerOpen = false;
        RefreshTexts();
    }

    [RelayCommand]
    private Task ShowReleaseNotesAsync() =>
        AppServices.Dialogs.ShowReleaseNotesAsync(Loc.Format("ReleaseNotes_Title", LatestVersion),
            string.IsNullOrWhiteSpace(_release?.Body) ? Loc.Get("ReleaseNotes_Empty") : _release!.Body!, ReleasePage);

    [RelayCommand]
    private void OpenReleasePage() => OpenUrl(ReleasePage);

    public static void OpenUrl(string url)
    {
        try { Process.Start(new ProcessStartInfo(url) { UseShellExecute = true })?.Dispose(); }
        catch (Exception ex) when (ex is Win32Exception or InvalidOperationException) { AppLog.Error($"Could not open {url}", ex); }
    }

    // ---- update and restart ----------------------------------------------------------------

    [RelayCommand]
    private async Task UpdateAndRestartAsync()
    {
        if (IsInstalling || !IsAvailable) return;
        var version = LatestVersion;
        if (!InstallLayout.IsValidUpdateVersion(version))
        {
            SetResult(Loc.Format("Update_InvalidVersion", version), InfoBarSeverity.Error);
            return;
        }
        if (SetupPath is not { } setup || !File.Exists(setup))
        {
            SetResult(Loc.Get("Update_NotInstalledWithSetup"), InfoBarSeverity.Warning);
            return;
        }
        if (await IsServiceBusyAsync())
        {
            SetResult(Loc.Get("Update_ServiceBusy"), InfoBarSeverity.Warning);
            return;
        }
        if (!await AppServices.Dialogs.ConfirmAsync(Loc.Get("UpdateConfirm_Title"), Loc.Format("UpdateConfirm_Message", version),
                Loc.Get("UpdateConfirm_Primary"))) return;

        ClearResult();
        IsInstalling = true;
        IsBannerOpen = true;
        RefreshTexts();
        int exitCode;
        try
        {
            var psi = new ProcessStartInfo(setup, InstallLayout.UpdateArguments(version))
            {
                UseShellExecute = true,
                Verb = "runas", // only the updater is elevated, after the Windows prompt
                // The app shows the progress; the updater's console stays hidden (--no-pause: nothing waits for Enter).
                WindowStyle = ProcessWindowStyle.Hidden,
                WorkingDirectory = Environment.SystemDirectory, // never hold a handle on a version folder the updater may replace
            };
            AppLog.Info($"Starting '{setup}' {psi.Arguments}");
            // ShellExecuteEx with "runas" returns only once the UAC prompt is answered: off the UI thread, so the window
            // keeps responding meanwhile. Declining still surfaces here as Win32Exception 1223.
            using var p = await Task.Run(() => Process.Start(psi));
            if (p is null)
            {
                Fail(Loc.Format("Update_LaunchFailed", Loc.Get("Update_NoProcess")), InfoBarSeverity.Error);
                return;
            }
            await p.WaitForExitAsync();
            exitCode = p.ExitCode;
        }
        catch (Win32Exception ex) when (ex.NativeErrorCode == InstallLayout.ErrorCancelled)
        {
            Fail(Loc.Get("Update_Cancelled"), InfoBarSeverity.Informational);
            return;
        }
        catch (Exception ex) when (ex is Win32Exception or InvalidOperationException or IOException)
        {
            AppLog.Error("Could not run the updater", ex);
            Fail(Loc.Format("Update_LaunchFailed", ex.Message), InfoBarSeverity.Error);
            return;
        }

        AppLog.Info($"unmark-setup exited with code {exitCode}.");
        // The exit code alone can mislead: 8 when another copy already installed this version, 7 from an older updater whose
        // last registration step failed after the switch. What counts is what the install record says is installed now.
        if (InstallLayout.MayHaveInstalled(exitCode) && SemVer.TryParse(version, out var target) && FindInstalledApp(target) is { } installed)
        {
            if (exitCode is 7 or 9)
            {
                AppLog.Warn($"Unmark {installed.Version} is installed, but the updater reported a registration problem (exit code {exitCode}).");
                await AppServices.Dialogs.ShowMessageAsync(Loc.Get("Update_InstalledWithWarnings_Title"),
                    Loc.Format("Update_InstalledWithWarnings_Message", installed.Version, SetupLogPath), Loc.Get("Update_InstalledWithWarnings_Close"));
            }
            AppLog.Info($"Starting the installed Unmark {installed.Version}: '{installed.Exe}'.");
            if (AppRestart.StartAndExit(installed.Exe)) return;
            Fail(Loc.Get("Update_InstalledStartManually"), exitCode is 7 or 9 ? InfoBarSeverity.Warning : InfoBarSeverity.Success);
            return;
        }
        if (exitCode == 0)
        {
            AppLog.Warn("Update installed, but the install record names no newer app to start.");
            Fail(Loc.Get("Update_InstalledStartManually"), InfoBarSeverity.Success);
            return;
        }
        Fail(ExitCodeText(exitCode), exitCode switch
        {
            8 => InfoBarSeverity.Informational,
            5 or 9 => InfoBarSeverity.Warning,
            _ => InfoBarSeverity.Error,
        });
    }

    private static string ExitCodeText(int exitCode) => exitCode switch
    {
        >= 1 and <= 8 => Loc.Get(InstallLayout.ExitCodeMessageKey(exitCode)),
        9 => Loc.Format(InstallLayout.ExitCodeMessageKey(exitCode), SetupLogPath),
        _ => Loc.Format(InstallLayout.ExitCodeMessageKey(exitCode), exitCode),
    };

    /// <summary>"A newer version of Unmark is installed": starts it (unelevated) and exits this copy.</summary>
    [RelayCommand]
    private void RestartIntoInstalled()
    {
        if (IsInstalling || !SemVer.TryParse(InstalledNewerVersion, out var minimum)) return;
        if (FindInstalledApp(minimum) is { } installed)
        {
            AppLog.Info($"Restarting into the installed Unmark {installed.Version}: '{installed.Exe}'.");
            if (AppRestart.StartAndExit(installed.Exe)) return;
        }
        InstalledNewerVersion = "";
        SetResult(Loc.Get("Update_RestartIntoInstalledFailed"), InfoBarSeverity.Warning);
    }

    /// <summary>The installed app (install record) when it is at least <paramref name="minimum"/> and not this copy.</summary>
    private static (string Exe, SemVer Version)? FindInstalledApp(SemVer minimum)
    {
        var (dir, version) = ReadInstallRecord();
        return InstallLayout.HandOverTarget(dir, version, minimum, AppContext.BaseDirectory, ProgramFiles, File.Exists);
    }

    private void Fail(string text, InfoBarSeverity severity)
    {
        IsInstalling = false;
        SetResult(text, severity);
    }

    private void SetResult(string text, InfoBarSeverity severity)
    {
        ResultText = text;
        ResultSeverity = severity;
        HasResult = true;
        if (IsAvailable && !_bannerDismissed) IsBannerOpen = true;
        RefreshTexts();
    }

    private void ClearResult()
    {
        HasResult = false;
        ResultText = "";
    }

    /// <summary>A tracking session or uninstall run in progress (as far as this user can see) blocks the update.</summary>
    private static async Task<bool> IsServiceBusyAsync()
    {
        var c = AppServices.Connection;
        if (!c.IsConnected) return false; // the updater checks again itself (exit code 5)
        try
        {
            var st = await c.CallAsync<SystemStatus>("system.status", new EmptyParams(), timeout: TimeSpan.FromSeconds(10));
            return st.ActiveSessions is { Count: > 0 } || st.ActiveRuns is { Count: > 0 };
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            AppLog.Error("Could not ask the service whether it is busy", ex);
            return false;
        }
    }

    private static bool ReadPolicyDisabled()
    {
        try
        {
            using var hklm = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
            using var key = hklm.OpenSubKey(InstallLayout.PolicyKey);
            return key?.GetValue(InstallLayout.DisableUpdateCheckValue) is int v && v == 1;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or System.Security.SecurityException)
        {
            AppLog.Error("Could not read the update policy", ex);
            return false;
        }
    }

    /// <summary>HKLM\SOFTWARE\Unmark\Install CurrentDir and CurrentVersion (REG_SZ, 64-bit view); null when absent or of another type.</summary>
    private static (string? CurrentDir, string? CurrentVersion) ReadInstallRecord()
    {
        try
        {
            using var hklm = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
            using var key = hklm.OpenSubKey(InstallLayout.InstallKey);
            if (key is null) return (null, null);
            string? Sz(string name) => key.GetValue(name) is string s && key.GetValueKind(name) == RegistryValueKind.String ? s : null;
            return (Sz(InstallLayout.CurrentDirValue), Sz(InstallLayout.CurrentVersionValue));
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or System.Security.SecurityException)
        {
            AppLog.Error("Could not read the install record", ex);
            return (null, null);
        }
    }
}
