using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Unmark.App.Helpers;
using Unmark.Client;

namespace Unmark.App.Services;

/// <summary>Modal dialogs for view models (one dialog at a time; later requests wait).</summary>
public sealed class DialogService
{
    private readonly SemaphoreSlim _gate = new(1, 1);
    public XamlRoot? XamlRoot { get; set; }

    public async Task<bool> ConfirmAsync(string title, string message, string primaryText, bool destructive = false) // destructive: documents intent; the dialog never defaults to the primary button
    {
        await _gate.WaitAsync();
        try
        {
            if (XamlRoot is null) return false;
            var dlg = new ContentDialog
            {
                XamlRoot = XamlRoot,
                Title = title,
                Content = new TextBlock { Text = message, TextWrapping = TextWrapping.Wrap },
                PrimaryButtonText = primaryText,
                CloseButtonText = Loc.Get("Dialog_Cancel"),
                DefaultButton = ContentDialogButton.Close, // destructive actions never default
            };
            return await dlg.ShowAsync() == ContentDialogResult.Primary;
        }
        finally { _gate.Release(); }
    }

    /// <summary>A message (selectable text) with a single button.</summary>
    public async Task ShowMessageAsync(string title, string message, string closeText)
    {
        await _gate.WaitAsync();
        try
        {
            if (XamlRoot is null) return;
            var dlg = new ContentDialog
            {
                XamlRoot = XamlRoot,
                Title = title,
                Content = new TextBlock { Text = message, TextWrapping = TextWrapping.Wrap, IsTextSelectionEnabled = true },
                CloseButtonText = closeText,
                DefaultButton = ContentDialogButton.Close,
            };
            await dlg.ShowAsync();
        }
        finally { _gate.Release(); }
    }

    /// <summary>Release notes as plain text (the markdown is not rendered), with a link to the release page.</summary>
    public async Task ShowReleaseNotesAsync(string title, string notes, string releasePage)
    {
        await _gate.WaitAsync();
        try
        {
            if (XamlRoot is null) return;
            var panel = new StackPanel { Spacing = 8, MinWidth = 420 };
            panel.Children.Add(new ScrollViewer
            {
                MaxHeight = 360,
                VerticalScrollBarVisibility = ScrollBarVisibility.Auto,
                Content = new TextBlock { Text = notes, TextWrapping = TextWrapping.Wrap, IsTextSelectionEnabled = true },
            });
            var link = new HyperlinkButton { Content = Loc.Get("ReleaseNotes_ViewOnGitHub"), Padding = new Thickness(0) };
            Microsoft.UI.Xaml.Automation.AutomationProperties.SetName(link, Loc.Get("ReleaseNotes_ViewOnGitHub"));
            link.Click += (_, _) => UpdateService.OpenUrl(releasePage);
            panel.Children.Add(link);
            var dlg = new ContentDialog
            {
                XamlRoot = XamlRoot,
                Title = title,
                Content = panel,
                CloseButtonText = Loc.Get("Dialog_Close"),
                DefaultButton = ContentDialogButton.Close,
            };
            await dlg.ShowAsync();
        }
        finally { _gate.Release(); }
    }

    /// <summary>
    /// Shows the locked-files prompt; returns one of <see cref="PromptDecisions"/>, or null when <paramref name="dismiss"/>
    /// closed the dialog (the prompt was answered elsewhere or the run ended). Esc and the close button mean "Skip":
    /// cancelling the whole uninstall takes a deliberate second click.
    /// </summary>
    public async Task<string?> ShowLockPromptAsync(Prompt prompt, CancellationToken dismiss = default)
    {
        await _gate.WaitAsync();
        try
        {
            if (XamlRoot is null) return PromptDecisions.Cancel;
            if (dismiss.IsCancellationRequested) return null;
            string? decision = PromptDecisions.Skip;
            var panel = new StackPanel { Spacing = 8, MinWidth = 420 };
            panel.Children.Add(new TextBlock
            {
                TextWrapping = TextWrapping.Wrap,
                Text = Loc.Get("LockPrompt_Intro"),
            });
            if (prompt.Processes is { Count: > 0 } procs)
            {
                panel.Children.Add(new TextBlock { Text = Loc.Get("LockPrompt_ProgramsHeader"), FontWeight = Microsoft.UI.Text.FontWeights.SemiBold });
                var list = new ListView { SelectionMode = ListViewSelectionMode.None, MaxHeight = 140 };
                foreach (var p in procs)
                {
                    var kind = p.AppType is null or "unknown" ? "" : $"  [{Format.Enum("AppType", p.AppType)}]";
                    var svc = string.IsNullOrEmpty(p.ServiceName) ? "" : "  " + Loc.Format("LockPrompt_Service", p.ServiceName);
                    list.Items.Add(new TextBlock { Text = Loc.Format("LockPrompt_Process", p.Name, p.Pid) + kind + svc });
                }
                panel.Children.Add(list);
            }
            if (prompt.Paths is { Count: > 0 } paths)
            {
                panel.Children.Add(new TextBlock { Text = Loc.Get("LockPrompt_FilesHeader"), FontWeight = Microsoft.UI.Text.FontWeights.SemiBold });
                var list = new ListView { SelectionMode = ListViewSelectionMode.None, MaxHeight = 140 };
                foreach (var path in paths.Take(50))
                {
                    list.Items.Add(new TextBlock { Text = Format.RegistryPath(path), TextTrimming = TextTrimming.CharacterEllipsis });
                }
                if (paths.Count > 50) list.Items.Add(new TextBlock { Text = Loc.Format("Common_AndMore", paths.Count - 50) });
                panel.Children.Add(list);
            }

            var dlg = new ContentDialog
            {
                XamlRoot = XamlRoot,
                Title = Loc.Get("LockPrompt_Title"),
                Content = new ScrollViewer { Content = panel, VerticalScrollBarVisibility = ScrollBarVisibility.Auto },
                CloseButtonText = Loc.Get("LockPrompt_Skip"), // Esc lands here: skipping is recoverable, cancelling the run is not
                DefaultButton = ContentDialogButton.Close,
            };

            IReadOnlyList<string> options = prompt.Options is { Count: > 0 } o ? o : new[] { PromptDecisions.CloseApps,
                PromptDecisions.RestartExplorer, PromptDecisions.Skip, PromptDecisions.ScheduleReboot };
            var buttons = new StackPanel { Orientation = Orientation.Vertical, Spacing = 6 };
            foreach (var (key, label, help) in new[]
            {
                (PromptDecisions.CloseApps, Loc.Get("LockPrompt_CloseApps"), Loc.Get("LockPrompt_CloseAppsHelp")),
                (PromptDecisions.RestartExplorer, Loc.Get("LockPrompt_RestartExplorer"), Loc.Get("LockPrompt_RestartExplorerHelp")),
                (PromptDecisions.ScheduleReboot, Loc.Get("LockPrompt_ScheduleReboot"), Loc.Get("LockPrompt_ScheduleRebootHelp")),
            })
            {
                if (!options.Contains(key)) continue;
                var b = new Button { Content = label, HorizontalAlignment = HorizontalAlignment.Stretch };
                Microsoft.UI.Xaml.Automation.AutomationProperties.SetName(b, label);
                Microsoft.UI.Xaml.Automation.AutomationProperties.SetHelpText(b, help);
                ToolTipService.SetToolTip(b, help);
                var chosen = key;
                b.Click += (_, _) => { decision = chosen; dlg.Hide(); };
                buttons.Children.Add(b);
            }
            if (options.Contains(PromptDecisions.Cancel))
            {
                var cancelLabel = Loc.Get("LockPrompt_CancelRun");
                var cancel = new Button { Content = cancelLabel, HorizontalAlignment = HorizontalAlignment.Stretch };
                Microsoft.UI.Xaml.Automation.AutomationProperties.SetName(cancel, cancelLabel);
                var armed = false;
                cancel.Click += (_, _) =>
                {
                    if (!armed)
                    {
                        armed = true;
                        cancel.Content = Loc.Get("LockPrompt_CancelRunConfirm");
                        Microsoft.UI.Xaml.Automation.AutomationProperties.SetName(cancel, Loc.Get("LockPrompt_CancelRunConfirm"));
                        return;
                    }
                    decision = PromptDecisions.Cancel;
                    dlg.Hide();
                };
                buttons.Children.Add(cancel);
            }
            panel.Children.Add(buttons);
            using var registration = dismiss.Register(() =>
            {
                decision = null;
                try { dlg.Hide(); } catch (Exception) { /* already closed */ }
            });
            await dlg.ShowAsync();
            return decision;
        }
        finally { _gate.Release(); }
    }
}
