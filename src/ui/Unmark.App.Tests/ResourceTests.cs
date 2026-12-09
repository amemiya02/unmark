using System.Reflection;
using System.Text.RegularExpressions;
using System.Xml.Linq;
using Unmark.App.Core;
using Unmark.Client;

namespace Unmark.App.Tests;

/// <summary>Checks Strings\*\Resources.resw against each other and against the keys the app's XAML and code use.</summary>
public partial class ResourceTests
{
    internal static readonly string AppDir = typeof(ResourceTests).Assembly.GetCustomAttributes<AssemblyMetadataAttribute>()
        .Single(a => a.Key == "AppSourceDir").Value!;

    private static readonly string[] Languages = ["en-US", "zh-Hans"];

    internal static Dictionary<string, string> Load(string language)
    {
        var path = Path.Combine(AppDir, "Strings", language, "Resources.resw");
        var doc = XDocument.Load(path, LoadOptions.PreserveWhitespace);
        var map = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var data in doc.Root!.Elements("data"))
        {
            var name = (string)data.Attribute("name")!;
            Assert.False(map.ContainsKey(name), $"{language}: duplicate key {name}");
            map[name] = (string?)data.Element("value") ?? "";
        }
        return map;
    }

    private static Dictionary<string, string> English => Load("en-US");

    [GeneratedRegex(@"\{(\d+)(?:,[^}]*)?(?::[^}]*)?\}")]
    private static partial Regex Placeholder();

    private static SortedSet<int> Placeholders(string s) => new(Placeholder().Matches(s).Select(m => int.Parse(m.Groups[1].Value)));

    [Fact]
    public void AllLanguagesHaveTheSameKeys()
    {
        var en = English.Keys.ToHashSet();
        Assert.True(en.Count > 500, "suspiciously few resources");
        foreach (var lang in Languages.Skip(1))
        {
            var other = Load(lang).Keys.ToHashSet();
            Assert.Empty(en.Except(other).Select(k => $"missing in {lang}: {k}"));
            Assert.Empty(other.Except(en).Select(k => $"only in {lang}: {k}"));
        }
    }

    [Fact]
    public void NoValueIsEmpty()
    {
        foreach (var lang in Languages)
        {
            Assert.Empty(Load(lang).Where(kv => string.IsNullOrWhiteSpace(kv.Value)).Select(kv => $"{lang}: {kv.Key}"));
        }
    }

    [Fact]
    public void FormatPlaceholdersMatchPerKey()
    {
        var en = English;
        foreach (var lang in Languages.Skip(1))
        {
            var other = Load(lang);
            var mismatched = en.Where(kv => other.TryGetValue(kv.Key, out var v) && !Placeholders(kv.Value).SetEquals(Placeholders(v)))
                .Select(kv => $"{lang}: {kv.Key}");
            Assert.Empty(mismatched);
        }
    }

    [Fact]
    public void CodeStringsAreValidFormatPatterns()
    {
        foreach (var lang in Languages)
        {
            foreach (var (key, value) in Load(lang).Where(kv => !kv.Key.Contains('.'))) // x:Uid values are not format strings
            {
                var used = Placeholders(value);
                var args = Enumerable.Range(0, used.Count == 0 ? 0 : used.Max + 1).Select(i => (object)i).ToArray();
                var ex = Record.Exception(() => string.Format(System.Globalization.CultureInfo.InvariantCulture, value, args));
                Assert.True(ex is null, $"{lang}: {key} is not a valid format string: {ex?.Message}");
                if (used.Count > 0) Assert.True(used.SetEquals(Enumerable.Range(0, used.Max + 1)), $"{lang}: {key} skips a placeholder");
            }
        }
    }

    [Fact]
    public void PluralKeysComeInPairs()
    {
        var keys = English.Keys.ToHashSet();
        foreach (var k in keys.Where(k => k.EndsWith("_One", StringComparison.Ordinal)))
        {
            Assert.Contains(k[..^4] + "_Other", keys);
        }
        foreach (var k in keys.Where(k => k.EndsWith("_Other", StringComparison.Ordinal)))
        {
            Assert.Contains(k[..^6] + "_One", keys);
        }
    }

    private static IEnumerable<string> AppFiles(string pattern) =>
        Directory.EnumerateFiles(AppDir, pattern, SearchOption.AllDirectories)
            .Where(f => !f.Contains(Path.DirectorySeparatorChar + "obj" + Path.DirectorySeparatorChar)
                        && !f.Contains(Path.DirectorySeparatorChar + "bin" + Path.DirectorySeparatorChar));

    [GeneratedRegex("x:Uid=\"([^\"]+)\"")]
    private static partial Regex XUid();

    [Fact]
    public void EveryXUidHasResourcesAndNoResourceIsOrphaned()
    {
        var uids = AppFiles("*.xaml").SelectMany(f => XUid().Matches(File.ReadAllText(f)).Select(m => m.Groups[1].Value)).ToHashSet();
        Assert.NotEmpty(uids);
        var keys = English.Keys.ToList();
        var uidKeys = keys.Where(k => k.Contains('.')).Select(k => k[..k.IndexOf('.')]).ToHashSet();
        Assert.Empty(uids.Except(uidKeys).Select(u => "x:Uid without resources: " + u));
        Assert.Empty(uidKeys.Except(uids).Select(u => "resources for an unused x:Uid: " + u));
    }

    // Resource keys look like "Area_Name" (a capitalized word, an underscore, more); ALL_CAPS names are not keys.
    [GeneratedRegex("\"([A-Z][a-z][A-Za-z0-9]*_[A-Za-z0-9_]*[A-Za-z0-9])\"")]
    private static partial Regex KeyLiteral();

    [Fact]
    public void EveryKeyUsedInCodeExists()
    {
        var keys = English.Keys.ToHashSet();
        var missing = new List<string>();
        foreach (var file in AppFiles("*.cs"))
        {
            foreach (Match m in KeyLiteral().Matches(File.ReadAllText(file)))
            {
                var key = m.Groups[1].Value;
                if (keys.Contains(key) || (keys.Contains(key + "_One") && keys.Contains(key + "_Other"))) continue;
                missing.Add($"{Path.GetFileName(file)}: {key}");
            }
        }
        Assert.Empty(missing);
    }

    [Fact]
    public void WireEnumerationsAreTranslated()
    {
        var keys = English.Keys.ToHashSet();
        var expected = new Dictionary<string, string[]>
        {
            ["State"] = SessionStates.All,
            ["RunState"] = [RunStates.Planned, RunStates.Running, RunStates.AwaitingInput, RunStates.Completed,
                RunStates.CompletedWithWarnings, RunStates.Failed, RunStates.Cancelled, RunStates.RolledBack],
            ["Outcome"] = ["success", "failure", "skipped", "scheduled_reboot", "pending", "info", "warning"],
            ["Op"] = ["created", "modified", "deleted", "root", "process", "broker"],
            ["Attribution"] = ["process", "broker", "correlated", "unattributed"],
            ["Confidence"] = ["high", "medium", "low"],
            ["SystemType"] = ["service", "scheduled_task", "environment_variable", "firewall_rule", "font", "root_certificate",
                "wmi_subscription", "com_class", "prog_id", "file_association", "shell_extension", "uninstall_entry", "startup_entry"],
            ["Action"] = ["run_uninstaller", "stop_service", "delete_service", "close_process", "restart_explorer", "delete_file",
                "delete_directory", "remove_reparse_point", "rename_back", "delete_registry_key", "delete_registry_value",
                "restore_registry_value", "remove_path_tokens", "delete_task", "delete_firewall_rule", "remove_font",
                "remove_certificate", "remove_wmi_subscription", "schedule_reboot_delete", "delete_leftover", "skip"],
            ["Flag"] = ["modified_since_install", "shared_component", "reparse_point", "locked", "too_large_to_quarantine",
                "pre_existing", "missing", "user_data", "low_confidence", "noise"],
            ["QKind"] = ["file", "directory", "registry_tree", "registry_value", "system_object"],
            ["QState"] = ["stored", "restored", "purged", "corrupt"],
            ["LeftoverKind"] = ["file", "directory", "registry_key"],
            ["Phase"] = ["baseline", "tracing", "settling", "usn", "registry", "system", "reconcile", "persist", "done"],
            ["AppType"] = ["unknown", "main_window", "other_window", "service", "explorer", "console", "critical"],
            ["RegKind"] = ["key", "value"],
            ["Connection"] = Enum.GetNames<ConnectionState>(),
        };
        var missing = expected.SelectMany(kv => kv.Value.Select(v => $"Enum_{kv.Key}_{v}")).Where(k => !keys.Contains(k));
        Assert.Empty(missing);
    }

    [Fact]
    public void EveryUpdaterExitCodeHasAMessage()
    {
        var keys = English.Keys.ToHashSet();
        for (var code = -1; code <= 11; code++)
        {
            Assert.Contains(InstallLayout.ExitCodeMessageKey(code), keys);
        }
    }

    [Fact]
    public void EveryServiceStartFailureOutcomeHasAMessage()
    {
        var keys = English.Keys.ToHashSet();
        foreach (var outcome in Enum.GetValues<ServiceStartOutcome>())
        {
            if (ServiceControl.OutcomeMessageKey(outcome) is { } key)
            {
                Assert.Contains(key, keys);
            }
        }
    }

    [Fact]
    public void ChineseUsesTheGlossary()
    {
        var zh = Load("zh-Hans");
        Assert.Equal("概览", zh["Nav_Dashboard.Content"]);
        Assert.Equal("安装记录", zh["Nav_Installs.Content"]);
        Assert.Equal("跟踪新安装", zh["Nav_Track.Content"]);
        Assert.Equal("卸载", zh["Nav_Uninstall.Content"]);
        Assert.Equal("隔离区", zh["Nav_Quarantine.Content"]);
        Assert.Equal("活动记录", zh["Nav_Activity.Content"]);
        Assert.Equal("检查更新", zh["Settings_CheckNow.Content"]);
        Assert.Equal("更新并重启", zh["UpdateBar_Install.Content"]);
        Assert.Equal("更新说明", zh["UpdateBar_ReleaseNotes.Content"]);
        // Nothing left in English by mistake (identical text with English words; "ProgID" is a technical name).
        var en = English;
        var untranslated = zh.Where(kv => kv.Value == en[kv.Key] && Regex.IsMatch(kv.Value, "[a-z]{3,}") && kv.Value != "ProgID")
            .Select(kv => kv.Key);
        Assert.Empty(untranslated);
    }
}
