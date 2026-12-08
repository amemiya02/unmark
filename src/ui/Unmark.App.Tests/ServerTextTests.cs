using System.Text.RegularExpressions;
using Unmark.App.Core;

namespace Unmark.App.Tests;

/// <summary>Display-only translation of the service's fixed English phrases (Unmark.App\Core\ServerText.cs).</summary>
public class ServerTextTests
{
    private static readonly Dictionary<string, string> En = ResourceTests.Load("en-US");
    private static readonly Dictionary<string, string> Zh = ResourceTests.Load("zh-Hans");

    private static string English(string? text) => ServerText.Translate(text, k => En.GetValueOrDefault(k));
    private static string Chinese(string? text) => ServerText.Translate(text, k => Zh.GetValueOrDefault(k));

    private static IEnumerable<string> AllKeys =>
        ServerText.Phrases.Values.Concat(ServerText.Patterns.Select(p => p.Key)).Append(ServerText.JoinKey);

    [Fact]
    public void EveryPhraseAndPatternHasAResourceInEveryLanguage()
    {
        Assert.Empty(AllKeys.Where(k => !En.ContainsKey(k)).Select(k => "missing in en-US: " + k));
        Assert.Empty(AllKeys.Where(k => !Zh.ContainsKey(k)).Select(k => "missing in zh-Hans: " + k));
        Assert.Equal(AllKeys.Count(), AllKeys.Distinct().Count()); // one resource per phrase
    }

    [Fact]
    public void EnglishShowsExactlyWhatTheServiceSent()
    {
        foreach (var (phrase, key) in ServerText.Phrases)
        {
            Assert.Equal(phrase, En[key]);
            Assert.Equal(phrase, English(phrase));
        }
        foreach (var p in ServerText.Patterns)
        {
            Assert.True(p.Regex.IsMatch(p.Example), $"{p.Key}: the example does not match");
            Assert.Equal(p.Example, English(p.Example));
            var groups = p.Regex.GetGroupNumbers().Length - 1;
            Assert.Equal(Enumerable.Range(0, groups).Select(i => "{" + i + "}"),
                Regex.Matches(En[p.Key], @"\{\d+\}").Select(m => m.Value).Distinct().Order());
        }
    }

    [Fact]
    public void ChineseTranslatesEveryPhraseAndPattern()
    {
        foreach (var (phrase, key) in ServerText.Phrases)
        {
            Assert.Equal(Zh[key], Chinese(phrase));
            Assert.NotEqual(phrase, Chinese(phrase));
        }
        foreach (var p in ServerText.Patterns)
        {
            var zh = Chinese(p.Example);
            Assert.NotEqual(p.Example, zh);
            Assert.DoesNotMatch(@"\{\d+\}", zh);
        }
    }

    [Theory]
    [InlineData("registry key created by the install; matches the product name only", "由安装创建的注册表项；仅与产品名称匹配")]
    [InlineData("shared runtime component; never removed", "共享运行时组件；绝不删除")] // a phrase containing "; "
    [InlineData("refused: a protected registry key", "已拒绝：受保护的注册表项")]   // a known phrase inside a pattern
    [InlineData("no official uninstaller: the product registered no uninstall command", "没有官方卸载程序：该产品未注册卸载命令")]
    [InlineData(@"file created by the install (could not be inspected: open C:\x\a.dll)", @"由安装创建的文件（无法检查：open C:\x\a.dll）")]
    [InlineData("pre-existing content was moved here by the install after being rewritten (no post-install state to compare with); changed during the install window (no process tracing)",
        "安装将原有内容移动到了此处（之后又被重写）（没有可供比较的安装后状态）；在安装期间发生更改（没有进程跟踪）")]
    [InlineData("deleted 12 objects; the folder itself remains: delete failed: Access is denied.", "已删除 12 个对象；文件夹本身仍保留：delete failed: Access is denied.")]
    [InlineData("in use; scheduled for deletion at reboot", "正在使用；已安排在重启电脑时删除")]
    [InlineData("written by an unrelated process: msiexec.exe", "由无关进程写入：msiexec.exe")]
    [InlineData("something a newer service says; deleted", "something a newer service says；已删除")] // unknown parts stay as sent
    public void TranslatesComposedText(string sent, string shown) => Assert.Equal(shown, Chinese(sent));

    [Theory]
    [InlineData("something a newer service says")]
    [InlineData(@"C:\Program Files\Northwind\sync.exe")]
    [InlineData("a; b; c")]
    [InlineData("  deleted  ")]          // not exactly a phrase
    [InlineData("Deleted")]              // phrases are case-sensitive, as sent
    [InlineData("deleted;no space")]
    [InlineData("internal service error (see the service log)")]
    public void UnknownTextPassesThroughUnchanged(string sent)
    {
        Assert.Equal(sent, Chinese(sent));
        Assert.Equal(sent, English(sent));
    }

    [Fact]
    public void EmptyAndMissingResources()
    {
        Assert.Equal("", Chinese(null));
        Assert.Equal("", Chinese(""));
        Assert.Equal("deleted; removed", ServerText.Translate("deleted; removed", _ => null)); // no resources: as sent
    }
}

/// <summary>
/// A ListView or ItemsControl item without its own automation name is announced through its ToString(): a record's
/// "SessionSummary { SessionId = 3, ... }" or a class's type name. Every item template's view model must override it.
/// </summary>
public partial class ListAccessibilityTests
{
    [GeneratedRegex(@"<(?:ListView|ItemsControl|GridView)\.ItemTemplate>\s*<DataTemplate x:DataType=""([^""]+)""")]
    private static partial Regex ItemTemplateType();

    [Fact]
    public void EveryListItemHasASpokenName()
    {
        var views = Directory.EnumerateFiles(Path.Combine(ResourceTests.AppDir, "Views"), "*.xaml").ToList();
        var viewModels = string.Join("\n", Directory.EnumerateFiles(Path.Combine(ResourceTests.AppDir, "ViewModels"), "*.cs").Select(File.ReadAllText));
        var types = views.SelectMany(v => ItemTemplateType().Matches(File.ReadAllText(v)).Select(m => (View: Path.GetFileName(v), Type: m.Groups[1].Value))).ToList();
        Assert.NotEmpty(types);
        var problems = new List<string>();
        foreach (var (view, type) in types)
        {
            if (type == "x:String") continue;
            if (!type.StartsWith("vm:", StringComparison.Ordinal))
            {
                problems.Add($"{view}: items of {type} (wrap it in a view model with ToString())");
                continue;
            }
            var name = type[3..];
            var start = Regex.Match(viewModels, $@"\b(class|record)\s+{name}\b");
            if (!start.Success) { problems.Add($"{view}: {name} not found"); continue; }
            var next = Regex.Match(viewModels[(start.Index + start.Length)..], @"\n(public|internal)\s[^\n]*\b(class|record)\s");
            var body = next.Success ? viewModels.Substring(start.Index, start.Length + next.Index) : viewModels[start.Index..];
            if (!body.Contains("override string ToString()", StringComparison.Ordinal)) problems.Add($"{view}: {name} has no ToString() override");
        }
        Assert.Empty(problems);
    }
}
