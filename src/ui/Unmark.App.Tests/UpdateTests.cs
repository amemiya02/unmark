using System.Net;
using System.Reflection;
using System.Text.RegularExpressions;
using System.Xml.Linq;
using Unmark.App.Core;

namespace Unmark.App.Tests;

public class SemVerTests
{
    [Theory]
    [InlineData("0.1.0", 0, 1, 0, null)]
    [InlineData("v0.2.0", 0, 2, 0, null)]
    [InlineData("V10.20.30", 10, 20, 30, null)]
    [InlineData("1.2.3-rc.1", 1, 2, 3, "rc.1")]
    [InlineData("1.2.3-alpha-x.0.b", 1, 2, 3, "alpha-x.0.b")]
    [InlineData("1.2.3+build.5", 1, 2, 3, null)]
    [InlineData("v1.2.3-beta+exp.sha.5114f85", 1, 2, 3, "beta")]
    [InlineData(" 1.0.0 ", 1, 0, 0, null)]
    public void Parses(string text, int major, int minor, int patch, string? pre)
    {
        Assert.True(SemVer.TryParse(text, out var v));
        Assert.Equal(new SemVer(major, minor, patch, pre), v);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("v")]
    [InlineData("1.2")]
    [InlineData("1.2.3.4")]
    [InlineData("01.2.3")]
    [InlineData("1.02.3")]
    [InlineData("1.2.3-")]
    [InlineData("1.2.3-01")]
    [InlineData("1.2.3-a..b")]
    [InlineData("1.2.3+")]
    [InlineData("1.2.x")]
    [InlineData("-1.2.3")]
    [InlineData("1.2.3 beta")]
    [InlineData("１.2.3")] // full-width digit
    [InlineData("99999999999.0.0")]
    [InlineData("release-2024")]
    public void RejectsInvalid(string? text) => Assert.False(SemVer.TryParse(text, out _));

    [Theory]
    // semver.org example precedence chain
    [InlineData("1.0.0-alpha", "1.0.0-alpha.1")]
    [InlineData("1.0.0-alpha.1", "1.0.0-alpha.beta")]
    [InlineData("1.0.0-alpha.beta", "1.0.0-beta")]
    [InlineData("1.0.0-beta", "1.0.0-beta.2")]
    [InlineData("1.0.0-beta.2", "1.0.0-beta.11")]
    [InlineData("1.0.0-beta.11", "1.0.0-rc.1")]
    [InlineData("1.0.0-rc.1", "1.0.0")]
    [InlineData("0.1.0", "0.2.0")]
    [InlineData("0.9.9", "0.10.0")]
    [InlineData("1.9.0", "1.10.0")]
    [InlineData("1.0.9", "2.0.0")]
    public void OrdersByPrecedence(string lower, string higher)
    {
        Assert.True(SemVer.TryParse(lower, out var a));
        Assert.True(SemVer.TryParse(higher, out var b));
        Assert.True(a < b, $"{lower} < {higher}");
        Assert.True(b > a);
        Assert.True(a.CompareTo(b) < 0 && b.CompareTo(a) > 0);
    }

    [Fact]
    public void BuildMetadataDoesNotAffectPrecedence()
    {
        Assert.True(SemVer.TryParse("1.2.3+a", out var a));
        Assert.True(SemVer.TryParse("1.2.3+b", out var b));
        Assert.Equal(0, a.CompareTo(b));
    }

    [Fact]
    public void FormatsWithoutPrefix()
    {
        Assert.Equal("0.2.0", new SemVer(0, 2, 0).ToString());
        Assert.Equal("1.2.3-rc.1", new SemVer(1, 2, 3, "rc.1").ToString());
    }

    [Fact]
    public void AppVersionComesFromTheAssembly()
    {
        var v = SemVer.FromAssembly(typeof(SemVerTests).Assembly);
        Assert.False(v.IsPrerelease);
        Assert.True(v.Major >= 0 && v.Minor >= 0 && v.Patch >= 0);
    }
}

public class UpdateCheckerTests
{
    private static readonly SemVer Current = new(0, 1, 0);

    // Trimmed copy of a GitHub "latest release" response.
    private const string ReleaseJson = """
        {"url":"https://api.github.com/repos/amemiya02/unmark/releases/1","html_url":"https://github.com/amemiya02/unmark/releases/tag/v0.2.0",
         "id":1,"author":{"login":"someone","id":2},"node_id":"RE_x","tag_name":"v0.2.0","target_commitish":"main","name":"Unmark 0.2.0",
         "draft":false,"prerelease":false,"created_at":"2026-12-01T10:00:00Z","published_at":"2026-12-02T08:30:00Z",
         "assets":[{"name":"unmark-setup.exe","size":123}],"body":"## Changes\r\n- Chinese UI\r\n- Updates"}
        """;

    [Fact]
    public void ParsesTheGitHubReleaseModel()
    {
        var r = UpdateChecker.ParseRelease(ReleaseJson);
        Assert.Equal("v0.2.0", r.TagName);
        Assert.Equal("Unmark 0.2.0", r.Name);
        Assert.Equal("https://github.com/amemiya02/unmark/releases/tag/v0.2.0", r.HtmlUrl);
        Assert.Equal(new DateTimeOffset(2026, 12, 2, 8, 30, 0, TimeSpan.Zero), r.PublishedAt);
        Assert.False(r.Draft);
        Assert.False(r.Prerelease);
        Assert.StartsWith("## Changes", r.Body);
    }

    [Fact]
    public void ToleratesNullFields()
    {
        var r = UpdateChecker.ParseRelease("""{"tag_name":"v1.0.0","name":null,"body":null,"html_url":null,"published_at":null}""");
        Assert.Equal("v1.0.0", r.TagName);
        Assert.Null(r.Body);
        Assert.Null(r.PublishedAt);
    }

    [Theory]
    [InlineData("v0.2.0", false, false, UpdateCheckStatus.UpdateAvailable)]
    [InlineData("0.1.1", false, false, UpdateCheckStatus.UpdateAvailable)]
    [InlineData("v0.1.0", false, false, UpdateCheckStatus.UpToDate)]
    [InlineData("v0.0.9", false, false, UpdateCheckStatus.UpToDate)]
    [InlineData("v0.2.0", true, false, UpdateCheckStatus.UpToDate)]  // drafts are ignored
    [InlineData("v0.2.0", false, true, UpdateCheckStatus.UpToDate)]  // prereleases are ignored
    [InlineData("v0.2.0-rc.1", false, false, UpdateCheckStatus.UpToDate)] // prerelease tag published as a release
    [InlineData("latest", false, false, UpdateCheckStatus.Failed)]
    public void Evaluates(string tag, bool draft, bool prerelease, UpdateCheckStatus expected)
    {
        var result = UpdateChecker.Evaluate(Current, new ReleaseInfo(tag, Draft: draft, Prerelease: prerelease));
        Assert.Equal(expected, result.Status);
        if (expected == UpdateCheckStatus.UpdateAvailable) Assert.True(result.Latest > Current);
        if (expected == UpdateCheckStatus.Failed) Assert.Equal(UpdateCheckError.InvalidResponse, result.Error);
    }

    [Fact]
    public void NoReleaseMeansNoReleases() => Assert.Equal(UpdateCheckStatus.NoReleases, UpdateChecker.Evaluate(Current, null).Status);

    [Theory]
    [InlineData("https://github.com/amemiya02/unmark/releases/tag/v0.2.0", "https://github.com/amemiya02/unmark/releases/tag/v0.2.0")]
    [InlineData("https://evil.example/amemiya02/unmark/releases/tag/v0.2.0", UpdateChecker.ReleasesPage)]
    [InlineData("http://github.com/amemiya02/unmark/releases/tag/v0.2.0", UpdateChecker.ReleasesPage)]
    [InlineData("https://github.com/other/repo/releases/tag/v0.2.0", UpdateChecker.ReleasesPage)]
    [InlineData(null, UpdateChecker.ReleasesPage)]
    public void OnlyOpensThisRepositorysReleasePages(string? htmlUrl, string expected) =>
        Assert.Equal(expected, UpdateChecker.SafeReleasePage(new ReleaseInfo("v1.0.0", HtmlUrl: htmlUrl)));

    private sealed class FakeHandler(Func<HttpRequestMessage, CancellationToken, Task<HttpResponseMessage>> respond) : HttpMessageHandler
    {
        public HttpRequestMessage? Last { get; private set; }

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Last = request;
            return respond(request, cancellationToken);
        }
    }

    private static (HttpClient, FakeHandler) Client(HttpStatusCode status, string body = "")
    {
        var h = new FakeHandler((_, ct) =>
        {
            ct.ThrowIfCancellationRequested();
            return Task.FromResult(new HttpResponseMessage(status) { Content = new StringContent(body) });
        });
        return (new HttpClient(h), h);
    }

    [Fact]
    public async Task ChecksTheLatestReleaseWithoutPersonalData()
    {
        var (http, h) = Client(HttpStatusCode.OK, ReleaseJson);
        var result = await UpdateChecker.CheckAsync(http, Current);
        Assert.Equal(UpdateCheckStatus.UpdateAvailable, result.Status);
        Assert.Equal(new SemVer(0, 2, 0), result.Latest);
        Assert.Equal(new Uri("https://api.github.com/repos/amemiya02/unmark/releases/latest"), h.Last!.RequestUri);
        Assert.Equal(HttpMethod.Get, h.Last.Method);
        Assert.Equal("Unmark/0.1.0", h.Last.Headers.UserAgent.ToString());
        Assert.Equal("application/vnd.github+json", h.Last.Headers.Accept.ToString());
        Assert.Null(h.Last.Headers.Authorization);
        Assert.False(h.Last.Headers.Contains("Cookie"));
    }

    [Fact]
    public async Task NotFoundMeansNoReleases()
    {
        var (http, _) = Client(HttpStatusCode.NotFound, """{"message":"Not Found"}""");
        Assert.Equal(UpdateCheckStatus.NoReleases, (await UpdateChecker.CheckAsync(http, Current)).Status);
    }

    [Theory]
    [InlineData(HttpStatusCode.Forbidden, UpdateCheckError.RateLimited)]
    [InlineData(HttpStatusCode.TooManyRequests, UpdateCheckError.RateLimited)]
    [InlineData(HttpStatusCode.InternalServerError, UpdateCheckError.HttpStatus)]
    [InlineData(HttpStatusCode.BadGateway, UpdateCheckError.HttpStatus)]
    public async Task HttpErrorsFail(HttpStatusCode status, UpdateCheckError expected)
    {
        var (http, _) = Client(status);
        var result = await UpdateChecker.CheckAsync(http, Current);
        Assert.Equal(UpdateCheckStatus.Failed, result.Status);
        Assert.Equal(expected, result.Error);
    }

    [Theory]
    [InlineData("not json")]
    [InlineData("null")]
    [InlineData("""{"tag_name": 5}""")]
    public async Task MalformedResponsesFail(string body)
    {
        var (http, _) = Client(HttpStatusCode.OK, body);
        var result = await UpdateChecker.CheckAsync(http, Current);
        Assert.Equal(UpdateCheckStatus.Failed, result.Status);
        Assert.Equal(UpdateCheckError.InvalidResponse, result.Error);
    }

    [Fact]
    public async Task NetworkErrorsFail()
    {
        var http = new HttpClient(new FakeHandler((_, _) => throw new HttpRequestException("No such host is known.")));
        var result = await UpdateChecker.CheckAsync(http, Current);
        Assert.Equal(UpdateCheckError.Network, result.Error);
    }

    [Fact]
    public async Task TimeoutsFail()
    {
        var http = new HttpClient(new FakeHandler(async (_, ct) =>
        {
            await Task.Delay(Timeout.Infinite, ct);
            return new HttpResponseMessage(HttpStatusCode.OK);
        }))
        { Timeout = TimeSpan.FromMilliseconds(50) };
        var result = await UpdateChecker.CheckAsync(http, Current);
        Assert.Equal(UpdateCheckError.Timeout, result.Error);
    }

    [Fact]
    public async Task CallerCancellationIsNotSwallowed()
    {
        using var cts = new CancellationTokenSource();
        cts.Cancel();
        var (http, _) = Client(HttpStatusCode.OK, ReleaseJson);
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => UpdateChecker.CheckAsync(http, Current, cts.Token));
    }

    [Fact]
    public async Task OversizedResponsesFail()
    {
        using var configured = UpdateChecker.CreateHttpClient();
        var (client, _) = Client(HttpStatusCode.OK, "{\"tag_name\":\"v1.0.0\",\"body\":\"" + new string('x', 2 * 1024 * 1024) + "\"}");
        client.MaxResponseContentBufferSize = configured.MaxResponseContentBufferSize;
        var result = await UpdateChecker.CheckAsync(client, Current);
        Assert.Equal(UpdateCheckStatus.Failed, result.Status);
    }
}

public class InstallLayoutTests
{
    private const string Pf = @"C:\Program Files";

    [Theory]
    [InlineData(@"C:\Program Files\Unmark\app\", @"C:\Program Files\Unmark\unmark-setup.exe")]
    [InlineData(@"C:\Program Files\Unmark\app", @"C:\Program Files\Unmark\unmark-setup.exe")]
    [InlineData(@"c:\program files\UNMARK\app\", @"c:\program files\UNMARK\unmark-setup.exe")]
    [InlineData(@"C:\Program Files\Unmark\0.1.0\app\", @"C:\Program Files\Unmark\0.1.0\unmark-setup.exe")]
    [InlineData(@"C:\Program Files\Unmark\0.1.0\app", @"C:\Program Files\Unmark\0.1.0\unmark-setup.exe")]
    [InlineData(@"c:\program files\UNMARK\0.1.0\app\", @"c:\program files\UNMARK\0.1.0\unmark-setup.exe")]
    public void FindsTheInstalledUpdater(string appDir, string expected) =>
        Assert.Equal(expected, InstallLayout.SetupPathFor(appDir, Pf), StringComparer.OrdinalIgnoreCase);

    [Theory]
    [InlineData(@"D:\Develop\unmark\src\ui\artifacts\bin\Unmark.App\x64\Release\net10.0\win-x64\")]
    [InlineData(@"C:\Program Files\UnmarkEvil\0.1.0\app\")]
    [InlineData(@"C:\Program Files\Unmark\")]       // the updater would land outside %ProgramFiles%\Unmark
    [InlineData(@"C:\Program Files\Unmark\..\Other\app\")]
    [InlineData(@"C:\Program Files (x86)\Unmark\0.1.0\app\")]
    [InlineData(@"\\server\share\Unmark\0.1.0\app\")]
    public void RefusesCopiesNotInstalledBySetup(string appDir) => Assert.Null(InstallLayout.SetupPathFor(appDir, Pf));

    [Theory]
    [InlineData(@"C:\Program Files\Unmark", @"C:\Program Files\Unmark\app\Unmark.exe")]
    [InlineData(@"C:\Program Files\Unmark\", @"C:\Program Files\Unmark\app\Unmark.exe")]
    [InlineData(@"C:\Program Files\Unmark\0.2.0", @"C:\Program Files\Unmark\0.2.0\app\Unmark.exe")]
    [InlineData(@"C:\Program Files\Unmark\0.2.0\", @"C:\Program Files\Unmark\0.2.0\app\Unmark.exe")]
    public void FindsTheNewApp(string currentDir, string expected) =>
        Assert.Equal(expected, InstallLayout.AppExeFromCurrentDir(currentDir, Pf));

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData(@"C:\Program Files\UnmarkEvil")]
    [InlineData(@"C:\Users\me\AppData\Local\Temp\evil")]
    [InlineData(@"C:\Program Files\Unmark\..\..\Windows")]
    [InlineData("relative\\dir")]
    public void RejectsUnexpectedCurrentDirs(string? currentDir) => Assert.Null(InstallLayout.AppExeFromCurrentDir(currentDir, Pf));

    [Theory]
    [InlineData("0.2.0", true)]
    [InlineData("10.20.30", true)]
    [InlineData("0.0.0", true)]
    [InlineData("65535.65535.65535", true)]   // unmark-setup's limit per part
    [InlineData("65536.0.0", false)]
    [InlineData("0.65536.0", false)]
    [InlineData("0.0.99999", false)]
    [InlineData("100000.0.0", false)]          // more than 5 digits
    [InlineData("01.2.3", false)]              // leading zeros, as unmark-setup refuses them
    [InlineData("0.02.0", false)]
    [InlineData("0.2.00", false)]
    [InlineData("99999999999.0.0", false)]
    [InlineData("0.2.0.0", false)]
    [InlineData("v0.2.0", false)]
    [InlineData("0.2.0-rc.1", false)]
    [InlineData("0.2", false)]
    [InlineData("0.2.0 --force", false)]
    [InlineData("0.2.0\n", false)]
    [InlineData("０.2.0", false)]
    [InlineData("", false)]
    [InlineData(null, false)]
    public void ValidatesTheUpdaterVersion(string? version, bool valid) => Assert.Equal(valid, InstallLayout.IsValidUpdateVersion(version));

    [Fact]
    public void BuildsUpdaterArguments()
    {
        Assert.Equal("update --version 0.2.0 --no-pause --launch", InstallLayout.UpdateArguments("0.2.0"));
        Assert.Throws<ArgumentException>(() => InstallLayout.UpdateArguments("0.2.0 & calc"));
    }

    [Fact]
    public void MapsEveryUpdaterExitCode()
    {
        var keys = Enumerable.Range(0, 10).Select(InstallLayout.ExitCodeMessageKey).ToList();
        Assert.Equal(10, keys.Distinct().Count());
        Assert.DoesNotContain("UpdateExit_Unknown", keys);
        Assert.Equal("UpdateExit_InstalledWithWarnings", InstallLayout.ExitCodeMessageKey(9));
        Assert.Equal("UpdateExit_Unknown", InstallLayout.ExitCodeMessageKey(10)); // check only
        Assert.Equal("UpdateExit_Unknown", InstallLayout.ExitCodeMessageKey(11)); // never for "update --version"
        Assert.Equal("UpdateExit_Unknown", InstallLayout.ExitCodeMessageKey(-1));
        Assert.Equal("UpdateExit_Busy", InstallLayout.ExitCodeMessageKey(5));
    }

    [Theory]
    [InlineData(0, true)]
    [InlineData(7, true)]   // an older updater: late registration failure after the switch
    [InlineData(8, true)]   // already installed (e.g. by another copy of the app)
    [InlineData(9, true)]   // installed with warnings
    [InlineData(1, false)]
    [InlineData(2, false)]
    [InlineData(3, false)]
    [InlineData(4, false)]
    [InlineData(5, false)]
    [InlineData(6, false)]  // rolled back: the previous version runs
    [InlineData(10, false)]
    [InlineData(1223, false)]
    public void LooksForAnInstalledVersionAfterTheseExitCodes(int exitCode, bool expected) =>
        Assert.Equal(expected, InstallLayout.MayHaveInstalled(exitCode));

    private const string Own = @"C:\Program Files\Unmark\0.1.0\app\";
    private static readonly SemVer Target = new(0, 2, 0);
    private static bool Exists(string path) => path.EndsWith(@"\app\Unmark.exe", StringComparison.OrdinalIgnoreCase);

    [Theory]
    [InlineData(@"C:\Program Files\Unmark", "0.2.0")]          // fixed install layout
    [InlineData(@"C:\Program Files\Unmark\", "0.3.0")]         // newer than requested
    [InlineData(@"C:\Program Files\Unmark\0.2.0", "0.2.0")]    // legacy versioned layout
    [InlineData(@"C:\Program Files\Unmark\0.3.0\", "0.3.0")]
    [InlineData(@"c:\program files\unmark\0.2.0", "v0.2.0")]
    public void HandsOverToTheInstalledVersion(string currentDir, string currentVersion)
    {
        var target = InstallLayout.HandOverTarget(currentDir, currentVersion, Target, Own, Pf, Exists);
        Assert.NotNull(target);
        Assert.Equal(Path.Combine(Path.GetFullPath(currentDir), "app", "Unmark.exe"), target.Value.Exe, StringComparer.OrdinalIgnoreCase);
        Assert.True(SemVer.TryParse(currentVersion, out var v));
        Assert.Equal(v, target.Value.Version);
    }

    [Fact]
    public void DoesNotHandOverToTheSameFixedInstallDirectory() =>
        Assert.Null(InstallLayout.HandOverTarget(@"C:\Program Files\Unmark", "0.2.0", Target,
            @"C:\Program Files\Unmark\app\", Pf, Exists));

    [Theory]
    [InlineData(@"C:\Program Files\Unmark\0.1.5", "0.1.5")]        // older than requested (exit 7 before the switch)
    [InlineData(@"C:\Program Files\Unmark\0.2.0", "0.2.0-rc.1")]   // a prerelease of it is older
    [InlineData(@"C:\Program Files\Unmark\0.2.0", null)]
    [InlineData(@"C:\Program Files\Unmark\0.2.0", "")]
    [InlineData(@"C:\Program Files\Unmark\0.2.0", "garbage")]
    [InlineData(null, "0.2.0")]
    [InlineData(@"C:\Users\Public\Unmark\0.2.0", "0.2.0")]         // outside %ProgramFiles%\Unmark
    [InlineData(@"C:\Program Files\Unmark\..\Evil\0.2.0", "0.2.0")]
    [InlineData(@"C:\Program Files\Unmark\0.1.0", "0.2.0")]        // the folder this copy runs from
    [InlineData(@"C:\PROGRAM FILES\UNMARK\0.1.0\", "0.2.0")]
    public void RefusesToHandOver(string? currentDir, string? currentVersion) =>
        Assert.Null(InstallLayout.HandOverTarget(currentDir, currentVersion, Target, Own, Pf, Exists));

    [Fact]
    public void RefusesAMissingApp() =>
        Assert.Null(InstallLayout.HandOverTarget(@"C:\Program Files\Unmark\0.2.0", "0.2.0", Target, Own, Pf, _ => false));

    [Fact]
    public void HandsOverFromACopyOutsideTheInstallTree() =>
        Assert.NotNull(InstallLayout.HandOverTarget(@"C:\Program Files\Unmark\0.2.0", "0.2.0", Target,
            @"D:\Develop\unmark\src\ui\artifacts\bin\Unmark.App\x64\Release\net10.0\win-x64\", Pf, Exists));
}

/// <summary>project(unmark VERSION x.y.z) in CMakeLists.txt is the only product version (src/ui/Directory.Build.props).</summary>
public partial class ProductVersionTests
{
    private static readonly string AppDir = typeof(ProductVersionTests).Assembly.GetCustomAttributes<AssemblyMetadataAttribute>()
        .Single(a => a.Key == "AppSourceDir").Value!;

    [GeneratedRegex(@"\bproject\(\s*unmark\s+VERSION\s+([0-9]+\.[0-9]+\.[0-9]+)(?![0-9.])")]
    private static partial Regex ProjectVersion();

    private static Version CMakeVersion()
    {
        var cmake = File.ReadAllText(Path.Combine(AppDir, "..", "..", "..", "CMakeLists.txt"));
        var m = ProjectVersion().Match(cmake);
        Assert.True(m.Success, "project(unmark VERSION x.y.z) not found in CMakeLists.txt");
        return Version.Parse(m.Groups[1].Value);
    }

    [Fact]
    public void AssembliesCarryTheCMakeVersion()
    {
        // This assembly gets its version from the same Directory.Build.props as Unmark.App.
        var expected = CMakeVersion();
        var assembly = typeof(ProductVersionTests).Assembly;
        Assert.Equal(new Version(expected.Major, expected.Minor, expected.Build, 0), assembly.GetName().Version);
        Assert.Equal(expected.ToString(), assembly.GetCustomAttributes<AssemblyInformationalVersionAttribute>().Single().InformationalVersion);
        Assert.Equal($"{expected}.0", assembly.GetCustomAttributes<AssemblyFileVersionAttribute>().Single().Version);
        Assert.Equal(new SemVer(expected.Major, expected.Minor, expected.Build), SemVer.FromAssembly(assembly));
    }

    [Fact]
    public void TheAppProjectDoesNotOverrideTheVersion()
    {
        var project = XDocument.Load(Path.Combine(AppDir, "Unmark.App.csproj"));
        var overrides = project.Descendants()
            .Where(e => e.Name.LocalName is "Version" or "VersionPrefix" or "AssemblyVersion" or "FileVersion" or "InformationalVersion")
            .Select(e => e.Name.LocalName);
        Assert.Empty(overrides);
        // The manifest identity is fixed and documented as not being the product version.
        var manifest = XDocument.Load(Path.Combine(AppDir, "app.manifest"));
        var identity = manifest.Root!.Elements().Single(e => e.Name.LocalName == "assemblyIdentity");
        Assert.Equal("1.0.0.0", (string?)identity.Attribute("version"));
    }
}

public class SettingsStoreTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "unmark-settings-" + Guid.NewGuid().ToString("N"));
    private string PathName => Path.Combine(_dir, "settings.json");

    public void Dispose()
    {
        try { Directory.Delete(_dir, recursive: true); } catch (DirectoryNotFoundException) { }
    }

    [Fact]
    public void MissingFileGivesDefaults()
    {
        var s = SettingsStore.Load(PathName, out var error);
        Assert.Null(error);
        Assert.Equal(AppLanguages.System, s.Language);
        Assert.True(s.CheckForUpdates);
        Assert.Null(s.LastUpdateCheckUtc);
        Assert.Null(s.SkippedVersion);
    }

    [Fact]
    public void RoundTripsAndLeavesNoTempFiles()
    {
        var when = new DateTimeOffset(2026, 12, 8, 1, 2, 3, TimeSpan.Zero);
        SettingsStore.Save(new AppSettings { Language = "zh-Hans", CheckForUpdates = false, LastUpdateCheckUtc = when, SkippedVersion = "0.2.0" }, PathName);
        SettingsStore.Save(new AppSettings { Language = "zh-Hans", CheckForUpdates = false, LastUpdateCheckUtc = when, SkippedVersion = "0.3.0" }, PathName);
        var s = SettingsStore.Load(PathName, out var error);
        Assert.Null(error);
        Assert.Equal("zh-Hans", s.Language);
        Assert.False(s.CheckForUpdates);
        Assert.Equal(when, s.LastUpdateCheckUtc);
        Assert.Equal("0.3.0", s.SkippedVersion);
        Assert.Equal(["settings.json"], Directory.GetFiles(_dir).Select(Path.GetFileName));
        var json = File.ReadAllText(PathName);
        Assert.Contains("\"checkForUpdates\": false", json);
        Assert.Contains("\"lastUpdateCheckUtc\"", json);
    }

    [Theory]
    [InlineData("{ not json")]
    [InlineData("[1,2]")]
    [InlineData("{\"checkForUpdates\":\"maybe\"}")]
    public void CorruptFileGivesDefaultsAndReportsTheError(string content)
    {
        Directory.CreateDirectory(_dir);
        File.WriteAllText(PathName, content);
        var s = SettingsStore.Load(PathName, out var error);
        Assert.NotNull(error);
        Assert.True(s.CheckForUpdates);
        Assert.Equal(AppLanguages.System, s.Language);
    }

    [Theory]
    [InlineData("""{"language":"ZH-hans"}""", "zh-Hans")]
    [InlineData("""{"language":"en-us"}""", "en-US")]
    [InlineData("""{"language":"fr-FR"}""", "system")]
    [InlineData("""{"language":null}""", "system")]
    [InlineData("""{"Language":"en-US","CheckForUpdates":false}""", "en-US")]
    public void NormalizesTheLanguage(string json, string expected)
    {
        Directory.CreateDirectory(_dir);
        File.WriteAllText(PathName, json);
        Assert.Equal(expected, SettingsStore.Load(PathName, out _).Language);
    }

    [Fact]
    public void MapsLanguagesToResourcesAndFormats()
    {
        Assert.Null(AppLanguages.ResourceLanguage("system"));
        Assert.Null(AppLanguages.FormattingCulture("system"));
        Assert.Equal("en-US", AppLanguages.ResourceLanguage("en-US"));
        Assert.Equal("en-US", AppLanguages.FormattingCulture("en-US"));
        Assert.Equal("zh-Hans", AppLanguages.ResourceLanguage("zh-Hans"));
        Assert.Equal("zh-CN", AppLanguages.FormattingCulture("zh-Hans"));
        Assert.Equal(["system", "en-US", "zh-Hans"], AppLanguages.All);
    }
}

public class RegistryDisplayTests
{
    private const string Sid = "S-1-5-21-1111111111-2222222222-3333333333-1001";

    [Theory]
    [InlineData(@"HKU\" + Sid + @"\Software\Vendor\App", @"HKCU\Software\Vendor\App")]
    [InlineData(@"HKEY_USERS\" + Sid + @"\Software\Vendor", @"HKCU\Software\Vendor")]
    [InlineData(@"hku\" + "s-1-5-21-1111111111-2222222222-3333333333-1001" + @"\Environment", @"HKCU\Environment")]
    [InlineData(@"HKU\" + Sid, "HKCU")]
    [InlineData(@"HKU\" + Sid + @"_Classes\.foo", @"HKCU\Software\Classes\.foo")]
    [InlineData(@"HKU\" + Sid + "_Classes", @"HKCU\Software\Classes")]
    public void ShowsTheCurrentUsersHiveAsHkcu(string path, string expected) => Assert.Equal(expected, RegistryDisplay.ToDisplay(path, Sid));

    [Theory]
    [InlineData(@"HKU\S-1-5-21-1111111111-2222222222-3333333333-1002\Software\Vendor")] // another user
    [InlineData(@"HKU\" + Sid + @"0\Software")]                                            // SID prefix of a longer SID
    [InlineData(@"HKU\.DEFAULT\Software")]
    [InlineData(@"HKLM\SOFTWARE\Vendor")]
    [InlineData(@"C:\Users\me\HKU\" + Sid)]
    [InlineData(@"HKUX\" + Sid + @"\Software")]
    [InlineData("")]
    public void LeavesEverythingElseAlone(string path) => Assert.Equal(path, RegistryDisplay.ToDisplay(path, Sid));

    [Fact]
    public void UnknownUserChangesNothing()
    {
        Assert.Equal(@"HKU\" + Sid + @"\Software", RegistryDisplay.ToDisplay(@"HKU\" + Sid + @"\Software", null));
        Assert.Equal("", RegistryDisplay.ToDisplay(null, Sid));
    }
}

public class DevPipeTests
{
    [Theory]
    [InlineData(@"\\.\pipe\unmark-dev-v1", "unmark-dev-v1")]
    [InlineData(@"\\.\PIPE\Unmark-Dev-alice", "Unmark-Dev-alice")]
    [InlineData(@" \\.\pipe\unmark-dev-x ", "unmark-dev-x")]
    public void AcceptsDevPipes(string value, string expected)
    {
        Assert.True(DevPipe.TryParse(value, out var name));
        Assert.Equal(expected, name);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("unmark-dev-v1")]                  // must be a full path
    [InlineData(@"\\.\pipe\unmark-service-v1")]    // the real service pipe is never a dev pipe
    [InlineData(@"\\.\pipe\unmark-dev-")]
    [InlineData(@"\\server\pipe\unmark-dev-v1")]
    [InlineData(@"\\.\pipe\unmark-dev-a\b")]
    [InlineData(@"\\.\pipe\other")]
    public void RejectsEverythingElse(string? value) => Assert.False(DevPipe.TryParse(value, out _));
}
