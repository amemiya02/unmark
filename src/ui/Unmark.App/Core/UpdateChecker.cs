using System.Net;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Unmark.App.Core;

/// <summary>The fields Unmark reads from GitHub's "latest release" response.</summary>
public sealed record ReleaseInfo(
    string TagName = "",
    string? Name = null,
    string? Body = null,
    string? HtmlUrl = null,
    DateTimeOffset? PublishedAt = null,
    bool Prerelease = false,
    bool Draft = false);

[JsonSourceGenerationOptions(PropertyNamingPolicy = JsonKnownNamingPolicy.SnakeCaseLower)]
[JsonSerializable(typeof(ReleaseInfo))]
public sealed partial class UpdateJsonContext : JsonSerializerContext;

public enum UpdateCheckStatus { UpToDate, UpdateAvailable, NoReleases, Failed }

/// <summary>Why a check failed; the app maps each to a localized message.</summary>
public enum UpdateCheckError { None, Network, Timeout, RateLimited, HttpStatus, InvalidResponse }

public sealed record UpdateCheckResult(
    UpdateCheckStatus Status,
    SemVer Current,
    SemVer? Latest = null,
    ReleaseInfo? Release = null,
    UpdateCheckError Error = UpdateCheckError.None,
    string? Detail = null);

/// <summary>Checks GitHub for a newer release. No personal data is sent: only the app version in the User-Agent.</summary>
public static class UpdateChecker
{
    public const string Repository = "amemiya02/unmark";
    public static readonly Uri LatestReleaseUri = new($"https://api.github.com/repos/{Repository}/releases/latest");
    public const string ReleasesPage = $"https://github.com/{Repository}/releases/latest";
    private const string ReleasePagePrefix = $"https://github.com/{Repository}/releases/";

    /// <summary>An HttpClient suited to the check (timeout, response size cap).</summary>
    public static HttpClient CreateHttpClient(TimeSpan? timeout = null) => new(new SocketsHttpHandler
    {
        AutomaticDecompression = DecompressionMethods.All,
        PooledConnectionLifetime = TimeSpan.FromMinutes(5),
    })
    {
        Timeout = timeout ?? TimeSpan.FromSeconds(20),
        MaxResponseContentBufferSize = 1024 * 1024,
    };

    public static async Task<UpdateCheckResult> CheckAsync(HttpClient http, SemVer current, CancellationToken ct = default)
    {
        try
        {
            using var request = new HttpRequestMessage(HttpMethod.Get, LatestReleaseUri);
            request.Headers.Accept.ParseAdd("application/vnd.github+json");
            request.Headers.UserAgent.ParseAdd($"Unmark/{current}");
            request.Headers.Add("X-GitHub-Api-Version", "2022-11-28");
            using var response = await http.SendAsync(request, HttpCompletionOption.ResponseContentRead, ct).ConfigureAwait(false);
            if (response.StatusCode == HttpStatusCode.NotFound) return Evaluate(current, null); // no releases published yet
            if (response.StatusCode is HttpStatusCode.Forbidden or HttpStatusCode.TooManyRequests)
            {
                return new UpdateCheckResult(UpdateCheckStatus.Failed, current, Error: UpdateCheckError.RateLimited,
                    Detail: $"HTTP {(int)response.StatusCode}");
            }
            if (!response.IsSuccessStatusCode)
            {
                return new UpdateCheckResult(UpdateCheckStatus.Failed, current, Error: UpdateCheckError.HttpStatus,
                    Detail: $"HTTP {(int)response.StatusCode}");
            }
            var json = await response.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
            return Evaluate(current, ParseRelease(json));
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested)
        {
            return new UpdateCheckResult(UpdateCheckStatus.Failed, current, Error: UpdateCheckError.Timeout);
        }
        catch (HttpRequestException ex)
        {
            return new UpdateCheckResult(UpdateCheckStatus.Failed, current, Error: UpdateCheckError.Network, Detail: ex.Message);
        }
        catch (JsonException ex)
        {
            return new UpdateCheckResult(UpdateCheckStatus.Failed, current, Error: UpdateCheckError.InvalidResponse, Detail: ex.Message);
        }
    }

    public static ReleaseInfo ParseRelease(string json) =>
        JsonSerializer.Deserialize(json, UpdateJsonContext.Default.ReleaseInfo) ?? throw new JsonException("Empty release document.");

    /// <summary>Compares a release with the running version. Drafts, prereleases and prerelease tags are ignored.</summary>
    public static UpdateCheckResult Evaluate(SemVer current, ReleaseInfo? release)
    {
        if (release is null) return new UpdateCheckResult(UpdateCheckStatus.NoReleases, current);
        if (!SemVer.TryParse(release.TagName, out var latest))
        {
            return new UpdateCheckResult(UpdateCheckStatus.Failed, current, Release: release, Error: UpdateCheckError.InvalidResponse,
                Detail: $"Unrecognized release tag '{release.TagName}'.");
        }
        if (release.Draft || release.Prerelease || latest.IsPrerelease)
        {
            return new UpdateCheckResult(UpdateCheckStatus.UpToDate, current, latest, release);
        }
        return new UpdateCheckResult(latest > current ? UpdateCheckStatus.UpdateAvailable : UpdateCheckStatus.UpToDate, current, latest, release);
    }

    /// <summary>The release's page when it is on this repository's GitHub releases; otherwise the generic latest-release page.</summary>
    public static string SafeReleasePage(ReleaseInfo? release) =>
        release?.HtmlUrl is { } url && url.StartsWith(ReleasePagePrefix, StringComparison.Ordinal)
            && Uri.TryCreate(url, UriKind.Absolute, out var u) && u.Scheme == Uri.UriSchemeHttps && u.Host == "github.com"
            ? url : ReleasesPage;
}
