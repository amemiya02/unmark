using System.Globalization;
using System.Text.RegularExpressions;

namespace Unmark.App.Core;

/// <summary>
/// Display-only translation of the fixed English phrases the service sends as free text: plan item reasons, item results,
/// exclusion reasons, progress notes and a few errors (the engine joins several phrases with "; "). Each known phrase is
/// shown through its resource; unknown segments (paths, names, Windows error text, phrases of a newer service) stay as
/// sent. Never use the result for anything sent back to the service.
/// </summary>
public static partial class ServerText
{
    /// <summary>Resource joining two translated segments ("{0}; {1}" in English; a format, so no whitespace-only resource).</summary>
    public const string JoinKey = "ServerText_Join";
    private const string Separator = "; ";

    /// <summary>Exact phrases as the engine emits them (src/engine, src/service) and their resource keys.</summary>
    public static readonly IReadOnlyDictionary<string, string> Phrases = new Dictionary<string, string>(StringComparer.Ordinal)
    {
        // ---- uninstall plan: item reasons (engine/src/uninstall/planner.cpp) ----
        ["Windows Installer uninstall"] = "Srv_WindowsInstallerUninstall",
        ["registered uninstall command"] = "Srv_RegisteredUninstallCommand",
        ["the product registered no uninstall command"] = "Srv_NoUninstallCommand",
        ["stop the service before removal"] = "Srv_StopServiceFirst",
        ["service registered by the install"] = "Srv_ServiceByInstall",
        ["scheduled task registered by the install"] = "Srv_TaskByInstall",
        ["firewall rule added by the install"] = "Srv_FirewallRuleByInstall",
        ["certificate added to a trust store by the install"] = "Srv_CertificateByInstall",
        ["WMI permanent event subscription added by the install"] = "Srv_WmiSubscriptionByInstall",
        ["unload the font before its file is removed"] = "Srv_UnloadFontFirst",
        ["a shell extension was installed; Explorer is restarted only if it holds the files"] = "Srv_ShellExtensionInstalled",
        ["registry key created by the install"] = "Srv_RegistryKeyByInstall",
        ["registry value created by the install"] = "Srv_RegistryValueByInstall",
        ["restore the exact value that existed before the install"] = "Srv_RestorePreviousValue",
        ["the install deleted this value; restoring re-creates it"] = "Srv_InstallDeletedValue",
        ["pre-existing file modified by the install; its original content is unknown"] = "Srv_PreExistingModified",
        ["pre-existing file deleted by the install"] = "Srv_PreExistingDeleted",
        ["protected system folder"] = "Srv_ProtectedSystemFolder",
        ["link created by the install (its target is never touched)"] = "Srv_LinkByInstall",
        ["directory created by the install (removed only when empty)"] = "Srv_DirectoryByInstall",
        ["shared runtime component; never removed"] = "Srv_SharedRuntimeComponent",
        ["already removed"] = "Srv_AlreadyRemoved",
        ["pre-existing content was moved here by the install"] = "Srv_ContentMovedHere",
        ["file created by the install"] = "Srv_FileByInstall",
        ["pre-existing service was modified by the installer; left as is"] = "Srv_PreExistingServiceModified",
        ["pre-existing service was deleted by the installer; left as is"] = "Srv_PreExistingServiceDeleted",
        ["pre-existing scheduled_task was modified by the installer; left as is"] = "Srv_PreExistingTaskModified",
        ["pre-existing scheduled_task was deleted by the installer; left as is"] = "Srv_PreExistingTaskDeleted",
        ["pre-existing firewall_rule was modified by the installer; left as is"] = "Srv_PreExistingFirewallRuleModified",
        ["pre-existing firewall_rule was deleted by the installer; left as is"] = "Srv_PreExistingFirewallRuleDeleted",

        // ---- tracking: why a change is excluded (engine/src/reconcile/attribution.cpp) ----
        ["matches the product name only"] = "Srv_MatchesProductNameOnly",
        ["changed during the install window (no process tracing)"] = "Srv_ChangedNoTracing",
        ["changed during the install window (trace lost events)"] = "Srv_ChangedTraceLostEvents",
        ["changed during the install window by an untraced mechanism"] = "Srv_ChangedUntraced",
        ["written by a system broker, not correlated with the product"] = "Srv_BrokerNotCorrelated",

        // ---- uninstall run and leftover removal: item results (engine/src/uninstall/pipeline.cpp) ----
        ["deleted"] = "Srv_Deleted",
        ["link removed (target untouched)"] = "Srv_LinkRemoved",
        ["removed"] = "Srv_Removed",
        ["already at its original value"] = "Srv_AlreadyOriginalValue",
        ["restored the original value"] = "Srv_RestoredOriginalValue",
        ["variable no longer exists"] = "Srv_VariableGone",
        ["installer entries already removed"] = "Srv_InstallerEntriesGone",
        ["stopped"] = "Srv_Stopped",
        ["removed from the store"] = "Srv_RemovedFromStore",
        ["font unloaded"] = "Srv_FontUnloaded",
        ["not needed"] = "Srv_NotNeeded",
        ["Explorer restarted"] = "Srv_ExplorerRestarted",
        ["official uninstaller completed"] = "Srv_OfficialUninstallerCompleted",
        ["in use; scheduled for deletion at reboot"] = "Srv_InUseScheduled",
        ["removed at reboot after its contents"] = "Srv_RemovedAtRebootAfterContents",
        ["locked by a running application (skipped by the user)"] = "Srv_LockedSkippedByUser",
        ["no longer a link; not deleted"] = "Srv_NoLongerLink",
        ["the link was changed since the plan was made; not deleted"] = "Srv_LinkChangedSincePlan",
        ["replaced by a link since the plan was made; not deleted"] = "Srv_ReplacedByLinkSincePlan",
        ["replaced by a directory since the plan was made; not deleted"] = "Srv_ReplacedByDirectorySincePlan",
        ["modified since the install; confirm to delete"] = "Srv_ModifiedConfirmDelete",
        ["changed again after the plan was reviewed; not deleted"] = "Srv_ChangedAfterReview",
        ["modified since the plan was made; not deleted (plan again to review it)"] = "Srv_ModifiedSincePlan",
        ["cannot be compared with its post-install state; confirm to delete"] = "Srv_CannotCompareConfirmDelete",
        ["too large to archive; confirm to delete it without a backup"] = "Srv_TooLargeConfirmDelete",
        ["the moved content no longer exists"] = "Srv_MovedContentGone",
        ["no longer the file the plan reviewed; not moved"] = "Srv_NotTheReviewedFile",
        ["replaced since the plan was made; not moved"] = "Srv_ReplacedNotMoved",
        ["cannot be verified against the plan; not moved"] = "Srv_UnverifiableNotMoved",
        ["the original location is occupied again"] = "Srv_OriginalLocationOccupied",
        ["contains files that were not created by the install; kept"] = "Srv_ContainsOtherFilesKept",
        ["changed since the install; confirm to delete"] = "Srv_ChangedConfirmDelete",
        ["changed since the install; confirm to restore"] = "Srv_ChangedConfirmRestore",
        ["deleted since the install; confirm to re-create the original value"] = "Srv_DeletedConfirmRecreate",
        ["variable is no longer a string"] = "Srv_VariableNotString",
        ["unsupported action"] = "Srv_UnsupportedAction",
        ["in use; not scheduled for deletion at reboot because the run was cancelled"] = "Srv_InUseNotScheduledCancelled",
        ["official uninstaller skipped by request"] = "Srv_OfficialUninstallerSkipped",
        ["in use by a writing process; it cannot be archived consistently, so it is kept"] = "Srv_InUseByWriterKept",
        ["the link is in use; links are not scheduled for deletion at reboot"] = "Srv_LinkInUse",
        ["in use by another process"] = "Srv_InUseByOther",
        ["malformed rename item"] = "Srv_MalformedRenameItem",
        ["no Before-State recorded"] = "Srv_NoBeforeState",
        ["cancelled"] = "Srv_Cancelled",
        ["refused: the object is no longer the kind the scan reported"] = "Srv_RefusedKindChanged",
        ["not an absolute path below a leftover location"] = "Srv_NotBelowLeftoverLocation",
        ["outside the leftover locations"] = "Srv_OutsideLeftoverLocations",
        ["a protected or shared location"] = "Srv_ProtectedOrSharedLocation",
        ["a folder shared by many products"] = "Srv_FolderSharedByMany",
        ["excluded by the noise rules"] = "Srv_ExcludedByNoiseRules",
        ["outside the leftover registry locations"] = "Srv_OutsideLeftoverRegistry",
        ["a protected registry key"] = "Srv_ProtectedRegistryKey",
        ["a shared registry key"] = "Srv_SharedRegistryKey",
        ["no interactive user is logged on"] = "Srv_NoInteractiveUser",
        ["the installing user is not logged on, and this uninstaller must not run as SYSTEM (it is per-user or interactive, or it runs or loads files a standard user can modify); it was not started"] = "Srv_InstallingUserNotLoggedOn",

        // ---- quarantine restore (pipeline.cpp, service_core.cpp) ----
        ["restored"] = "Srv_Restored",
        ["its pending deletion at reboot was cancelled; it was never removed"] = "Srv_PendingDeletionCancelled",
        ["no such quarantine entry"] = "Srv_NoSuchQuarantineEntry",
        ["entry is restored"] = "Srv_EntryRestored",
        ["entry is purged"] = "Srv_EntryPurged",
        ["entry is corrupt"] = "Srv_EntryCorrupt",
        ["the run is not marked rolled back: the official uninstaller ran and its changes are not in the vault"] = "Srv_NotRolledBackUninstaller",
        ["the run is not marked rolled back: some of its changes were made without an archive (a confirmed deletion of a file too large to archive, a file moved back) and cannot be restored"] = "Srv_NotRolledBackUnarchived",
        ["the run is not marked rolled back: its pending reboot deletions could not be cancelled"] = "Srv_NotRolledBackPendingDeletions",
        ["the run is not marked rolled back: not every archived entry was restored"] = "Srv_NotRolledBackIncomplete",
        ["refusing to replace an existing object with a reparse point"] = "Srv_RefuseReplaceWithReparsePoint",

        // ---- run, session and service state (service_core.cpp, leftovers.cpp) ----
        ["the service stopped while the run was executing"] = "Srv_ServiceStoppedDuringRun",
        ["the uninstall run was already executed"] = "Srv_RunAlreadyExecuted",
        ["the session has no product identity to match leftovers against"] = "Srv_NoProductIdentity",
        ["the service stopped while the uninstall was running"] = "Srv_ServiceStoppedDuringUninstall",
        ["the service stopped while tracking"] = "Srv_ServiceStoppedWhileTracking",
        ["audit key file is not a regular key file"] = "Srv_AuditKeyNotRegular",
        ["audit key file is corrupt"] = "Srv_AuditKeyCorrupt",
        ["audit key has an unexpected size"] = "Srv_AuditKeyBadSize",
        ["the audit key file is missing although the audit log has rows"] = "Srv_AuditKeyMissing",

        // ---- progress notes ----
        ["running the official uninstaller"] = "Srv_RunningOfficialUninstaller",
        ["scanning for runtime leftovers"] = "Srv_ScanningLeftovers",
        ["baseline captured; tracking"] = "Srv_BaselineCaptured",
        ["installer running"] = "Srv_InstallerRunning",
        ["waiting for tracking.end"] = "Srv_WaitingForTrackingEnd",
        ["waiting for delayed writes"] = "Srv_WaitingForDelayedWrites",
        ["reading the change journal"] = "Srv_ReadingChangeJournal",
        ["diffing the registry"] = "Srv_DiffingRegistry",
        ["diffing services, tasks, firewall rules, certificates and WMI subscriptions"] = "Srv_DiffingSystem",
        ["attributing changes"] = "Srv_AttributingChanges",
        ["saving the install manifest"] = "Srv_SavingManifest",
        ["manifest saved"] = "Srv_ManifestSaved",

        // ---- audit chain (engine/src/persist/repositories.cpp) ----
        ["audit head does not match the external anchor"] = "Srv_AuditHeadMismatch",
        ["previous-hash link broken (row removed or reordered)"] = "Srv_AuditLinkBroken",
        ["row content does not match its hash (row modified)"] = "Srv_AuditRowModified",
        ["audit log was truncated: the anchored head row is missing"] = "Srv_AuditTruncated",
    };

    /// <summary>
    /// A phrase with variable parts. Each group is itself translated when it is a known phrase (e.g. the reason after
    /// "refused: "), otherwise kept as sent; <see cref="Example"/> is a real instance (tests check the round trip).
    /// </summary>
    public sealed record Pattern(Regex Regex, string Key, string Example);

    // A variable part never spans a "; " (that is where the engine joins phrases).
    private const string V = "((?:(?!; ).)+)";

    private static Pattern P(string regex, string key, string example) =>
        new(new Regex(@"\A" + regex + @"\z", RegexOptions.CultureInvariant | RegexOptions.Singleline), key, example);

    /// <summary>Tried in order after the exact phrases.</summary>
    public static readonly IReadOnlyList<Pattern> Patterns = (Pattern[])
    [
        // Suffixes the planner appends to a reason (no separator).
        P(@"(.+) after being rewritten", "Srv_SuffixAfterRewritten", "pre-existing content was moved here by the install after being rewritten"),
        P(@"(.+) \(no post-install state to compare with\)", "Srv_SuffixNoPostInstallState", "file created by the install (no post-install state to compare with)"),
        P(@"(.+) \(could not be inspected: " + V + @"\)", "Srv_SuffixNotInspected", @"file created by the install (could not be inspected: open C:\x\a.dll)"),
        // Plan reasons.
        P(@"no official uninstaller: " + V, "Srv_NoOfficialUninstaller", "no official uninstaller: the product registered no uninstall command"),
        P(@"uninstall command is not an absolute path: " + V, "Srv_UninstallCommandNotAbsolute", "uninstall command is not an absolute path: setup.exe /x"),
        P(@"uninstaller not found: " + V, "Srv_UninstallerNotFound", @"uninstaller not found: C:\Program Files\App\uninst.exe"),
        P(@"remove only the entries the install added to " + V, "Srv_RemoveAddedEntries", "remove only the entries the install added to Path"),
        P(@"referenced by other products \(SharedDLLs count ([0-9]+)\)", "Srv_ReferencedByOtherProducts", "referenced by other products (SharedDLLs count 3)"),
        // Exclusion reasons.
        P(@"written by an unrelated process: " + V, "Srv_WrittenByUnrelatedProcess", "written by an unrelated process: msiexec.exe"),
        P(@"written by the installer and by " + V, "Srv_WrittenByInstallerAndOther", "written by the installer and by explorer.exe"),
        // Item results.
        P(@"moved back to " + V, "Srv_MovedBackTo", @"moved back to C:\Program Files\App\a.dll"),
        P(@"deleted ([0-9]+) objects; the folder itself remains: " + V, "Srv_DeletedObjectsFolderRemains", "deleted 12 objects; the folder itself remains: delete failed: Access is denied."),
        P(@"deleted ([0-9]+) objects; kept ([0-9]+) that changed, appeared after archiving or could not be deleted", "Srv_DeletedObjectsKeptSome",
            "deleted 12 objects; kept 2 that changed, appeared after archiving or could not be deleted"),
        P(@"deleted ([0-9]+) objects", "Srv_DeletedObjects", "deleted 12 objects"),
        P(@"removed " + V, "Srv_RemovedEntries", @"removed C:\Program Files\App\bin"),
        P(@"in use; cannot be scheduled safely for deletion at restart; left in place \(" + V + @"\)", "Srv_InUseLeftInPlace",
            @"in use; cannot be scheduled safely for deletion at restart; left in place (links are never scheduled for deletion at reboot: C:\x)"),
        P(@"in use and could not be scheduled for deletion at reboot: " + V, "Srv_InUseNotScheduled", @"in use and could not be scheduled for deletion at reboot: MoveFileEx(DELAY_UNTIL_REBOOT) C:\x"),
        P(@"could not archive \(nothing deleted\): " + V, "Srv_CouldNotArchiveNothingDeleted", @"could not archive (nothing deleted): directory tree too deep: C:\x"),
        P(@"could not archive before deletion: " + V, "Srv_CouldNotArchiveBeforeDeletion", @"could not archive before deletion: read for quarantine C:\x"),
        P(@"could not archive: " + V, "Srv_CouldNotArchive", @"could not archive: file exceeds the quarantine size limit: C:\x"),
        P(@"could not read the key for archiving: " + V, "Srv_CouldNotReadKey", @"could not read the key for archiving: open HKLM\SOFTWARE\App"),
        P(@"could not export the service: " + V, "Srv_CouldNotExportService", "could not export the service: OpenService AppSvc"),
        P(@"could not export: " + V, "Srv_CouldNotExport", "could not export: GetObjectText"),
        P(@"refused: " + V, "Srv_Refused", "refused: a protected registry key"),
        P(@"cannot open: " + V, "Srv_CannotOpen", @"cannot open: open C:\x"),
        P(@"cannot read the link: " + V, "Srv_CannotReadLink", "cannot read the link: FSCTL_GET_REPARSE_POINT"),
        P(@"cannot inspect the original location: " + V, "Srv_CannotInspectOriginal", @"cannot inspect the original location: query C:\x"),
        P(@"cannot inspect: " + V, "Srv_CannotInspect", "cannot inspect: query"),
        P(@"the original folder cannot be used safely: " + V, "Srv_OriginalFolderUnsafe", @"the original folder cannot be used safely: a path component is a junction or symbolic link: C:\x"),
        P(@"unexpected error: " + V, "Srv_UnexpectedError", "unexpected error: bad allocation"),
        P(@"official uninstaller failed with exit code (-?[0-9]+)", "Srv_OfficialUninstallerFailed", "official uninstaller failed with exit code 1603"),
        P(@"uninstaller did not finish within ([0-9]+) s", "Srv_UninstallerTimedOut", "uninstaller did not finish within 1800 s"),
        // Quarantine restore.
        P(@"pending reboot deletions could not be cancelled: " + V, "Srv_PendingDeletionsNotCancelled", "pending reboot deletions could not be cancelled: RegSetValueEx"),
        P(@"restore target exists: " + V, "Srv_RestoreTargetExists", @"restore target exists: C:\x\a.dll"),
        P(@"the value changed after the uninstall; restore with overwrite to replace it: " + V, "Srv_ValueChangedAfterUninstall",
            @"the value changed after the uninstall; restore with overwrite to replace it: HKLM\SOFTWARE\App\Version"),
        P(@"a link occupies the directory's place: " + V, "Srv_LinkOccupiesDirectory", @"a link occupies the directory's place: C:\x"),
        P(@"a directory occupies the file's place: " + V, "Srv_DirectoryOccupiesFile", @"a directory occupies the file's place: C:\x\a.dll"),
        // Progress notes and service state.
        P(@"stopping " + V, "Srv_Stopping", "stopping AppUpdateSvc"),
        P(@"the audit log key cannot be loaded \((.+)\); state-changing operations are disabled until it is repaired", "Srv_AuditKeyUnavailable",
            "the audit log key cannot be loaded (audit key file is corrupt); state-changing operations are disabled until it is repaired"),
    ];

    /// <summary>
    /// <paramref name="text"/> with every known phrase replaced by its resource (<paramref name="lookup"/>: key to localized
    /// text, null when missing). Text without any known phrase is returned exactly as sent.
    /// </summary>
    public static string Translate(string? text, Func<string, string?> lookup)
    {
        if (string.IsNullOrEmpty(text)) return text ?? "";
        var parts = text.Split(Separator);
        var output = new List<string>(parts.Length);
        var translated = false;
        for (var i = 0; i < parts.Length;)
        {
            // Longest run of segments first: some phrases contain "; " themselves.
            string? done = null;
            var end = parts.Length;
            for (; end > i; end--)
            {
                done = Segment(string.Join(Separator, parts, i, end - i), lookup, depth: 0);
                if (done is not null) break;
            }
            if (done is null)
            {
                output.Add(parts[i]);
                i++;
            }
            else
            {
                output.Add(done);
                translated = true;
                i = end;
            }
        }
        if (!translated) return text;
        var join = lookup(JoinKey) ?? "{0}" + Separator + "{1}";
        return output.Aggregate((a, b) => string.Format(CultureInfo.InvariantCulture, join, a, b));
    }

    /// <summary>One segment: an exact phrase or a pattern; null when unknown (or its resource is missing).</summary>
    private static string? Segment(string s, Func<string, string?> lookup, int depth)
    {
        if (Phrases.TryGetValue(s, out var key)) return lookup(key);
        foreach (var p in Patterns)
        {
            var m = p.Regex.Match(s);
            if (!m.Success || lookup(p.Key) is not { } format) continue;
            var args = m.Groups.Values.Skip(1)
                .Select(g => (object)(depth < 3 ? Segment(g.Value, lookup, depth + 1) ?? g.Value : g.Value)).ToArray();
            return string.Format(CultureInfo.InvariantCulture, format, args);
        }
        return null;
    }
}
