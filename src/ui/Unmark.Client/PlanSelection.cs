namespace Unmark.Client;

/// <summary>What <c>uninstall.execute</c> must be told about the user's checkbox choices.</summary>
public sealed record SelectionResult(
    IReadOnlyList<long> Confirmed,
    IReadOnlyList<long> Declined,
    IReadOnlyList<PlanItem> ToProcess,
    IReadOnlyList<PlanItem> NonRestorable);

/// <summary>Pure selection semantics for the uninstall review step.</summary>
public static class PlanSelection
{
    /// <summary>"skip" items are informational: the server never acts on them.</summary>
    public static bool IsSkip(PlanItem item) => string.Equals(item.Action, "skip", StringComparison.OrdinalIgnoreCase);

    /// <summary>Initial checkbox state: only what the server would run by default without confirmation.</summary>
    public static bool InitiallySelected(PlanItem item) =>
        !IsSkip(item) && item is { RequiresConfirmation: false, DefaultSelected: true };

    /// <summary>The vendor uninstaller (stage 1) and items with quarantine=false cannot be restored.</summary>
    public static bool IsRestorable(PlanItem item) => item.Stage != 1 && item.Quarantine;

    /// <summary>
    /// Confirmed = every selected item the server would not run by default (requires confirmation, or not default-selected).
    /// Declined = default-selected items the user unchecked. Skip items are never sent.
    /// </summary>
    public static SelectionResult Compute(IEnumerable<(PlanItem Item, bool Selected)> items)
    {
        List<long> confirmed = [], declined = [];
        List<PlanItem> toProcess = [], nonRestorable = [];
        foreach (var (item, selected) in items)
        {
            if (IsSkip(item)) continue;
            if (selected)
            {
                toProcess.Add(item);
                if (!IsRestorable(item)) nonRestorable.Add(item);
                if (item.RequiresConfirmation || !item.DefaultSelected) confirmed.Add(item.ItemId);
            }
            else if (item is { DefaultSelected: true, RequiresConfirmation: false })
            {
                declined.Add(item.ItemId);
            }
        }
        return new SelectionResult(confirmed, declined, toProcess, nonRestorable);
    }
}
