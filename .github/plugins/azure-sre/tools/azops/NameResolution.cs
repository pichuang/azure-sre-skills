using System.Text.Json;
using System.Text.RegularExpressions;

namespace AzOps;

internal sealed record Candidate(string Match, string Id, string Name, string Type, string ResourceGroup,
    string SubscriptionId, string Location);
internal sealed record ResolutionScope(int? SubscriptionsSearched, bool Complete, string[] IncompleteReasons);
internal sealed record Resolution(string Input, string InputKind, string? Match, string ResourceId, string? Type,
    string? ResourceGroup, string? SubscriptionId, string? Location, ResolutionScope? Scope);
internal sealed record NameIssue(string Code, string? Reason, string Message, Candidate[] Candidates, int TotalCandidates,
    ResolutionScope? Scope)
{
    /// <summary>Not found only: up to 3 names that are close to the input. They are not matches and are never used.</summary>
    public Candidate[]? Similar { get; init; }
}
internal sealed record NameFilter(string[]? Types = null, string? TypeText = null, string? ResourceGroup = null,
    string? Subscription = null);

/// <summary>
/// One set of rules for turning what the user typed into a resource ID. Input that starts
/// with /subscriptions/ is a resource ID; anything else is a name looked up in Resource Graph.
/// A name is used only when exactly one resource has it and the search was complete.
/// </summary>
internal static class NameResolver
{
    public const string Ambiguous = "NameAmbiguous";
    public const string NotFound = "NameNotFound";
    public const string Invalid = "NameInvalid";
    public const string IdInvalid = "ResourceIdInvalid";
    public const int MaxCandidates = 10;

    // A part never starts with a hyphen, so a name cannot look like an option.
    private const string Part = @"[A-Za-z0-9._(][A-Za-z0-9._()\-]{0,127}";
    private static readonly Regex NamePattern = new($@"\A{Part}(/{Part})?\z", RegexOptions.CultureInvariant);

    /// <summary>True for a name that may be typed as input: the check a suggested name must pass before it is shown in a command.</summary>
    public static bool IsPlainName(string name) => NamePattern.IsMatch(name);

    public static bool LooksLikeId(string input) => input.StartsWith("/subscriptions/", StringComparison.OrdinalIgnoreCase);

    public static NameIssue? Validate(string input, NameFilter filter)
    {
        if (LooksLikeId(input))
            return Cli.IsArmResourceId(input) && input.Length <= 1024 && input.All(c => char.IsAsciiLetterOrDigit(c) || c is '/' or '.' or '_' or '-' or '(' or ')')
                ? null
                : Issue(IdInvalid, null, "This is not a resource ID azops can use. A resource ID looks like " +
                    "/subscriptions/<subscription-id>/resourceGroups/<resource-group>/providers/<namespace>/<type>/<name>, " +
                    "and a child resource adds /<child-type>/<child-name>. Only letters, digits and / . _ - ( ) are accepted in this preview.");
        if (!NamePattern.IsMatch(input))
            return Issue(Invalid, null, "This is not a name azops can search for. Give the resource ID (preferred), or a name of " +
                "1 to 128 letters, digits, and . _ - ( ) that does not start with a hyphen. Write a child resource as <parent>/<child>; deeper names " +
                "(<a>/<b>/<c>) are not supported, so give the resource ID for those.");
        if (filter.TypeText is { } type && !Regex.IsMatch(type, @"\A[A-Za-z0-9.]{1,60}(/[A-Za-z0-9]{1,60}){0,3}\z"))
            return Issue(Invalid, null, "--type takes a resource type such as Microsoft.Compute/virtualMachines.");
        if (filter.ResourceGroup is { } rg && !Regex.IsMatch(rg, @"\A[A-Za-z0-9._()\-]{1,90}\z"))
            return Issue(Invalid, null, "--rg takes a resource group name.");
        return null;
    }

    /// <summary>--sub with a resource ID from another subscription is refused before anything is read.</summary>
    public static NameIssue? SubscriptionConflict(string id, string? subscription) =>
        subscription is null || id.Split('/')[2].Equals(subscription, StringComparison.OrdinalIgnoreCase) ? null
            : Issue(IdInvalid, "SubscriptionConflict", "The resource ID is in another subscription than the one given with --sub. " +
                "Nothing was read. Remove --sub, or give a resource ID in that subscription.");

    /// <summary>
    /// Checked for every target of a command before its first read, so a bad ID in any position stops the
    /// command with nothing read. A name is not checked here; it is looked up later.
    /// </summary>
    public static NameIssue? Preflight(IEnumerable<string> inputs, NameFilter filter, Func<string, bool>? isGroupId = null) =>
        inputs.Where(LooksLikeId)
            .Select(input => (isGroupId?.Invoke(input) == true ? null : Validate(input, filter)) ?? SubscriptionConflict(input, filter.Subscription))
            .FirstOrDefault(issue => issue is not null);

    public static Resolution FromId(string id) => new(id, "ResourceId", null, id, TypeOf(id), id.Split('/')[4], id.Split('/')[2], null, null);

    public static string? TypeOf(string id)
    {
        var parts = id.Split('/');
        if (parts.Length < 9)
            return null;
        var type = new List<string> { parts[6] };
        for (var i = 7; i < parts.Length; i += 2)
            type.Add(parts[i]);
        return string.Join('/', type).ToLowerInvariant();
    }

    public static KqlQuery Query(string name, NameFilter filter)
    {
        var (typeClause, rgClause) = Clauses(filter);
        return Kql.Load("resolve-name", ("name", Kql.Str(name.ToLowerInvariant())), ("typeClause", typeClause), ("rgClause", rgClause));
    }

    private static (string Type, string Group) Clauses(NameFilter filter)
    {
        var typeClause = filter.Types is { Length: > 0 } types
            ? $"type in~ ({string.Join(", ", types.Select(t => Kql.Str(t.ToLowerInvariant())))})"
            : filter.TypeText is { } text
                ? text.Contains('/') ? $"type =~ {Kql.Str(text.ToLowerInvariant())}" : $"tolower(type) contains {Kql.Str(text.ToLowerInvariant())}"
                : "true";
        var rgClause = filter.ResourceGroup is { } rg ? $"resourceGroup =~ {Kql.Str(rg.ToLowerInvariant())}" : "true";
        return (typeClause, rgClause);
    }

    public const int MaxSimilar = 3;

    /// <summary>
    /// Up to three names close to one that was not found, by edit distance. They are shown as similar and never
    /// used. A failed search returns null: it changes the suggestions and nothing else.
    /// </summary>
    internal static async Task<Candidate[]?> SimilarAsync(TriageContext context, string input, NameFilter filter, string[] scope)
    {
        var wanted = input.Split('/')[^1].ToLowerInvariant();
        if (wanted.Length < 3)
            return null;
        var (typeClause, rgClause) = Clauses(filter);
        var query = Kql.Load("resolve-similar", ("head", Kql.Str(wanted[..3])), ("tail", Kql.Str(wanted[^3..])),
            ("typeClause", typeClause), ("rgClause", rgClause));
        var page = await context.OptionalAsync(t => context.Azure.GraphFirstPageAsync(query, scope, t));
        if (!page.Ok)
            return null;
        var limit = Math.Max(2, wanted.Length / 4);
        var near = page.Value!.Rows.Select(ReadCandidate).Where(c => c.Name.Length > 0)
            .Select(c => (Candidate: c with { Match = "similar" }, Distance: Distance(wanted, c.Name.Split('/')[^1].ToLowerInvariant())))
            .Where(c => c.Distance > 0 && c.Distance <= limit)
            .OrderBy(c => c.Distance).ThenBy(c => c.Candidate.Name, StringComparer.OrdinalIgnoreCase)
            .DistinctBy(c => c.Candidate.Id.ToLowerInvariant()).Take(MaxSimilar).Select(c => c.Candidate).ToArray();
        return near.Length == 0 ? null : near;
    }

    // Edit distance: the number of single-character insertions, deletions and replacements between two names.
    internal static int Distance(string a, string b)
    {
        var row = Enumerable.Range(0, b.Length + 1).ToArray();
        for (var i = 1; i <= a.Length; i++)
        {
            var diagonal = row[0];
            row[0] = i;
            for (var j = 1; j <= b.Length; j++)
            {
                var above = row[j];
                row[j] = Math.Min(Math.Min(row[j] + 1, row[j - 1] + 1), diagonal + (a[i - 1] == b[j - 1] ? 0 : 1));
                diagonal = above;
            }
        }
        return row[b.Length];
    }

    /// <summary>Resolves a validated resource ID or name. Never guesses between candidates.</summary>
    public static async Task<(Resolution? Resolution, NameIssue? Issue)> ResolveAsync(TriageContext context, string input,
        NameFilter filter)
    {
        if (Validate(input, filter) is { } invalid)
            return (null, invalid);
        if (LooksLikeId(input))
            return SubscriptionConflict(input, filter.Subscription) is { } conflict ? (null, conflict) : (FromId(input), null);
        var ct = context.Deadline;
        var scope = filter.Subscription is { } sub ? new[] { sub } : Array.Empty<string>();
        var pageTask = Triage.Observed(context.Azure.GraphFirstPageAsync(Query(input, filter), scope, ct));
        var subscriptions = await context.CaptureAsync(context.Azure.SubscriptionsAsync);
        var page = await pageTask;
        var readable = subscriptions.Value;
        var names = filter.Subscription is { } only
            ? readable?.FirstOrDefault(s => s?.Id?.Equals(only, StringComparison.OrdinalIgnoreCase) == true)?.Name is { Length: > 0 } name ? [name] : null
            : Triage.Names(readable);
        var outcome = Decide(input, page, filter.Subscription is null ? readable?.Length : 1, names);
        if (outcome.Issue is { Code: Ambiguous } issue && context.Choose?.Invoke(issue) is { } chosen)
            return (FromCandidate(input, chosen, "Chosen", issue.Scope), null);
        if (outcome.Issue is { Code: NotFound } missing)
            return (null, missing with { Similar = await SimilarAsync(context, input, filter, scope) });
        return outcome;
    }

    internal static (Resolution? Resolution, NameIssue? Issue) Decide(string input, GraphFirstPage page, int? subscriptions, string[]? names = null)
    {
        var rows = page.Rows.Select(ReadCandidate).DistinctBy(r => r.Id.ToLowerInvariant()).ToArray();
        var exact = rows.Where(r => r.Match == "exact").ToArray();
        var partial = rows.Where(r => r.Match != "exact").ToArray();
        var reasons = new List<string>();
        if (page.Truncated)
            reasons.Add("Resource Graph marked the result as truncated.");
        if (page.ScopeLimited)
            reasons.Add("The tenant has more subscriptions than one Resource Graph query covers, so some were not searched.");
        if (page.TotalRecords > page.Rows.Count && rows.Length > 0 && rows[^1].Match == "exact")
            reasons.Add("More exact matches may exist beyond the first page of results.");
        var scope = new ResolutionScope(subscriptions, reasons.Count == 0, reasons.ToArray());
        var where = Triage.SubscriptionList(subscriptions, names);

        if (exact.Length == 1 && scope.Complete)
            return (FromCandidate(input, exact[0], "Exact", scope), null);
        if (exact.Length >= 1 && !scope.Complete)
            return (null, new(Ambiguous, "ScopeIncomplete", $"The search for '{input}' was incomplete, so one match cannot be treated " +
                $"as the only one. {string.Join(' ', reasons)} Choose a resource ID, or narrow the search with --type, --rg or --sub.",
                exact.Take(MaxCandidates).ToArray(), exact.Length, scope));
        if (exact.Length > 1)
            return (null, new(Ambiguous, "MultipleExact", $"{exact.Length} resources are named '{input}' in {where}. azops does not pick one. Choose one.",
                exact.Take(MaxCandidates).ToArray(), exact.Length, scope));
        // An incomplete search is said first, whatever it returned: zero rows or partial matches prove nothing about the rest.
        var searched = scope.Complete ? where : "the part that was searched";
        var gap = scope.Complete ? "" : $"The search was incomplete, so an exact match may exist where it did not look. {string.Join(' ', reasons)} " +
            "Narrow the search with --sub, --rg or --type, or give the resource ID. ";
        if (partial.Length > 0)
        {
            var total = (int)Math.Min(int.MaxValue, Math.Max(page.TotalRecords, partial.Length));
            return (null, new(Ambiguous, scope.Complete ? "PartialOnly" : "ScopeIncomplete", $"{gap}No resource is named exactly '{input}' in {searched}. " +
                $"{total} resource name{(total == 1 ? " contains" : "s contain")} it (partial match). " +
                // A child resource is named with its parent in front, so its own name alone is never an exact match.
                (partial.Any(c => c.Name.EndsWith("/" + input, StringComparison.OrdinalIgnoreCase)) ? $"A child resource is named <parent>/{input}, so its own name alone is not an exact match. " : "") +
                "A partial match is never used on its own. Choose one.",
                partial.OrderBy(c => PartialRank(input, c)).Take(MaxCandidates).ToArray(), total, scope));
        }
        return (null, new(NotFound, scope.Complete ? null : "ScopeIncomplete", $"{gap}'{input}' was not found in {searched}. The name may be misspelled, you may lack read access, " +
            "the resource may have been deleted, or it may be too new to appear in Resource Graph. This does not show that the resource does not exist.",
            [], 0, scope));
    }

    // The order of partial matches, as in resolve-name.kql: a name that starts with the input before one that only
    // contains it, and a resource of its own before a child resource. The sort is stable, so ties keep the query's order.
    internal static int PartialRank(string input, Candidate c)
    {
        var starts = c.Name.StartsWith(input, StringComparison.OrdinalIgnoreCase);
        var own = !c.Name.Contains('/');
        return (starts, own) switch { (true, true) => 1, (true, false) => 2, (false, true) => 3, _ => 4 };
    }

    private static Resolution FromCandidate(string input, Candidate c, string match, ResolutionScope? scope) =>
        new(input, "Name", match, c.Id, c.Type, c.ResourceGroup, c.SubscriptionId, c.Location, scope);

    private static Candidate ReadCandidate(Dictionary<string, JsonElement> row)
    {
        string Text(string key) => row.TryGetValue(key, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString()! : "";
        return new(Text("match") == "exact" ? "exact" : "partial", Text("id"), Text("name"), Text("type"), Text("resourceGroup"),
            Text("subscriptionId"), Text("location"));
    }

    private static NameIssue Issue(string code, string? reason, string message) => new(code, reason, message, [], 0, null);
}
