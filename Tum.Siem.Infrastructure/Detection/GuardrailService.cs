// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Tum.Siem.Application.Ports.Detection;
using Tum.Siem.Domain.Configuration;
using Tum.Siem.Domain.Entities.Detection;
using Tum.Siem.Domain.Entities.Identity;
using Tum.Siem.Infrastructure.Serialization;
using Tum.Siem.Infrastructure.Tenancy;
using Tum.Trust.Security.Core.Interfaces.Logging;
using Tum.Trust.Security.Core.Models.Logging;
using Tum.Trust.Security.Infrastructure.Logging;

namespace Tum.Siem.Infrastructure.Detection;

/// <summary>
/// Guardrail rules per tenant. They fail closed: a rule that times out, a rule file that cannot be read and a ledger that
/// refuses the verdict all deny.
/// ponytail: one JSON file per tenant, read once and kept in memory; move it to the control-plane store when several nodes
/// have to share the rules.
/// </summary>
public sealed class GuardrailService : IGuardrailService
{
    public const string FileName = "ai_guardrails.json";
    public const int MaxRules = 100;
    public const int MaxPatternLength = 500;
    public const int MinSigningKeyLength = 32;
    public const int MinTimeoutMs = 500;
    public const int MaxTimeoutMs = 10_000;
    private const int MaxDescriptionLength = 300;
    private const int MaxUrlLength = 2_000;

    // Matching is linear in the input (NonBacktracking), so this only ends a match on a server that is badly overloaded.
    private static readonly TimeSpan MatchTimeout = TimeSpan.FromSeconds(1);

    private static readonly Regex IdPattern = new(@"^[a-z0-9][a-z0-9-]{1,62}\z", RegexOptions.CultureInvariant, TimeSpan.FromMilliseconds(50));
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web) { WriteIndented = true };

    /// <summary>The fields a rule can look at, per stage.</summary>
    private static readonly Dictionary<string, string[]> FieldsOf = new(StringComparer.Ordinal)
    {
        [GuardrailStages.PreLlm] = ["text", "destination", "provider", "model", "purpose"],
        [GuardrailStages.PreTool] = ["tool", "argument"],
        [GuardrailStages.PreAction] = ["action", "target", "source", "playbook", "severity", "client-ip", "user", "host", "alert"],
        [GuardrailStages.PostAction] = ["action", "target", "source", "playbook", "severity", "client-ip", "user", "host", "alert", "outcome"]
    };

    private static readonly Dictionary<string, string[]> EffectsOf = new(StringComparer.Ordinal)
    {
        [GuardrailStages.PreLlm] = [GuardrailEffects.Warn, GuardrailEffects.Deny],
        [GuardrailStages.PreTool] = [GuardrailEffects.Warn, GuardrailEffects.Deny],
        [GuardrailStages.PreAction] = [GuardrailEffects.Warn, GuardrailEffects.RequireApproval, GuardrailEffects.Deny],
        [GuardrailStages.PostAction] = [GuardrailEffects.Warn]
    };

    private static readonly string[] ByStrictness = [GuardrailEffects.None, GuardrailEffects.Warn, GuardrailEffects.RequireApproval, GuardrailEffects.Deny];

    // Copies, not the rule object: what is enforced stays what was recorded, whatever a caller does with its pack.
    private sealed record CompiledRule(string Id, string Stage, string Effect, (string Field, Regex Pattern)[] Conditions);

    /// <summary>Rules is null when the file cannot be read: then everything is denied until the rules are saved again.</summary>
    private sealed record TenantRules(GuardrailPackDto Pack, IReadOnlyList<CompiledRule>? Rules);

    private readonly ConcurrentDictionary<string, TenantRules> _tenants = new(StringComparer.Ordinal);
    private readonly SemaphoreSlim _saving = new(1, 1);
    private readonly ITamperProofLogStorage _ledger;
    private readonly string _storageDirectory;
    private readonly ILogger<GuardrailService> _logger;
    private readonly GuardrailWebhook _webhook;
    private readonly bool _canSign;

    public GuardrailService(ITamperProofLogStorage ledger, IOptions<SiemServerOptions> options, ILogger<GuardrailService> logger, IHttpClientFactory? http = null, TimeProvider? timeProvider = null)
    {
        string? key = options?.Value?.GuardrailWebhookSigningKey is { } k && !string.IsNullOrWhiteSpace(k) ? k : null;
        if (key is { Length: < MinSigningKeyLength })
        {
            throw new ArgumentException($"Siem:GuardrailWebhookSigningKey must be at least {MinSigningKeyLength} characters.", nameof(options));
        }

        _canSign = key != null && http != null;
        _webhook = new GuardrailWebhook(http, key, timeProvider ?? TimeProvider.System);
        _ledger = ledger ?? throw new ArgumentNullException(nameof(ledger));
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
        string dir = (options?.Value ?? new SiemServerOptions()).StorageDirectory;
        _storageDirectory = Path.IsPathRooted(dir) ? dir : Path.Combine(AppContext.BaseDirectory, dir);
    }

    public GuardrailPackDto GetPack(string tenantId)
    {
        var rules = RulesOf(tenantId);
        return rules.Rules != null ? Copy(rules.Pack) : throw new InvalidOperationException("The saved guardrail rules cannot be read, so everything they cover is denied. Save the rules again.");
    }

    public string VersionOf(GuardrailPackDto? pack) => pack == null ? "unreadable" : Sha256(AotJson.Serialize(pack, Json));

    private static string Sha256(string json) => Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(json))).ToLowerInvariant();

    public async Task<GuardrailPackDto> SavePackAsync(string tenantId, GuardrailPackDto pack, string actor, CancellationToken cancellationToken = default, string? expectedVersion = null)
    {
        ArgumentNullException.ThrowIfNull(pack);
        string reason = LogText.Sanitize(pack.Justification?.Trim());
        var rules = Compile(pack);
        if (pack.Webhook != null && !_canSign)
        {
            throw new ArgumentException("A policy service needs signed questions: set Siem:GuardrailWebhookSigningKey on the server first.");
        }

        pack = Copy(pack) with { Justification = null };   // the caller keeps its own object
        var next = new TenantRules(pack, rules);
        string tenant = Tenant(tenantId);
        string path = PathOf(tenant);
        string json = AotJson.Serialize(pack, Json);

        await _saving.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            if (expectedVersion != null && expectedVersion != VersionOf(RulesOf(tenant) is { Rules: not null } saved ? saved.Pack : null))
            {
                throw new GuardrailRulesChangedException();
            }

            var conflicts = Loosens(RulesOf(tenant), pack);
            if (conflicts.Count > 0 && reason.Length == 0)
            {
                throw new GovernanceConflictException(conflicts);
            }

            if (conflicts.Count > 0 && reason.Length is < ContainmentApprovalService.MinJustificationLength or > ContainmentApprovalService.MaxJustificationLength)
            {
                throw new ArgumentException($"A justification of {ContainmentApprovalService.MinJustificationLength}-{ContainmentApprovalService.MaxJustificationLength} characters is required.");
            }

            Directory.CreateDirectory(Path.GetDirectoryName(path)!);
            await File.WriteAllTextAsync(path + ".tmp", json, cancellationToken).ConfigureAwait(false);
            string sha256 = Sha256(json);
            // Recorded first: rules never change without a trace.
            await LedgerOf(tenant).AppendEntryAsync(Entry(
                conflicts.Count > 0 ? "GUARDRAIL.GOVERNANCE_OVERRIDE" : "GUARDRAIL.RULES_CHANGED", actor,
                $"rules={pack.Rules.Count} autonomy={pack.Autonomy} sha256={sha256}" +
                (conflicts.Count > 0 ? $" conflicts=\"{string.Join(' ', conflicts)}\" justification=\"{reason}\"" : string.Empty)), CancellationToken.None).ConfigureAwait(false);
            File.Move(path + ".tmp", path, overwrite: true);
            _tenants[tenant] = next;
        }
        finally
        {
            _saving.Release();
        }

        return Copy(pack);
    }

    public string AutonomyOf(string tenantId)
    {
        var rules = RulesOf(tenantId);
        return rules.Rules != null ? rules.Pack.Autonomy : AiAutonomyLevels.Observe;
    }

    /// <summary>
    /// What the change takes away from the saved rules. A pattern that differs counts, because whether it still covers
    /// everything it did cannot be decided in general.
    /// </summary>
    private static List<string> Loosens(TenantRules saved, GuardrailPackDto next)
    {
        if (saved.Rules == null)
        {
            return ["The saved rules cannot be read, so what this change takes away is unknown."];
        }

        var conflicts = new List<string>();
        if (Rank(next.Autonomy) > Rank(saved.Pack.Autonomy))
        {
            conflicts.Add($"The AI may do more on its own: {saved.Pack.Autonomy} becomes {next.Autonomy}.");
        }

        foreach (var old in saved.Pack.Rules)
        {
            var now = next.Rules.Find(r => r.Id == old.Id);
            if (now == null)
            {
                conflicts.Add($"Rule {old.Id} is removed.");
            }
            else if (now.Stage != old.Stage || now.Match.Count != old.Match.Count || now.Match.Any(m => old.Match.GetValueOrDefault(m.Key) != m.Value))
            {
                conflicts.Add($"Rule {old.Id} applies to something else.");
            }
            else if (Array.IndexOf(ByStrictness, now.Effect) < Array.IndexOf(ByStrictness, old.Effect))
            {
                conflicts.Add($"Rule {old.Id} is less strict: {old.Effect} becomes {now.Effect}.");
            }
        }

        if (saved.Pack.Webhook is { } before)
        {
            if (next.Webhook is not { } after)
            {
                conflicts.Add("The policy service is no longer asked.");
            }
            else
            {
                if (after.Url != before.Url)
                {
                    conflicts.Add("Another policy service is asked.");
                }

                conflicts.AddRange(before.Stages.Except(after.Stages).Select(s => $"The policy service is no longer asked at {s}."));
                if (before.OnError == GuardrailEffects.Deny && after.OnError != GuardrailEffects.Deny)
                {
                    conflicts.Add("What the policy service does not answer goes ahead.");
                }
            }
        }

        return conflicts;

        static int Rank(string level) => AiAutonomyLevels.All.ToList().IndexOf(level);
    }

    private static GuardrailPackDto Copy(GuardrailPackDto pack) => pack with
    {
        Rules = [.. pack.Rules.Select(r => r with { Match = new(r.Match) })],
        Webhook = pack.Webhook == null ? null : pack.Webhook with { Stages = [.. pack.Webhook.Stages] }
    };

    public GuardrailVerdict DryRun(string tenantId, GuardrailDryRunRequest request)
    {
        ArgumentNullException.ThrowIfNull(request);
        if (!FieldsOf.TryGetValue(request.Stage ?? string.Empty, out string[]? known))
        {
            throw new ArgumentException($"stage must be one of {string.Join("/", FieldsOf.Keys)}.");
        }

        if (request.Fields?.Keys.FirstOrDefault(f => !known.Contains(f)) is { } unknown)
        {
            throw new ArgumentException($"Unknown field '{unknown}'; {request.Stage} has {string.Join(", ", known)}.");
        }

        var rules = request.Pack != null ? Compile(request.Pack) : RulesOf(tenantId).Rules;
        return Evaluate(rules, request.Stage!, (request.Fields ?? []).ToDictionary(f => f.Key, f => (IReadOnlyList<string>)[f.Value ?? string.Empty]));
    }

    public GuardrailVerdict Evaluate(string tenantId, string stage, IReadOnlyDictionary<string, IReadOnlyList<string>> fields)
        => Evaluate(RulesOf(tenantId).Rules, stage, fields);

    private GuardrailVerdict Evaluate(IReadOnlyList<CompiledRule>? rules, string stage, IReadOnlyDictionary<string, IReadOnlyList<string>> fields)
    {
        if (rules == null)
        {
            return new GuardrailVerdict(GuardrailEffects.Deny, [], "the saved guardrail rules cannot be read");
        }

        int strictest = 0;
        var matched = new List<string>();
        string? failed = null;
        foreach (var rule in rules.Where(r => r.Stage == stage))
        {
            string effect = rule.Effect;
            try
            {
                if (!rule.Conditions.All(c => fields.TryGetValue(c.Field, out var values) && values.Any(c.Pattern.IsMatch)))
                {
                    continue;
                }
            }
            catch (RegexMatchTimeoutException ex)
            {
                _logger.LogError(ex, "Guardrail rule {Rule} timed out, which counts as a denial.", rule.Id);
                failed ??= rule.Id;
                effect = GuardrailEffects.Deny;
            }

            matched.Add(rule.Id);
            strictest = Math.Max(strictest, Array.IndexOf(ByStrictness, effect));
        }

        if (matched.Count == 0)
        {
            return GuardrailVerdict.NoMatch;
        }

        return new GuardrailVerdict(ByStrictness[strictest], matched, failed != null
            ? $"guardrail rule {failed} could not be evaluated in time"
            : $"guardrail {(matched.Count == 1 ? "rule" : "rules")} {string.Join(", ", matched)}");
    }

    public bool AsksPolicyService(string tenantId, string stage) => RulesOf(tenantId).Pack.Webhook?.Stages.Contains(stage) == true;

    /// <summary>The verdict after the tenant's policy service was asked: the stricter of the two. Never throws.</summary>
    private async Task<GuardrailVerdict> AskPolicyServiceAsync(string tenantId, string stage, GuardrailVerdict verdict, IReadOnlyDictionary<string, IReadOnlyList<string>> fields, string? correlationId)
    {
        if (verdict.Denied || RulesOf(tenantId).Pack.Webhook is not { } webhook || !webhook.Stages.Contains(stage))
        {
            return verdict;
        }

        string effect;
        string reason;
        try
        {
            var question = new GuardrailQuestion(Guid.NewGuid().ToString("N"), Tenant(tenantId), stage, correlationId, GuardrailWebhook.Shown(fields), verdict.Effect, verdict.RuleIds);
            (effect, reason) = await _webhook.AskAsync(webhook, question, EffectsOf[stage]).ConfigureAwait(false);
            reason = $"the policy service answered {effect}{(reason.Length > 0 ? ": " + reason : string.Empty)}";
        }
        catch (Exception ex)
        {
            _logger.LogWarning("The policy service of tenant {Tenant} gave no valid answer at {Stage}: {Error}.", LogText.Sanitize(tenantId), stage, ex.GetType().Name);
            bool deny = webhook.OnError == GuardrailEffects.Deny && stage != GuardrailStages.PostAction;
            effect = deny ? GuardrailEffects.Deny : GuardrailEffects.Warn;
            reason = "the policy service gave no valid answer";
        }

        if (effect == GuardrailEffects.None)
        {
            return verdict;
        }

        return verdict with
        {
            Effect = ByStrictness[Math.Max(Array.IndexOf(ByStrictness, verdict.Effect), Array.IndexOf(ByStrictness, effect))],
            Reason = verdict.Reason == null ? reason : $"{verdict.Reason}; {reason}"
        };
    }

    public async Task<GuardrailVerdict> RecordAsync(string tenantId, string stage, GuardrailVerdict verdict, IReadOnlyDictionary<string, IReadOnlyList<string>> fields, string? actor, string context, string? correlationId = null)
    {
        ArgumentNullException.ThrowIfNull(verdict);
        ArgumentNullException.ThrowIfNull(fields);
        verdict = await AskPolicyServiceAsync(tenantId, stage, verdict, fields, correlationId).ConfigureAwait(false);
        if (verdict.Effect == GuardrailEffects.None)
        {
            return verdict;
        }

        try
        {
            var entry = Entry("GUARDRAIL." + verdict.Effect.ToUpperInvariant(), actor, $"stage={stage} {context} reason=\"{verdict.Reason}\"");
            entry.CorrelationId = correlationId ?? entry.CorrelationId;
            await LedgerOf(Tenant(tenantId)).AppendEntryAsync(entry, CancellationToken.None).ConfigureAwait(false);
            return verdict;
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Guardrail verdict {Effect} could not be recorded, which counts as a denial.", verdict.Effect);
            return verdict with { Effect = GuardrailEffects.Deny, Reason = $"{verdict.Reason}; the ledger refused the record" };
        }
    }

    private static List<CompiledRule> Compile(GuardrailPackDto pack)
    {
        if (pack.Rules is not { } rules || rules.Count > MaxRules || rules.Contains(null!))
        {
            throw new ArgumentException($"rules must be a list of at most {MaxRules} rules.");
        }

        if (!AiAutonomyLevels.All.Contains(pack.Autonomy))
        {
            throw new ArgumentException($"autonomy must be one of {string.Join("/", AiAutonomyLevels.All)}.");
        }

        CheckWebhook(pack.Webhook);
        var ids = new HashSet<string>(StringComparer.Ordinal);
        var compiled = new List<CompiledRule>(rules.Count);
        foreach (var rule in rules)
        {
            if (!IdPattern.IsMatch(rule.Id ?? string.Empty))
            {
                throw new ArgumentException("A rule id must be 2-63 lowercase letters, digits or dashes.");
            }

            if (!ids.Add(rule.Id!))
            {
                throw new ArgumentException($"Rule id '{rule.Id}' is used twice.");
            }

            if (!FieldsOf.TryGetValue(rule.Stage ?? string.Empty, out string[]? known))
            {
                throw new ArgumentException($"Rule '{rule.Id}': stage must be one of {string.Join("/", FieldsOf.Keys)}.");
            }

            if (!EffectsOf[rule.Stage!].Contains(rule.Effect))
            {
                throw new ArgumentException($"Rule '{rule.Id}': effect must be one of {string.Join("/", EffectsOf[rule.Stage!])} at {rule.Stage}. Rules can only tighten.");
            }

            if (rule.Description?.Length > MaxDescriptionLength)
            {
                throw new ArgumentException($"Rule '{rule.Id}': description is longer than {MaxDescriptionLength} characters.");
            }

            if (rule.Match is not { Count: > 0 })
            {
                throw new ArgumentException($"Rule '{rule.Id}': match needs at least one field.");
            }

            compiled.Add(new CompiledRule(rule.Id!, rule.Stage!, rule.Effect, rule.Match.Select(m => known.Contains(m.Key)
                ? (m.Key, Pattern(rule.Id!, m.Key, m.Value))
                : throw new ArgumentException($"Rule '{rule.Id}': unknown field '{m.Key}'; {rule.Stage} has {string.Join(", ", known)}.")).ToArray()));
        }

        return compiled;
    }

    private static void CheckWebhook(GuardrailWebhookDto? webhook)
    {
        if (webhook == null)
        {
            return;
        }

        if (webhook.Url is not { Length: > 0 and <= MaxUrlLength } || !Uri.TryCreate(webhook.Url, UriKind.Absolute, out var uri) ||
            uri.Scheme != Uri.UriSchemeHttps || uri.UserInfo.Length > 0 || uri.Fragment.Length > 0)
        {
            throw new ArgumentException("webhook: url must be an https address without a user name or fragment.");
        }

        if (webhook.Stages is not { Count: > 0 } || webhook.Stages.Distinct().Count() != webhook.Stages.Count || !webhook.Stages.All(s => s != null && FieldsOf.ContainsKey(s)))
        {
            throw new ArgumentException($"webhook: stages must name one or more of {string.Join("/", FieldsOf.Keys)}, each once.");
        }

        if (webhook.OnError is not (GuardrailEffects.Deny or GuardrailWebhook.Allow))
        {
            throw new ArgumentException("webhook: onError must be deny or allow.");
        }

        if (webhook.TimeoutMs is < MinTimeoutMs or > MaxTimeoutMs)
        {
            throw new ArgumentException($"webhook: timeoutMs must be {MinTimeoutMs}-{MaxTimeoutMs}.");
        }
    }

    private static Regex Pattern(string ruleId, string field, string? pattern)
    {
        if (string.IsNullOrWhiteSpace(pattern) || pattern.Length > MaxPatternLength)
        {
            throw new ArgumentException($"Rule '{ruleId}': the pattern for {field} must be 1-{MaxPatternLength} characters.");
        }

        try
        {
            // NonBacktracking refuses the constructs that make a match take exponential time.
            return new Regex(pattern, RegexOptions.NonBacktracking | RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, MatchTimeout);
        }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException)
        {
            throw new ArgumentException($"Rule '{ruleId}': the pattern for {field} is not a usable regular expression (lookarounds, backreferences and very large repeats are not supported): {ex.Message}", ex);
        }
    }

    private TenantRules RulesOf(string tenantId) => _tenants.GetOrAdd(Tenant(tenantId), Load);

    private TenantRules Load(string tenant)
    {
        string path = PathOf(tenant);
        try
        {
            var pack = AotJson.Deserialize<GuardrailPackDto>(File.ReadAllText(path), Json) ?? throw new JsonException("The file is empty.");
            return new TenantRules(pack, Compile(pack));
        }
        catch (Exception ex) when (ex is FileNotFoundException or DirectoryNotFoundException)
        {
            return new TenantRules(new GuardrailPackDto(), []);   // certain that there are none; File.Exists also says no when it cannot look
        }
        catch (Exception ex) when (ex is JsonException or ArgumentException or IOException or UnauthorizedAccessException)
        {
            _logger.LogCritical(ex, "The guardrail rules of tenant {Tenant} cannot be read. AI calls and containment steps are denied until they are saved again.", tenant);
            return new TenantRules(new GuardrailPackDto(), null);
        }
    }

    /// <summary>Normalized and valid, so it is safe as a directory name.</summary>
    private static string Tenant(string tenantId)
    {
        string tenant = TenantIds.Normalize(tenantId);
        return TenantIds.IsValid(tenant) ? tenant : throw new InvalidOperationException($"Invalid tenant id '{LogText.Sanitize(tenant)}'.");
    }

    private string PathOf(string tenant)
        => Path.Combine(tenant == TenantIds.Default ? _storageDirectory : TenantRoutedLedger.TenantDirectory(_storageDirectory, tenant), FileName);

    private ITamperProofLogStorage LedgerOf(string tenant) => (_ledger as ILedgerStorageTargetProvider)?.ResolveStorageForTarget(tenant) ?? _ledger;

    private static TumLogEntry Entry(string eventName, string? actor, string payload) => new()
    {
        EventName = eventName,
        StandardAction = eventName,
        Category = LogCategory.AuditTrail,
        Severity = "Warning",
        ApplicationName = "TUM-SIEM-GUARDRAILS",
        UserId = actor,
        CorrelationId = AiDecisionTrailDto.RulesCorrelation,
        TimestampUtc = DateTimeOffset.UtcNow,
        PayloadSanitized = payload
    };
}
