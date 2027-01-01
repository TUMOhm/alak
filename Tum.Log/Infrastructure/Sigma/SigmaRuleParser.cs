// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the Apache License, Version 2.0. See Tum.Log/LICENSE for license information.

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;
using System.Text.Json;
using Tum.Trust.Security.Core.Models.Sigma;

namespace Tum.Trust.Security.Infrastructure.Sigma
{
    /// <summary>
    /// Diagnostic metadata captured while parsing a Sigma YAML rule so compatibility validation can
    /// report missing fields, unsupported YAML structures (e.g., keyword-only selections or timeframe),
    /// and DRL-1.1 attribution accurately without relying on post-hoc heuristics.
    /// </summary>
    public sealed record SigmaYamlParseMetadata
    {
        public bool HasExplicitId { get; init; }
        public bool HasTitle { get; init; }
        public bool HasDescription { get; init; }
        public bool HasStatus { get; init; }
        public bool HasLevel { get; init; }
        public bool HasLogSource { get; init; }
        public bool HasAuthor { get; init; }
        public bool HasLicense { get; init; }
        public bool HasReferences { get; init; }
        public bool HasTimeframe { get; init; }
        public bool HasCondition { get; init; }
        public IReadOnlyList<string> KeywordOnlySelectors { get; init; } = Array.Empty<string>();
    }

    /// <summary>
    /// Lightweight, zero-dependency, Native AOT-compatible parser for open SigmaHQ YAML rule definitions.
    /// </summary>
    public static class SigmaRuleParser
    {
        private static readonly char[] ColonSeparator = [':'];
        /// <summary>
        /// Parses a Sigma rule from a YAML string.
        /// </summary>
        /// <param name="yaml">YAML formatted Sigma rule.</param>
        /// <returns>Populated <see cref="SigmaRule"/> instance.</returns>
        public static SigmaRule ParseYaml(string yaml) => ParseYamlWithMetadata(yaml).Rule;

        /// <summary>
        /// Parses a Sigma rule from a YAML string together with structural parse diagnostics.
        /// </summary>
        public static (SigmaRule Rule, SigmaYamlParseMetadata Metadata) ParseYamlWithMetadata(string yaml)
        {
            if (string.IsNullOrWhiteSpace(yaml))
            {
                throw new ArgumentException("Sigma rule YAML cannot be empty", nameof(yaml));
            }

            yaml = yaml.TrimStart('\uFEFF');

            var rule = new SigmaRule();
            using var reader = new StringReader(yaml);
            string? line;
            string currentSection = string.Empty;
            string currentSelector = string.Empty;
            string currentField = string.Empty;
            int? detectionSelectorIndent = null;
            int? selectorListIndent = null; // indent of the '-' items when the selector itself is a list
            Dictionary<string, List<string>>? currentFields = null;
            var selectorLists = new Dictionary<string, List<Dictionary<string, List<string>>>>(StringComparer.OrdinalIgnoreCase);
            var correlationLines = new List<(int Indent, string Text)>();
            var keywordOnlySelectors = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

            bool hasExplicitId = false;
            bool hasTitle = false;
            bool hasDescription = false;
            bool hasStatus = false;
            bool hasLevel = false;
            bool hasLogSource = false;
            bool hasAuthor = false;
            bool hasLicense = false;
            bool hasReferences = false;
            bool hasTimeframe = false;
            bool hasCondition = false;

            while ((line = reader.ReadLine()) != null)
            {
                line = StripInlineComment(line);
                string trimmed = line.Trim();
                if (string.IsNullOrEmpty(trimmed) || trimmed.StartsWith('#'))
                {
                    continue;
                }

                int indent = line.Length - line.TrimStart().Length;

                // Root-level fields (flush-left '-' list items belong to the active root list section)
                if (indent == 0 && !(trimmed.StartsWith('-') && currentSection is "tags" or "falsepositives" or "references"))
                {
                    currentSection = string.Empty;
                    currentSelector = string.Empty;
                    currentField = string.Empty;
                    detectionSelectorIndent = null;

                    var colonIndex = line.IndexOf(':');
                    if (colonIndex > 0)
                    {
                        string key = line.Substring(0, colonIndex).Trim();
                        string rawVal = line.Substring(colonIndex + 1).Trim();
                        string val = DecodeRootScalar(rawVal);

                        switch (key.ToLowerInvariant())
                        {
                            case "title":
                                rule.Title = val;
                                if (!string.IsNullOrWhiteSpace(val)) hasTitle = true;
                                break;
                            case "name":
                                rule.Name = val;
                                break;
                            case "author":
                                rule.Author = val;
                                if (!string.IsNullOrWhiteSpace(val)) hasAuthor = true;
                                break;
                            case "license":
                                rule.License = val;
                                if (!string.IsNullOrWhiteSpace(val)) hasLicense = true;
                                break;
                            case "references":
                                currentSection = "references";
                                if (TryParseFlowSequence(rawVal, out var inlineReferences))
                                {
                                    foreach (string reference in inlineReferences)
                                    {
                                        if (string.IsNullOrWhiteSpace(reference))
                                        {
                                            continue;
                                        }

                                        rule.References.Add(reference);
                                        hasReferences = true;
                                    }
                                }
                                break;
                            case "correlation":
                                if (rawVal.Length > 0)
                                {
                                    rule.Correlation = SigmaCorrelationParser.ParseYamlInline(rawVal);
                                    currentSection = string.Empty;
                                }
                                else
                                {
                                    currentSection = "correlation";
                                }
                                break;
                            case "id":
                                if (!string.IsNullOrWhiteSpace(val))
                                {
                                    rule.Id = val;
                                    hasExplicitId = true;
                                }
                                break;
                            case "description":
                                rule.Description = val;
                                if (!string.IsNullOrWhiteSpace(val)) hasDescription = true;
                                break;
                            case "status":
                                // A blank status is treated like an omitted one (the model default stays).
                                if (!string.IsNullOrWhiteSpace(val))
                                {
                                    rule.Status = val;
                                    hasStatus = true;
                                }
                                break;
                            case "level":
                                rule.Level = ParseLevel(val);
                                if (!string.IsNullOrWhiteSpace(val)) hasLevel = true;
                                break;
                            case "tags":
                                currentSection = "tags";
                                break;
                            case "logsource":
                                hasLogSource = true;
                                if (rawVal.Length > 0)
                                {
                                    ParseInlineLogSource(rawVal, rule.LogSource);
                                    currentSection = string.Empty;
                                }
                                else
                                {
                                    currentSection = "logsource";
                                }
                                break;
                            case "detection":
                                currentSection = "detection";
                                break;
                            case "falsepositives":
                                currentSection = "falsepositives";
                                break;
                        }
                    }
                    continue;
                }

                // Sub-sections
                if (currentSection == "correlation")
                {
                    correlationLines.Add((indent, trimmed));
                }
                else if (currentSection == "tags" && trimmed.StartsWith('-'))
                {
                    string item = DecodeListItem(trimmed.Substring(1).Trim());
                    if (!string.IsNullOrWhiteSpace(item)) rule.Tags.Add(item);
                }
                else if (currentSection == "references" && trimmed.StartsWith('-'))
                {
                    string item = DecodeListItem(trimmed.Substring(1).Trim());
                    if (!string.IsNullOrWhiteSpace(item))
                    {
                        rule.References.Add(item);
                        hasReferences = true;
                    }
                }
                else if (currentSection == "falsepositives" && trimmed.StartsWith('-'))
                {
                    string item = DecodeListItem(trimmed.Substring(1).Trim());
                    if (!string.IsNullOrWhiteSpace(item)) rule.FalsePositives.Add(item);
                }
                else if (currentSection == "logsource")
                {
                    var parts = trimmed.Split(ColonSeparator, 2);
                    if (parts.Length == 2)
                    {
                        string k = parts[0].Trim().ToLowerInvariant();
                        string v = DecodeListItem(parts[1].Trim());
                        if (k == "category") rule.LogSource.Category = v;
                        else if (k == "product") rule.LogSource.Product = v;
                        else if (k == "service") rule.LogSource.Service = v;
                    }
                }
                else if (currentSection == "detection")
                {
                    var colonIdx = trimmed.IndexOf(':');
                    if (colonIdx > 0 && !trimmed.StartsWith('-'))
                    {
                        detectionSelectorIndent ??= indent;
                    }

                    if (detectionSelectorIndent.HasValue && indent <= detectionSelectorIndent.Value && colonIdx > 0 && !trimmed.StartsWith('-'))
                    {
                        string key = trimmed.Substring(0, colonIdx).Trim();
                        string val = trimmed.Substring(colonIdx + 1).Trim().Trim('\'', '"');

                        if (key.Equals("condition", StringComparison.OrdinalIgnoreCase))
                        {
                            rule.Condition = val;
                            hasCondition = !string.IsNullOrWhiteSpace(val);
                            currentSelector = string.Empty;
                            currentField = string.Empty;
                        }
                        else if (key.Equals("timeframe", StringComparison.OrdinalIgnoreCase))
                        {
                            hasTimeframe = true;
                            currentSelector = string.Empty;
                            currentField = string.Empty;
                        }
                        else
                        {
                            currentSelector = key;
                            currentField = string.Empty;
                            selectorListIndent = null;
                            if (!rule.Selections.TryGetValue(currentSelector, out currentFields))
                            {
                                currentFields = new Dictionary<string, List<string>>(StringComparer.OrdinalIgnoreCase);
                                rule.Selections[currentSelector] = currentFields;
                            }
                        }
                    }
                    else if (!string.IsNullOrEmpty(currentSelector))
                    {
                        if (trimmed.StartsWith('-') && (currentField.Length == 0 || indent == selectorListIndent))
                        {
                            // An item of the selector's own list: a keyword, or a group of fields. Any item matches.
                            selectorListIndent ??= indent;
                            if (!selectorLists.TryGetValue(currentSelector, out var items))
                            {
                                items = new List<Dictionary<string, List<string>>>();
                                selectorLists[currentSelector] = items;
                            }

                            string item = trimmed.Substring(1).Trim();
                            if (item.Length == 0 || item[0] is '{' or '[')
                            {
                                // '-' alone: the fields follow. Inline collections are unsupported: no fields, so the rule is rejected.
                                currentField = string.Empty;
                                currentFields = new Dictionary<string, List<string>>(StringComparer.OrdinalIgnoreCase);
                                items.Add(currentFields);
                            }
                            else if (TrySplitFieldItem(item, out string itemField, out string itemValue))
                            {
                                currentField = itemField;
                                currentFields = new Dictionary<string, List<string>>(StringComparer.OrdinalIgnoreCase);
                                items.Add(currentFields);
                                AddFieldValue(currentFields, itemField, itemValue);
                            }
                            else
                            {
                                currentField = string.Empty;
                                currentFields = null;
                                AddKeyword(items, DecodeListItem(item));
                            }
                        }
                        else if (trimmed.StartsWith('-'))
                        {
                            if (currentFields != null && currentFields.TryGetValue(currentField, out var list))
                            {
                                list.Add(DecodeListItem(trimmed.Substring(1).Trim()));
                            }
                        }
                        else if (colonIdx > 0 && currentFields != null)
                        {
                            currentField = DecodeRootScalar(trimmed.Substring(0, colonIdx).Trim());
                            AddFieldValue(currentFields, currentField, trimmed.Substring(colonIdx + 1).Trim());
                        }
                    }
                }
            }

            ApplySelectorLists(rule, selectorLists);

            if (correlationLines.Count > 0)
            {
                rule.Correlation = SigmaCorrelationParser.ParseYamlBlock(correlationLines);
            }

            var metadata = new SigmaYamlParseMetadata
            {
                HasExplicitId = hasExplicitId,
                HasTitle = hasTitle,
                HasDescription = hasDescription,
                HasStatus = hasStatus,
                HasLevel = hasLevel,
                HasLogSource = hasLogSource,
                HasAuthor = hasAuthor,
                HasLicense = hasLicense,
                HasReferences = hasReferences,
                HasTimeframe = hasTimeframe,
                HasCondition = hasCondition,
                KeywordOnlySelectors = keywordOnlySelectors.OrderBy(s => s, StringComparer.OrdinalIgnoreCase).ToArray()
            };

            return (rule, metadata);
        }

        private static void AddFieldValue(Dictionary<string, List<string>> fields, string field, string rawValue)
        {
            string val = DecodeRootScalar(rawValue);
            if (!fields.TryGetValue(field, out var fieldValues))
            {
                fieldValues = new List<string>();
                fields[field] = fieldValues;
            }

            // An unquoted flow list is the same as the block list (a quoted '[a, b]' stays a literal).
            if (TryParseFlowSequence(rawValue, out var flowItems))
            {
                if (flowItems.Count == 0 && rawValue.Trim('[', ']', ' ', '\t').Length > 0)
                {
                    // Malformed list ([a, , b], nested, unbalanced quote): drop what an earlier repeat
                    // of this field gave too, so the field has no values and the rule is rejected.
                    fieldValues.Clear();
                }

                fieldValues.AddRange(flowItems);
            }
            else if (rawValue.StartsWith('['))
            {
                // An unquoted '[' that is not a complete one-line flow list (e.g. the first line of a
                // list continued on the next line) is unsupported: no values, so the rule is skipped
                // instead of matching the literal first line.
                fieldValues.Clear();
            }
            else if (!string.IsNullOrEmpty(val) || IsQuotedScalar(rawValue))
            {
                fieldValues.Add(val);
            }
        }

        /// <summary>
        /// Splits a list item written as <c>Field|modifier: value</c>. A quoted item, or a key with a space in it
        /// (<c>- Failed password: x</c>), is a keyword.
        /// </summary>
        private static bool TrySplitFieldItem(string item, out string field, out string rawValue)
        {
            field = rawValue = string.Empty;
            int colon;
            if (item[0] is '\'' or '"')
            {
                int close = item.IndexOf(item[0], 1);
                if (close < 0 || close + 1 >= item.Length || item[close + 1] != ':')
                {
                    return false;
                }

                colon = close + 1;
            }
            else
            {
                colon = item.IndexOf(':');
                while (colon >= 0 && colon + 1 < item.Length && !char.IsWhiteSpace(item[colon + 1]))
                {
                    colon = item.IndexOf(':', colon + 1);
                }

                if (colon <= 0 || item.AsSpan(0, colon).IndexOfAny(' ', '\t') >= 0)
                {
                    return false;
                }
            }

            field = DecodeRootScalar(item.Substring(0, colon));
            rawValue = item.Substring(colon + 1).Trim();
            return true;
        }

        internal static string DecodeListItem(string raw)
            => raw.Length >= 2 && raw[0] == '\'' && raw[^1] == '\'' ? DecodeRootScalar(raw) : raw.Trim('\'', '"');

        /// <summary>The keywords of a list are one alternative: any of them matches.</summary>
        private static void AddKeyword(List<Dictionary<string, List<string>>> items, string keyword)
        {
            var keywords = items.Find(f => f.Count == 1 && f.ContainsKey(string.Empty));
            if (keywords == null)
            {
                keywords = new Dictionary<string, List<string>>(StringComparer.OrdinalIgnoreCase) { [string.Empty] = new List<string>() };
                items.Add(keywords);
            }

            keywords[string.Empty].Add(keyword);
        }

        /// <summary>Largest number of selector references a condition may grow to when selector lists are spelled out.</summary>
        private const int MaxSelectorListTerms = 512;

        /// <summary>
        /// A selector that is a list matches when any item matches. Every other part of the engine knows only selectors
        /// that are one group of fields, so each item becomes a selector of its own (<c>selection_or1</c>, ...) and the
        /// condition names them: <c>selection and not filter</c> becomes <c>(selection_or1 or selection_or2) and not filter</c>.
        /// Quantifiers (<c>2 of selection*</c>) are spelled out first, because they count the selectors of the rule as written.
        /// A rule that cannot be rewritten keeps an empty selector, which the engine and the validator reject.
        /// </summary>
        private static void ApplySelectorLists(SigmaRule rule, Dictionary<string, List<Dictionary<string, List<string>>>> selectorLists)
        {
            if (selectorLists.Count == 0)
            {
                return;
            }

            var names = rule.Selections.Keys.ToList();
            var selections = new Dictionary<string, Dictionary<string, List<string>>>(StringComparer.OrdinalIgnoreCase);
            var replacements = new Dictionary<string, List<string>>(StringComparer.OrdinalIgnoreCase);
            foreach (string name in names)
            {
                var fields = rule.Selections[name];
                if (!selectorLists.TryGetValue(name, out var items))
                {
                    selections[name] = fields;
                }
                else if (fields.Count > 0)
                {
                    selections[name] = new Dictionary<string, List<string>>(StringComparer.OrdinalIgnoreCase); // written twice, once as a list
                }
                else if (items.Count == 1)
                {
                    selections[name] = items[0];
                }
                else
                {
                    var parts = new List<string>(items.Count);
                    for (int i = 0; i < items.Count; i++)
                    {
                        string part = $"{name}_or{i + 1}";
                        while (names.Contains(part, StringComparer.OrdinalIgnoreCase) || selections.ContainsKey(part))
                        {
                            part += "_";
                        }

                        selections[part] = items[i];
                        parts.Add(part);
                    }

                    replacements[name] = parts;
                }
            }

            if (replacements.Count > 0)
            {
                string condition = string.IsNullOrWhiteSpace(rule.Condition) ? "selection" : rule.Condition.Trim();
                int terms = 0;
                var tokens = new List<string>();
                if (SigmaConditionQuantifierExpander.TryExpand(condition, names, out string expanded))
                {
                    foreach (string token in SigmaRuleEngine.TokenizeCondition(expanded))
                    {
                        if (replacements.TryGetValue(token, out var parts))
                        {
                            terms += parts.Count;
                            tokens.Add("(" + string.Join(" or ", parts) + ")");
                        }
                        else
                        {
                            tokens.Add(token);
                        }
                    }
                }

                if (tokens.Count > 0 && terms <= MaxSelectorListTerms)
                {
                    rule.Condition = string.Join(' ', tokens).Replace("( ", "(").Replace(" )", ")");
                }
                else
                {
                    foreach (var (name, parts) in replacements)
                    {
                        parts.ForEach(p => selections.Remove(p));
                        selections[name] = new Dictionary<string, List<string>>(StringComparer.OrdinalIgnoreCase);
                    }
                }
            }

            rule.Selections = selections;
        }

        /// <summary>
        /// Splits a single or multi-document YAML string (separated by '---' or '...') into non-empty documents.
        /// Lines are joined with LF and no terminator is added after a final line that had none, so a document
        /// never needs more UTF-8 bytes than its source text (persisted documents stay within the source's size cap).
        /// </summary>
        public static IReadOnlyList<string> SplitYamlDocuments(string yaml)
        {
            if (string.IsNullOrWhiteSpace(yaml))
            {
                throw new ArgumentException("Sigma rule YAML cannot be empty", nameof(yaml));
            }

            var documents = new List<string>();
            var current = new StringBuilder();
            using var reader = new StringReader(yaml);
            string? line;

            while ((line = reader.ReadLine()) != null)
            {
                string trimmed = line.Trim();
                if (trimmed == "---" || trimmed == "...")
                {
                    if (current.Length > 0)
                    {
                        documents.Add(current.ToString());
                        current.Clear();
                    }
                    continue;
                }
                current.Append(line).Append('\n');
            }

            if (current.Length > 0)
            {
                if (!yaml.EndsWith('\n') && !yaml.EndsWith('\r'))
                {
                    current.Length--; // the source's last line had no terminator
                }

                documents.Add(current.ToString());
            }

            return documents;
        }

        /// <summary>
        /// Parses one or more Sigma rules from a single or multi-document YAML string (separated by '---').
        /// </summary>
        public static IReadOnlyList<SigmaRule> ParseYamlDocuments(string yaml)
        {
            var documents = SplitYamlDocuments(yaml);
            var results = new List<SigmaRule>();
            foreach (var doc in documents)
            {
                if (string.IsNullOrWhiteSpace(doc)) continue;
                var rule = ParseYaml(doc);
                if (!string.IsNullOrWhiteSpace(rule.Title) || rule.Selections.Count > 0 || rule.Correlation != null)
                {
                    results.Add(rule);
                }
            }

            if (results.Count == 0)
            {
                throw new ArgumentException("No valid Sigma rule documents were found in YAML content.", nameof(yaml));
            }

            return results;
        }

        /// <summary>
        /// Parses one or more Sigma rules from JSON (single rule object, JSON array, or wrapper with 'rules' array).
        /// </summary>
        public static IReadOnlyList<SigmaRule> ParseJson(string json)
        {
            if (string.IsNullOrWhiteSpace(json))
            {
                throw new ArgumentException("Sigma rule JSON cannot be empty", nameof(json));
            }

            json = json.TrimStart('\uFEFF');

            using var doc = JsonDocument.Parse(json);
            var root = doc.RootElement;
            var rules = new List<SigmaRule>();

            if (root.ValueKind == JsonValueKind.Array)
            {
                foreach (var element in root.EnumerateArray())
                {
                    if (element.ValueKind == JsonValueKind.Object)
                    {
                        rules.Add(ParseJsonRuleObject(element));
                    }
                }
            }
            else if (root.ValueKind == JsonValueKind.Object)
            {
                if (TryGetPropertyIgnoreCase(root, "rules", out var rulesProp) && rulesProp.ValueKind == JsonValueKind.Array)
                {
                    foreach (var element in rulesProp.EnumerateArray())
                    {
                        if (element.ValueKind == JsonValueKind.Object)
                        {
                            rules.Add(ParseJsonRuleObject(element));
                        }
                    }
                }
                else
                {
                    rules.Add(ParseJsonRuleObject(root));
                }
            }
            else
            {
                throw new ArgumentException("JSON root must be a Sigma rule object or an array of rule objects.", nameof(json));
            }

            if (rules.Count == 0)
            {
                throw new ArgumentException("No Sigma rules found in JSON payload.", nameof(json));
            }

            return rules;
        }

        private static SigmaRule ParseJsonRuleObject(JsonElement obj)
        {
            var rule = new SigmaRule();
            var selectorLists = new Dictionary<string, List<Dictionary<string, List<string>>>>(StringComparer.OrdinalIgnoreCase);

            if (TryGetStringIgnoreCase(obj, "id", out var id) && !string.IsNullOrWhiteSpace(id))
                rule.Id = id;
            if (TryGetStringIgnoreCase(obj, "title", out var title))
                rule.Title = title;
            if (TryGetStringIgnoreCase(obj, "name", out var name) && !string.IsNullOrWhiteSpace(name))
                rule.Name = name;
            if (TryGetPropertyIgnoreCase(obj, "correlation", out var correlationEl) && correlationEl.ValueKind == JsonValueKind.Object)
                rule.Correlation = SigmaCorrelationParser.ParseJson(correlationEl);
            if (TryGetStringIgnoreCase(obj, "description", out var desc))
                rule.Description = desc;
            if (TryGetStringIgnoreCase(obj, "author", out var author) && !string.IsNullOrWhiteSpace(author))
                rule.Author = author;
            if (TryGetStringIgnoreCase(obj, "license", out var license) && !string.IsNullOrWhiteSpace(license))
                rule.License = license;
            if (TryGetPropertyIgnoreCase(obj, "references", out var refsEl) && refsEl.ValueKind == JsonValueKind.Array)
            {
                foreach (var r in refsEl.EnumerateArray())
                {
                    if (r.ValueKind == JsonValueKind.String && !string.IsNullOrWhiteSpace(r.GetString()))
                        rule.References.Add(r.GetString()!);
                }
            }
            if (TryGetStringIgnoreCase(obj, "status", out var status) && !string.IsNullOrWhiteSpace(status))
                rule.Status = status;
            if (TryGetStringIgnoreCase(obj, "level", out var level))
                rule.Level = ParseLevel(level);

            if (TryGetPropertyIgnoreCase(obj, "logsource", out var logSource) && logSource.ValueKind == JsonValueKind.Object)
            {
                if (TryGetStringIgnoreCase(logSource, "category", out var cat)) rule.LogSource.Category = cat;
                if (TryGetStringIgnoreCase(logSource, "product", out var prod)) rule.LogSource.Product = prod;
                if (TryGetStringIgnoreCase(logSource, "service", out var svc)) rule.LogSource.Service = svc;
            }
            else
            {
                if (TryGetStringIgnoreCase(obj, "logSourceCategory", out var cat)) rule.LogSource.Category = cat;
                if (TryGetStringIgnoreCase(obj, "logSourceProduct", out var prod)) rule.LogSource.Product = prod;
                if (TryGetStringIgnoreCase(obj, "logSourceService", out var svc)) rule.LogSource.Service = svc;
            }

            if (TryGetPropertyIgnoreCase(obj, "tags", out var tagsEl) && tagsEl.ValueKind == JsonValueKind.Array)
            {
                foreach (var t in tagsEl.EnumerateArray())
                {
                    if (t.ValueKind == JsonValueKind.String && !string.IsNullOrWhiteSpace(t.GetString()))
                        rule.Tags.Add(t.GetString()!);
                }
            }

            if (TryGetPropertyIgnoreCase(obj, "falsepositives", out var fpEl) && fpEl.ValueKind == JsonValueKind.Array)
            {
                foreach (var fp in fpEl.EnumerateArray())
                {
                    if (fp.ValueKind == JsonValueKind.String && !string.IsNullOrWhiteSpace(fp.GetString()))
                        rule.FalsePositives.Add(fp.GetString()!);
                }
            }

            // Support standard Sigma JSON ("detection": { "selection": ..., "condition": ... })
            if (TryGetPropertyIgnoreCase(obj, "detection", out var detectionEl) && detectionEl.ValueKind == JsonValueKind.Object)
            {
                foreach (var prop in detectionEl.EnumerateObject())
                {
                    if (prop.Name.Equals("condition", StringComparison.OrdinalIgnoreCase))
                    {
                        if (prop.Value.ValueKind == JsonValueKind.String)
                            rule.Condition = prop.Value.GetString() ?? "selection";
                    }
                    else
                    {
                        ReadJsonSelector(rule, selectorLists, prop);
                    }
                }
            }

            // Also support exported API DTO format ("selections": { ... }, "condition": "...")
            if (TryGetPropertyIgnoreCase(obj, "selections", out var selectionsEl) && selectionsEl.ValueKind == JsonValueKind.Object)
            {
                foreach (var prop in selectionsEl.EnumerateObject())
                {
                    ReadJsonSelector(rule, selectorLists, prop);
                }
            }

            if (TryGetStringIgnoreCase(obj, "condition", out var rootCondition) && !string.IsNullOrWhiteSpace(rootCondition))
            {
                rule.Condition = rootCondition;
            }

            ApplySelectorLists(rule, selectorLists);
            return rule;
        }

        private static void ReadJsonSelector(
            SigmaRule rule,
            Dictionary<string, List<Dictionary<string, List<string>>>> selectorLists,
            JsonProperty selector)
        {
            if (selector.Value.ValueKind == JsonValueKind.Object)
            {
                rule.Selections[selector.Name] = ParseSelectionFields(selector.Value);
            }
            else if (selector.Value.ValueKind == JsonValueKind.Array)
            {
                var items = new List<Dictionary<string, List<string>>>();
                foreach (var item in selector.Value.EnumerateArray())
                {
                    if (item.ValueKind == JsonValueKind.Object)
                    {
                        items.Add(ParseSelectionFields(item));
                    }
                    else if (item.ValueKind is JsonValueKind.String or JsonValueKind.Number)
                    {
                        AddKeyword(items, item.ToString());
                    }
                    else
                    {
                        items.Add(new Dictionary<string, List<string>>(StringComparer.OrdinalIgnoreCase)); // unsupported: rejected
                    }
                }

                rule.Selections[selector.Name] = new Dictionary<string, List<string>>(StringComparer.OrdinalIgnoreCase);
                if (items.Count > 0)
                {
                    selectorLists[selector.Name] = items;
                }
            }
        }

        private static Dictionary<string, List<string>> ParseSelectionFields(JsonElement selectionObj)
        {
            var fields = new Dictionary<string, List<string>>(StringComparer.OrdinalIgnoreCase);
            foreach (var fieldProp in selectionObj.EnumerateObject())
            {
                var values = new List<string>();
                if (fieldProp.Value.ValueKind == JsonValueKind.Array)
                {
                    foreach (var item in fieldProp.Value.EnumerateArray())
                    {
                        if (item.ValueKind == JsonValueKind.String)
                            values.Add(item.GetString() ?? string.Empty);
                        else if (item.ValueKind == JsonValueKind.Number || item.ValueKind == JsonValueKind.True || item.ValueKind == JsonValueKind.False)
                            values.Add(item.ToString());
                    }
                }
                else if (fieldProp.Value.ValueKind == JsonValueKind.String)
                {
                    values.Add(fieldProp.Value.GetString() ?? string.Empty);
                }
                else if (fieldProp.Value.ValueKind == JsonValueKind.Number || fieldProp.Value.ValueKind == JsonValueKind.True || fieldProp.Value.ValueKind == JsonValueKind.False)
                {
                    values.Add(fieldProp.Value.ToString());
                }

                fields[fieldProp.Name] = values;
            }
            return fields;
        }

        private static bool TryGetPropertyIgnoreCase(JsonElement obj, string name, out JsonElement value)
        {
            foreach (var prop in obj.EnumerateObject())
            {
                if (prop.Name.Equals(name, StringComparison.OrdinalIgnoreCase))
                {
                    value = prop.Value;
                    return true;
                }
            }
            value = default;
            return false;
        }

        private static bool TryGetStringIgnoreCase(JsonElement obj, string name, out string value)
        {
            if (TryGetPropertyIgnoreCase(obj, name, out var el) && el.ValueKind == JsonValueKind.String)
            {
                value = el.GetString() ?? string.Empty;
                return true;
            }
            value = string.Empty;
            return false;
        }

        private static bool IsQuotedScalar(string raw)
            => raw.Length >= 2 && raw[0] == raw[^1] && raw[0] is '\'' or '"';

        /// <summary>
        /// Decodes a root-level scalar. A fully quoted value is decoded as a pair (single quotes: '' is an apostrophe;
        /// double quotes: \" and \\ are escapes), matching how the rule writer encodes author/title text that holds
        /// both quote styles. Anything else keeps the legacy behaviour of trimming surrounding quotes.
        /// </summary>
        internal static string DecodeRootScalar(string raw)
        {
            if (raw.Length >= 2 && raw[0] == raw[^1] && raw[0] is '\'' or '"')
            {
                string inner = raw.Substring(1, raw.Length - 2);
                if (raw[0] == '\'')
                {
                    return inner.Replace("''", "'");
                }

                var sb = new System.Text.StringBuilder(inner.Length);
                for (int i = 0; i < inner.Length; i++)
                {
                    if (inner[i] == '\\' && i + 1 < inner.Length && inner[i + 1] is '"' or '\\')
                    {
                        i++;
                    }

                    sb.Append(inner[i]);
                }

                return sb.ToString();
            }

            return raw.Trim('\'', '"');
        }

        /// <summary>
        /// Parses an unquoted YAML flow sequence ('[a, "b, c"]') into its decoded items. Returns false for anything that is
        /// not one (including a quoted '[a, b]' literal).
        /// Invariant: single linear pass; each item is either plain (trimmed) or one quoted scalar that is decoded exactly
        /// (<c>''</c> and, in double quotes, <c>\"</c> and <c>\\</c>). A quoted empty string is kept; an absent item is not.
        /// Anything the parser cannot represent faithfully (nested collections, brackets or braces in a plain item, text
        /// after a closing quote, other escapes, an unterminated quote) yields an EMPTY item list, which the validator
        /// reports as a rule without comparison values, so the engine never runs a different predicate than the YAML says.
        /// </summary>
        internal static bool TryParseFlowSequence(string raw, out List<string> items)
        {
            items = new List<string>();
            string t = raw.Trim();
            if (t.Length < 2 || t[0] != '[' || t[^1] != ']')
            {
                return false;
            }

            var current = new System.Text.StringBuilder();
            bool quoted = false;      // inside a quoted scalar
            bool wasQuoted = false;   // the item is a quoted scalar (open or closed)
            bool closed = false;      // the quoted scalar has been closed
            bool seen = false;        // a non-whitespace character was seen in this item
            char quote = '\0';
            int end = t.Length - 1;

            for (int i = 1; i <= end; i++)
            {
                char c = i < end ? t[i] : ',';
                if (quoted)
                {
                    if (i == end)
                    {
                        items.Clear();
                        return true;
                    }

                    if (quote == '"' && c == '\\')
                    {
                        char n = i + 1 < end ? t[i + 1] : '\0';
                        if (n is not ('"' or '\\'))
                        {
                            items.Clear();
                            return true;
                        }

                        current.Append(n);
                        i++;
                    }
                    else if (c == quote && quote == '\'' && i + 1 < end && t[i + 1] == '\'')
                    {
                        current.Append('\'');
                        i++;
                    }
                    else if (c == quote)
                    {
                        quoted = false;
                        closed = true;
                    }
                    else
                    {
                        current.Append(c);
                    }

                    continue;
                }

                if (c == ',')
                {
                    if (wasQuoted)
                    {
                        items.Add(current.ToString());
                    }
                    else if (current.Length > 0)
                    {
                        items.Add(current.ToString().TrimEnd());
                    }
                    else if (i < end)
                    {
                        // An empty entry between separators ([a, , b]) is malformed, not a value to leave out.
                        // (The closing bracket stands in for one last separator, so a trailing comma stays valid.)
                        items.Clear();
                        return true;
                    }

                    current.Clear();
                    wasQuoted = closed = seen = false;
                    continue;
                }

                if (char.IsWhiteSpace(c))
                {
                    if (seen && !closed)
                    {
                        current.Append(c);
                    }

                    continue;
                }

                if (closed || c is '[' or ']' or '{' or '}')
                {
                    items.Clear();
                    return true;
                }

                if (!seen && c is '\'' or '"')
                {
                    quoted = wasQuoted = seen = true;
                    quote = c;
                    continue;
                }

                seen = true;
                current.Append(c);
            }

            return true;
        }

        /// <summary>
        /// Removes a YAML end-of-line comment: a '#' preceded by whitespace and outside single or double quotes
        /// (so <c>- f6a7... # rule name</c> yields the id, while <c>'a #b'</c> and <c>C#</c> are kept).
        /// </summary>
        internal static string StripInlineComment(string line)
        {
            char quote = '\0';
            for (int i = 0; i < line.Length; i++)
            {
                char c = line[i];
                if (quote != '\0')
                {
                    if (quote == '"' && c == '\\' && i + 1 < line.Length)
                    {
                        i++;
                        continue;
                    }

                    if (quote == '\'' && c == '\'' && i + 1 < line.Length && line[i + 1] == '\'')
                    {
                        i++;
                        continue;
                    }

                    if (c == quote) quote = '\0';
                }
                else if ((c is '\'' or '"') && (i == 0 || IsQuoteOpeningBoundary(line[i - 1])))
                {
                    // A quote opens a quoted scalar only at the start of a token; the apostrophe in don't is data.
                    quote = c;
                }
                else if (c == '#' && i > 0 && char.IsWhiteSpace(line[i - 1]))
                {
                    return line.Substring(0, i).TrimEnd();
                }
            }

            return line;
        }

        private static void ParseInlineLogSource(string inlineValue, SigmaLogSource logSource)
        {
            string trimmed = inlineValue.Trim();
            if (!trimmed.StartsWith('{') || !trimmed.EndsWith('}'))
            {
                throw new ArgumentException("Inline logsource value must be a YAML flow mapping '{ ... }'.");
            }

            string inner = trimmed.Substring(1, trimmed.Length - 2).Trim();
            if (inner.Length == 0)
            {
                return;
            }

            var entries = new List<string>();
            char quote = '\0';
            int start = 0;
            for (int i = 0; i < inner.Length; i++)
            {
                char c = inner[i];
                if (quote != '\0')
                {
                    if (quote == '"' && c == '\\' && i + 1 < inner.Length)
                    {
                        i++;
                        continue;
                    }

                    if (c == quote)
                    {
                        quote = '\0';
                    }

                    continue;
                }

                if (c is '\'' or '"')
                {
                    // A quote only opens a quoted scalar at the start of a key or value; inside a plain scalar
                    // (vendor's events) it is ordinary data.
                    int before = i - 1;
                    while (before >= 0 && char.IsWhiteSpace(inner[before]))
                    {
                        before--;
                    }

                    if (before < 0 || inner[before] is ',' or ':')
                    {
                        quote = c;
                    }
                }
                else if (c is '{' or '}' or '[' or ']')
                {
                    throw new ArgumentException($"Unsupported nested structure in inline logsource '{trimmed}'.");
                }
                else if (c == ',')
                {
                    string part = inner.Substring(start, i - start).Trim();
                    if (part.Length == 0)
                    {
                        // '{,}' or '{a: b, , c: d}': a missing entry is malformed, not an empty logsource.
                        throw new ArgumentException($"Empty entry in inline logsource '{trimmed}'.");
                    }

                    entries.Add(part);
                    start = i + 1;
                }
            }

            if (quote != '\0')
            {
                throw new ArgumentException($"Unterminated quote in inline logsource '{trimmed}'.");
            }

            string tail = inner.Substring(start).Trim();
            if (tail.Length > 0)
            {
                entries.Add(tail);
            }

            foreach (string entry in entries)
            {
                int colon = entry.IndexOf(':');
                if (colon <= 0)
                {
                    throw new ArgumentException($"Invalid inline logsource entry '{entry}'. Expected 'key: value'.");
                }

                string k = DecodeInlineLogSourceScalar(entry.Substring(0, colon), trimmed).ToLowerInvariant();
                string v = DecodeInlineLogSourceScalar(entry.Substring(colon + 1), trimmed).Trim();
                if (k == "category") logSource.Category = v;
                else if (k == "product") logSource.Product = v;
                else if (k == "service") logSource.Service = v;
            }
        }

        /// <summary>
        /// Decodes one key or value of an inline logsource mapping. A quoted scalar is decoded exactly (single quotes:
        /// <c>''</c> is an apostrophe; double quotes: <c>\"</c> and <c>\\</c>); any other escape, or text around the
        /// closing quote, is rejected so a rule is never scoped by a value other than the one written. A plain scalar
        /// is data as written (an apostrophe inside it is not a quote).
        /// </summary>
        private static string DecodeInlineLogSourceScalar(string raw, string inlineValue)
        {
            string value = raw.Trim();
            if (value.Length == 0 || value[0] is not ('\'' or '"'))
            {
                return value;
            }

            char quote = value[0];
            if (value.Length < 2 || value[^1] != quote)
            {
                throw new ArgumentException($"Invalid quoted value in inline logsource '{inlineValue}'.");
            }

            var sb = new System.Text.StringBuilder(value.Length);
            for (int i = 1; i < value.Length - 1; i++)
            {
                char c = value[i];
                if (quote == '\'' && c == '\'')
                {
                    if (i + 1 < value.Length - 1 && value[i + 1] == '\'')
                    {
                        sb.Append('\'');
                        i++;
                        continue;
                    }

                    throw new ArgumentException($"Invalid quoted value in inline logsource '{inlineValue}'.");
                }

                if (quote == '"' && c == '"')
                {
                    throw new ArgumentException($"Invalid quoted value in inline logsource '{inlineValue}'.");
                }

                if (quote == '"' && c == '\\')
                {
                    char next = i + 1 < value.Length - 1 ? value[i + 1] : '\0';
                    if (next is not ('"' or '\\'))
                    {
                        throw new ArgumentException($"Unsupported escape in inline logsource '{inlineValue}'.");
                    }

                    sb.Append(next);
                    i++;
                    continue;
                }

                sb.Append(c);
            }

            return sb.ToString();
        }

        private static bool IsQuoteOpeningBoundary(char previous) =>
            char.IsWhiteSpace(previous) || previous is '[' or '{' or ',' or ':' or '-';

        private static SigmaRuleLevel ParseLevel(string level)
        {
            return level.ToLowerInvariant() switch
            {
                "low" or "informational" => SigmaRuleLevel.Low,
                "high" => SigmaRuleLevel.High,
                "critical" => SigmaRuleLevel.Critical,
                _ => SigmaRuleLevel.Medium
            };
        }
    }
}
