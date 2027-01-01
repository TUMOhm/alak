// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Text.Json;
using Tum.Siem.Application.Ports.Operations;
using Tum.Siem.Domain.Entities.Operations;

namespace Tum.Siem.Infrastructure.Operations;

/// <summary>The connectors that ship with the open-source edition.</summary>
internal sealed record BuiltInConnectorPack(
    string ConnectorId,
    string DisplayName,
    string Category,
    string Description,
    string DefaultEndpointUrl,
    string DefaultTargetScope) : IConnectorPack
{
    /// <summary>"owner", "org" or "owner/repo". The value becomes part of the request path.</summary>
    internal const string GitHubScopePattern = @"^/?[A-Za-z0-9_][A-Za-z0-9._\-]*(/[A-Za-z0-9._][A-Za-z0-9._\-]*)?/?$";

    public static readonly IReadOnlyList<IConnectorPack> All =
    [
        new BuiltInConnectorPack(CloudConnectorIds.Docker, "Docker Engine Containers & Events", "Container",
            "Collects live container inventory and lifecycle state via Docker Engine HTTP API.",
            "http://localhost:2375", "containers")
        {
            RequestUrl = (endpoint, _) => endpoint.EndsWith("/containers/json", StringComparison.OrdinalIgnoreCase)
                ? endpoint
                : $"{endpoint}/containers/json?all=true",
            Summary = SummarizeContainer,
            Key = SummarizeContainer   // the rest of the item changes on every read ("Up 5 minutes")
        },
        new BuiltInConnectorPack(CloudConnectorIds.GitHubAudit, "GitHub Enterprise / Org Audit Log", "DevSecOps",
            "Pulls organization audit events or repository activity feed via GitHub REST API.",
            "https://api.github.com", "your-org")
        {
            RequestUrl = GitHubUrl,
            ConfigSchema = ConnectorConfigSchema.Standard(GitHubScopePattern),
            LogSource = ("github", "audit")
        },
        new BuiltInConnectorPack(CloudConnectorIds.MicrosoftGraph, "Microsoft Graph Security & M365", "Cloud Identity",
            "Queries Microsoft Graph /security/alerts_v2 and Defender incidents.",
            "https://graph.microsoft.com/v1.0/security/alerts_v2", "alerts_v2")
        {
            ConfigSchema = ConnectorConfigSchema.Standard().WithMicrosoftSignIn(),
            LogSource = ("m365", "threat_detection")
        },
        new BuiltInConnectorPack(CloudConnectorIds.AwsCloudTrail, "AWS CloudTrail Log Relay", "Public Cloud",
            "Collects AWS CloudTrail JSON batches from your own HTTPS relay or gateway.",
            string.Empty, "us-east-1")
        {
            ItemsProperty = "Records",
            Key = item => Text(item, "eventID"),
            LogSource = ("aws", "cloudtrail")
        },
        new BuiltInConnectorPack(CloudConnectorIds.GcpLogging, "Google Cloud Logging / SCC", "Public Cloud",
            "Collects Google Cloud Audit log entries as JSON from your own HTTPS relay. Google's own API needs POST, which connectors do not send.",
            string.Empty, "projects/your-project")
        {
            ItemsProperty = "entries",
            LogSource = ("gcp", "gcp.audit")
        },
        new BuiltInConnectorPack(CloudConnectorIds.OktaSystemLog, "Okta System Log", "Cloud Identity",
            "Reads sign-ins and administrator changes from the Okta System Log API. Enter the address of your organization, such as https://example.okta.com, and an API token.",
            string.Empty, string.Empty)
        {
            ConfigSchema = TokenSchema,
            AuthorizationScheme = "SSWS",
            RequestUrl = (endpoint, _) => WithoutQuery(endpoint).EndsWith("/api/v1/logs", StringComparison.OrdinalIgnoreCase) ? endpoint : $"{endpoint}/api/v1/logs",
            Window = (from, _) => $"since={Time(from)}&sortOrder=ASCENDING&limit={PageSize}",   // no "until": Okta then sends the events in the order it stored them, late ones too
            Key = item => Text(item, "uuid"),
            LogSource = ("okta", "okta")
        },
        new BuiltInConnectorPack(CloudConnectorIds.EntraAudit, "Microsoft Entra Audit Log", "Cloud Identity",
            "Reads changes to users, roles, applications and policies from Microsoft Graph /auditLogs/directoryAudits. Needs AuditLog.Read.All.",
            "https://graph.microsoft.com/v1.0/auditLogs/directoryAudits", string.Empty)
        {
            ConfigSchema = TokenSchema.WithMicrosoftSignIn(),
            RequestUrl = (endpoint, _) => WithoutQuery(endpoint),
            Window = (from, until) => GraphWindow("activityDateTime", from, until),
            Key = item => Text(item, "id"),
            Record = item => DiagnosticRecord("AuditLogs", Text(item, "activityDisplayName"), item),
            LogSource = ("azure", "auditlogs")
        },
        new BuiltInConnectorPack(CloudConnectorIds.EntraSignIns, "Microsoft Entra Sign-in Log", "Cloud Identity",
            "Reads interactive sign-ins from Microsoft Graph /auditLogs/signIns. Needs AuditLog.Read.All and Entra ID P1 or P2. Only the beta address returns the fields that show device codes and attack tools.",
            "https://graph.microsoft.com/beta/auditLogs/signIns", string.Empty)
        {
            ConfigSchema = TokenSchema.WithMicrosoftSignIn(),
            RequestUrl = (endpoint, _) => WithoutQuery(endpoint),
            Window = (from, until) => GraphWindow("createdDateTime", from, until),
            Key = item => Text(item, "id"),
            Record = item => DiagnosticRecord("SignInLogs", "Sign-in activity", item),
            LogSource = ("azure", "signinlogs")
        }
    ];

    /// <summary>Small enough that a page of the largest records stays under the limit of one response.</summary>
    private const int PageSize = 200;

    /// <summary>Endpoint and token, both required.</summary>
    private static ConnectorConfigSchema TokenSchema => new()
    {
        Required = [ConnectorConfigSchema.EndpointUrl, ConnectorConfigSchema.AccessToken],
        Properties = ConnectorConfigSchema.Standard().Properties.Where(p => p.Key != ConnectorConfigSchema.TargetScope).ToDictionary(p => p.Key, p => p.Value)
    };

    public ConnectorConfigSchema ConfigSchema { get; private init; } = ConnectorConfigSchema.Standard();

    public string ItemsProperty { get; private init; } = "value";

    public (string Product, string Service)? LogSource { get; private init; }

    public string AuthorizationScheme { get; private init; } = "Bearer";

    private Func<string, string, string>? RequestUrl { get; init; }

    private Func<DateTimeOffset, DateTimeOffset, string>? Window { get; init; }

    private Func<JsonElement, string?>? Record { get; init; }

    private Func<JsonElement, string?>? Summary { get; init; }

    private Func<JsonElement, string?>? Key { get; init; }

    public string BuildRequestUrl(string endpointUrl, string targetScope) => RequestUrl?.Invoke(endpointUrl, targetScope) ?? endpointUrl;

    public string? BuildWindowUrl(string endpointUrl, string targetScope, DateTimeOffset from, DateTimeOffset until)
        => Window == null ? null : $"{BuildRequestUrl(endpointUrl, targetScope)}?{Window(from, until)}";

    public string? Summarize(JsonElement item) => Summary?.Invoke(item);

    public string? ItemKey(JsonElement item) => Key?.Invoke(item);

    public string? ToRecord(JsonElement item) => Record?.Invoke(item);

    /// <summary>The connector writes the query itself, so one in the address would be lost without a word.</summary>
    private static string WithoutQuery(string endpoint)
        => endpoint.Contains('?', StringComparison.Ordinal)
            ? throw new ArgumentException("Endpoint URL must be entered without '?' and what follows it: this connector adds the time range itself.")
            : endpoint;

    private static string Time(DateTimeOffset time) => time.UtcDateTime.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", CultureInfo.InvariantCulture);

    private static string GraphWindow(string field, DateTimeOffset from, DateTimeOffset until)
        => $"$filter={Uri.EscapeDataString($"{field} ge {Time(from)} and {field} le {Time(until)}")}&$top={PageSize}";

    /// <summary>Graph returns the bare record. Entra's own export puts the same record into "properties", and that is the form the decoder packs and rules read.</summary>
    private static string DiagnosticRecord(string category, string? operation, JsonElement item)
        => $$"""{"category":"{{category}}","operationName":"{{JsonEncodedText.Encode(operation ?? category)}}","properties":{{item.GetRawText()}}}""";

    private static string GitHubUrl(string endpoint, string targetScope)
    {
        if (!endpoint.StartsWith("https://api.github.com", StringComparison.OrdinalIgnoreCase))
        {
            return endpoint;
        }

        string scope = targetScope.Trim().Trim('/');
        string path = $"{new Uri(endpoint).AbsolutePath}/";
        if (scope.Length == 0)
        {
            return new[] { "orgs", "enterprises", "users", "repos" }.Any(kind => path.Contains($"/{kind}/", StringComparison.OrdinalIgnoreCase))
                ? endpoint
                : throw new ArgumentException("Scope / Org / Project is required, unless the endpoint is the full address of an organization, enterprise, user or repository log.");
        }

        string[] owners = scope.Contains('/') ? ["repos"] : ["orgs", "enterprises", "users"];
        if (owners.Any(owner => path.Contains($"/{owner}/{scope}/", StringComparison.OrdinalIgnoreCase)))
        {
            return endpoint;   // the operator already entered the full path
        }

        return scope.Contains('/')
            ? $"{endpoint}/repos/{scope}/events"
            : $"{endpoint}/orgs/{scope}/audit-log?per_page=25";
    }

    private static string? SummarizeContainer(JsonElement item)
    {
        if (item.ValueKind != JsonValueKind.Object || (Text(item, "Id") == null && Text(item, "Image") == null))
        {
            return null;   // not a container, for example an error object
        }

        string image = Text(item, "Image") ?? "unknown";
        string state = Text(item, "State") ?? Text(item, "Status") ?? "unknown";
        string id = Text(item, "Id") ?? string.Empty;
        return $"docker container={(id.Length > 12 ? id[..12] : id)} image={image} state={state}";
    }

    private static string? Text(JsonElement item, string name)
        => item.ValueKind == JsonValueKind.Object && item.TryGetProperty(name, out var value) && value.ValueKind == JsonValueKind.String ? value.GetString() : null;
}
