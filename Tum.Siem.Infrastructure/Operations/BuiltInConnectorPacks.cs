// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Collections.Generic;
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
        }
    ];

    public ConnectorConfigSchema ConfigSchema { get; private init; } = ConnectorConfigSchema.Standard();

    public string ItemsProperty { get; private init; } = "value";

    public (string Product, string Service)? LogSource { get; private init; }

    private Func<string, string, string>? RequestUrl { get; init; }

    private Func<JsonElement, string?>? Summary { get; init; }

    private Func<JsonElement, string?>? Key { get; init; }

    public string BuildRequestUrl(string endpointUrl, string targetScope) => RequestUrl?.Invoke(endpointUrl, targetScope) ?? endpointUrl;

    public string? Summarize(JsonElement item) => Summary?.Invoke(item);

    public string? ItemKey(JsonElement item) => Key?.Invoke(item);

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
