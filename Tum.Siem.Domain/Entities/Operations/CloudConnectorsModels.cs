// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Collections.Generic;
using System.Text.Json.Serialization;

namespace Tum.Siem.Domain.Entities.Operations;

public static class CloudConnectorIds
{
    public const string Docker = "docker";
    public const string GitHubAudit = "github-audit";
    public const string MicrosoftGraph = "ms-graph-security";
    public const string AwsCloudTrail = "aws-cloudtrail";
    public const string GcpLogging = "gcp-logging";
    public const string OktaSystemLog = "okta-system-log";
    public const string EntraAudit = "entra-audit";
    public const string EntraSignIns = "entra-signins";
}

/// <summary>
/// The part of JSON Schema a connector's settings need: an object of text properties. <see cref="Properties"/> may name
/// only the constants here, because the host stores no others.
/// </summary>
public sealed record ConnectorConfigSchema
{
    public const string EndpointUrl = "endpointUrl";
    public const string TargetScope = "targetScope";
    public const string AccessToken = "accessToken";

    /// <summary>
    /// Microsoft directory and application to sign in as. When both are filled in, <see cref="AccessToken"/> holds the
    /// application's client secret, and the host fetches the tokens.
    /// </summary>
    public const string DirectoryId = "directoryId";
    public const string ClientId = "clientId";

    public string Type => "object";

    /// <summary>Checked when the connector is enabled; a disabled one may be saved half filled in.</summary>
    public IReadOnlyList<string> Required { get; init; } = [EndpointUrl];

    public IReadOnlyDictionary<string, ConnectorFieldSchema> Properties { get; init; } = new Dictionary<string, ConnectorFieldSchema>();

    /// <summary>Endpoint, scope and optional token.</summary>
    public static ConnectorConfigSchema Standard(string? scopePattern = null) => new()
    {
        Properties = new Dictionary<string, ConnectorFieldSchema>
        {
            [EndpointUrl] = new() { Title = "Endpoint URL", Format = "uri", MaxLength = 2048 },
            [TargetScope] = new() { Title = "Scope / Org / Project", MaxLength = 512, Pattern = scopePattern },
            [AccessToken] = new() { Title = "Access Token / PAT", MaxLength = 8192, WriteOnly = true }
        }
    };

    /// <summary>This schema, with the sign-in as a Microsoft application besides a pasted token.</summary>
    public ConnectorConfigSchema WithMicrosoftSignIn()
    {
        const string guid = @"[0-9A-Fa-f]{8}(-[0-9A-Fa-f]{4}){3}-[0-9A-Fa-f]{12}";
        return this with
        {
            Properties = new Dictionary<string, ConnectorFieldSchema>(Properties)
            {
                // The directory becomes part of the address the secret is sent to: an id or a domain name, nothing else.
                [DirectoryId] = new() { Title = "Directory (tenant) ID", MaxLength = 253, Pattern = $@"^({guid}|([A-Za-z0-9]([A-Za-z0-9\-]*[A-Za-z0-9])?\.)+[A-Za-z][A-Za-z0-9\-]*[A-Za-z0-9])$" },
                [ClientId] = new() { Title = "Application (client) ID", MaxLength = 36, Pattern = $"^{guid}$" },
                [AccessToken] = new() { Title = "Client secret, or an access token", MaxLength = 8192, WriteOnly = true }
            }
        };
    }
}

public sealed record ConnectorFieldSchema
{
    public string Type => "string";
    public string Title { get; init; } = string.Empty;

    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? Description { get; init; }

    /// <summary><c>uri</c>, or null for plain text.</summary>
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? Format { get; init; }

    /// <summary>Anchored regular expression valid in both .NET and JavaScript (escape a literal dash inside brackets).</summary>
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? Pattern { get; init; }

    public int MaxLength { get; init; } = 512;

    /// <summary>A secret: accepted, stored encrypted and never sent back.</summary>
    public bool WriteOnly { get; init; }
}

public sealed record CloudConnectorDto
{
    public string ConnectorId { get; init; } = string.Empty;
    public string DisplayName { get; init; } = string.Empty;
    public string Category { get; init; } = "Cloud";
    public string Description { get; init; } = string.Empty;
    public ConnectorConfigSchema ConfigSchema { get; init; } = new();
    public bool Enabled { get; init; }
    public string EndpointUrl { get; init; } = string.Empty;
    public string TargetScope { get; init; } = string.Empty;
    public string DirectoryId { get; init; } = string.Empty;
    public string ClientId { get; init; } = string.Empty;
    public bool HasAccessToken { get; init; }
    public string? AccessTokenMasked { get; init; }
    public string Status { get; init; } = "NotConfigured"; // NotConfigured | Connected | Unavailable
    public string? LastStatusMessage { get; init; }
    public DateTimeOffset? LastSyncUtc { get; init; }
    public int LastSyncedEventsCount { get; init; }
    public DateTimeOffset? UpdatedAtUtc { get; init; }
}

public sealed record UpdateCloudConnectorRequest
{
    public bool Enabled { get; init; }
    public string? EndpointUrl { get; init; }
    public string? TargetScope { get; init; }
    public string? DirectoryId { get; init; }
    public string? ClientId { get; init; }

    /// <summary>The client secret when <see cref="DirectoryId"/> and <see cref="ClientId"/> are given, otherwise a token.</summary>
    public string? AccessToken { get; init; }
    public bool ClearAccessToken { get; init; }
}

public sealed record CloudConnectorSyncResult
{
    public bool Success { get; init; }
    public string ConnectorId { get; init; } = string.Empty;
    /// <summary>The source answered with a failure: <see cref="StatusCode"/> is its status, not the connector service's.</summary>
    public bool SourceFailed { get; init; }
    public int StatusCode { get; init; }
    public int EventsIngested { get; init; }
    public long LatencyMs { get; init; }
    public string Message { get; init; } = string.Empty;
    public DateTimeOffset CheckedAtUtc { get; init; }
    public IReadOnlyList<string> SampleItems { get; init; } = Array.Empty<string>();
}
