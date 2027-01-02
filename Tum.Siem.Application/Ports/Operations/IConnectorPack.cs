// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Text.Json;
using Tum.Siem.Domain.Entities.Operations;

namespace Tum.Siem.Application.Ports.Operations;

/// <summary>
/// Describes one inbound connector: its settings form, the URL to read and how to summarize an item. A pack makes no
/// request itself and never receives the access token: the host sends the request, after the SSRF check, and stores the
/// credential. Register with <c>services.AddSingleton&lt;IConnectorPack, MyPack&gt;()</c>.
/// </summary>
public interface IConnectorPack
{
    /// <summary>Stable id: lowercase letters, digits and dashes, 64 characters at most. Saved settings are kept under it.</summary>
    string ConnectorId { get; }

    string DisplayName { get; }

    string Category { get; }

    string Description { get; }

    /// <summary>Endpoint filled in before the operator saves one; empty when there is no usual address.</summary>
    string DefaultEndpointUrl { get; }

    string DefaultTargetScope { get; }

    /// <summary>JSON Schema of the settings: the web console builds the form from it and the server enforces it.</summary>
    ConnectorConfigSchema ConfigSchema { get; }

    /// <summary>
    /// The URL to GET. It must stay on the scheme, host and port of <paramref name="endpointUrl"/>, where the operator
    /// agreed to send the token; anything else is refused. Throw <see cref="ArgumentException"/> when the two settings
    /// do not name a source: the connector is then neither enabled nor run, and the operator sees the message.
    /// </summary>
    string BuildRequestUrl(string endpointUrl, string targetScope) => endpointUrl;

    /// <summary>
    /// For a source that is read page by page: the first page of the records between two times. Null, the default, reads
    /// one response per sync. The host follows <c>@odata.nextLink</c> or the <c>Link</c> header with <c>rel="next"</c>,
    /// remembers how far it came, and reads the last two hours again for records that arrive late: give an
    /// <see cref="ItemKey"/>. A source may ignore <paramref name="until"/> if its pages never end, as Okta's do.
    /// </summary>
    string? BuildWindowUrl(string endpointUrl, string targetScope, DateTimeOffset from, DateTimeOffset until) => null;

    /// <summary>The word before the access token in the Authorization header.</summary>
    string AuthorizationScheme => "Bearer";

    /// <summary>Property holding the items when the response is an object. An array response needs none.</summary>
    string ItemsProperty => "value";

    /// <summary>One line for an item, or null to keep its JSON. The host masks personal data and limits the length.</summary>
    string? Summarize(JsonElement item) => null;

    /// <summary>
    /// Text that stays the same when the source returns the item again, such as its event id, or null to compare its whole
    /// JSON. The host ingests an item once. Put into it whatever makes a changed item worth a new event.
    /// </summary>
    string? ItemKey(JsonElement item) => null;

    /// <summary>The item in the form that the log decoders and rules know, or null when it already has it.</summary>
    string? ToRecord(JsonElement item) => null;

    /// <summary>
    /// Sigma product and service of the items, for example <c>aws</c> and <c>cloudtrail</c>, so that rules for that source
    /// apply. Used only for an item whose format no decoder knows.
    /// </summary>
    (string Product, string Service)? LogSource => null;
}
