// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Tum.Log.Core.Interfaces;
using Tum.Log.Infrastructure.Decoders;
using Tum.Trust.Security.Core.Interfaces.Logging;
using Tum.Trust.Security.Core.Models.Logging;
using Tum.Trust.Security.Infrastructure.Logging;
using Tum.Siem.Application.Contracts.Ingestion;
using Tum.Siem.Application.Ports.Ingestion;
using Tum.Siem.Application.Ports.Operations;
using Tum.Siem.Domain.Configuration;
using Tum.Siem.Domain.Entities.Identity;
using Tum.Siem.Domain.Entities.Operations;
using Tum.Siem.Infrastructure.Identity;
using Tum.Siem.Infrastructure.Security;
using Tum.Siem.Infrastructure.Serialization;

namespace Tum.Siem.Infrastructure.Operations;

/// <summary>
/// Persists and executes SSRF-guarded external Docker &amp; Cloud Audit Log connectors.
/// Fails closed when unconfigured or unreachable; never fabricates mock telemetry. An operator can run a disabled connector by hand.
/// </summary>
public sealed class CloudConnectorsService : ICloudConnectorsService
{
    private const string StoreFileName = "cloud_connectors_config.json";
    private const string AccessTokenPurposePrefix = "tum-siem:cloud-connector-access-token:v1:";
    public const string HttpClientName = "CloudConnectors";
    private const string MicrosoftSignInHost = "https://login.microsoftonline.com";

    /// <summary>The tokens are for Microsoft Graph, so they are sent nowhere else.</summary>
    private const string MicrosoftGraph = "https://graph.microsoft.com";

    /// <summary>Client for services without a host allowlist (every tenant's): it never applies the platform's.</summary>
    public const string RestrictedHttpClientName = "CloudConnectorsRestricted";

    internal const int MaxResponseBytes = 8 * 1024 * 1024;
    private const int MaxItemCharacters = 256 * 1024;
    internal const int MaxItemsPerSync = 1_000;

    /// <summary>Items read from one response. Below <see cref="MaxSeenItems"/>, so that none of them is forgotten while it is still returned.</summary>
    internal const int MaxItemsRead = 5_000;
    private const int MaxSeenItems = 10_000;

    /// <summary>For a source read page by page: it must hold everything of the <see cref="Overlap"/>, which is read twice.</summary>
    private const int MaxSeenItemsPaged = 100_000;
    private const int MaxPagesPerSync = 25;

    /// <summary>How far back the first sync of a source read page by page goes.</summary>
    internal static readonly TimeSpan FirstWindow = TimeSpan.FromHours(24);

    /// <summary>Read again each time, because cloud logs show some records late.</summary>
    internal static readonly TimeSpan Overlap = TimeSpan.FromHours(2);

    private static readonly string[] EventNameFields = ["eventName", "protoPayload.methodName"];
    private static readonly string[] TimeFields = ["eventTime", "createdDateTime", "@timestamp", "created_at", "timestamp"];
    private static readonly string[] AddressFields = ["sourceIPAddress", "actor_ip", "protoPayload.requestMetadata.callerIp"];
    private static readonly string[] UserFields = ["userIdentity.userName", "userIdentity.arn", "actor.login", "protoPayload.authenticationInfo.principalEmail"];

    /// <summary>Query parameters that carry a credential. The endpoint is stored and shown as plain text.</summary>
    private static readonly HashSet<string> SecretQueryNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "x-amz-signature", "x-amz-security-token", "x-goog-signature", "signature", "sig",
        "token", "access_token", "auth_token", "api_key", "apikey", "key", "secret", "client_secret", "password"
    };

    internal sealed class PersistedConnectorConfig
    {
        public string ConnectorId { get; set; } = string.Empty;
        public string DisplayName { get; set; } = string.Empty;
        public string Category { get; set; } = "Cloud";
        public string Description { get; set; } = string.Empty;
        public bool Enabled { get; set; }
        public string EndpointUrl { get; set; } = string.Empty;
        public string TargetScope { get; set; } = string.Empty;
        public string DirectoryId { get; set; } = string.Empty;
        public string ClientId { get; set; } = string.Empty;

        /// <summary>The client secret when <see cref="SignsIn"/>, otherwise the token itself.</summary>
        public string? AccessToken { get; set; }

        [System.Text.Json.Serialization.JsonIgnore]
        public bool SignsIn => !string.IsNullOrEmpty(DirectoryId) && !string.IsNullOrEmpty(ClientId);

        public string Status { get; set; } = "NotConfigured";
        public string? LastStatusMessage { get; set; }
        public DateTimeOffset? LastSyncUtc { get; set; }
        public int LastSyncedEventsCount { get; set; }
        public DateTimeOffset? UpdatedAtUtc { get; set; }

        /// <summary>Hashes of the items ingested before, the latest last.</summary>
        public List<string>? SeenItems { get; set; }

        /// <summary>The page to go on with. Null: start a new window.</summary>
        public string? NextPage { get; set; }

        /// <summary>End of the window that <see cref="NextPage"/> belongs to.</summary>
        public DateTimeOffset? WindowUntil { get; set; }

        /// <summary>Everything up to here has been read.</summary>
        public DateTimeOffset? ReadUntil { get; set; }

        /// <summary>The source asked to be left alone until then (HTTP 429).</summary>
        public DateTimeOffset? RetryAtUtc { get; set; }
    }

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        WriteIndented = true
    };

    private readonly IHttpClientFactory? _httpClientFactory;
    private readonly HttpClient? _directHttpClient;
    private readonly ITamperProofLogStorage _wormStorage;
    private readonly ITumPiiSanitizer? _piiSanitizer;
    private readonly ILogger<CloudConnectorsService> _logger;
    private readonly TimeProvider _timeProvider;
    private readonly SecretProtector _secretProtector;
    private readonly IReadOnlyList<string> _allowedHosts;
    private readonly string _storePath;
    private readonly Dictionary<string, IConnectorPack> _packs;
    private readonly IServiceScopeFactory? _scopes;
    private readonly Dictionary<string, SemaphoreSlim> _syncGates;
    private readonly object _lock = new();

    /// <summary>Tokens that Microsoft issued, in memory only, with the settings they were issued for.</summary>
    private readonly Dictionary<string, (string DirectoryId, string ClientId, string? Secret, string Token, DateTimeOffset Until)> _issuedTokens = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, PersistedConnectorConfig> _configs = new(StringComparer.OrdinalIgnoreCase);

    public CloudConnectorsService(
        IHttpClientFactory httpClientFactory,
        ITamperProofLogStorage wormStorage,
        IOptions<SiemServerOptions> options,
        ILogger<CloudConnectorsService> logger,
        ITumPiiSanitizer? piiSanitizer = null,
        TimeProvider? timeProvider = null,
        SecretProtector? secretProtector = null,
        IEnumerable<IConnectorPack>? packs = null,
        IServiceScopeFactory? scopes = null)
        : this(options, wormStorage, logger, piiSanitizer, timeProvider, secretProtector, packs, scopes)
    {
        _httpClientFactory = httpClientFactory ?? throw new ArgumentNullException(nameof(httpClientFactory));
    }

    public CloudConnectorsService(
        HttpClient httpClient,
        ITamperProofLogStorage wormStorage,
        IOptions<SiemServerOptions> options,
        ILogger<CloudConnectorsService> logger,
        ITumPiiSanitizer? piiSanitizer = null,
        TimeProvider? timeProvider = null,
        SecretProtector? secretProtector = null,
        IEnumerable<IConnectorPack>? packs = null,
        IServiceScopeFactory? scopes = null)
        : this(options, wormStorage, logger, piiSanitizer, timeProvider, secretProtector, packs, scopes)
    {
        _directHttpClient = httpClient ?? throw new ArgumentNullException(nameof(httpClient));
    }

    private CloudConnectorsService(
        IOptions<SiemServerOptions> options,
        ITamperProofLogStorage wormStorage,
        ILogger<CloudConnectorsService> logger,
        ITumPiiSanitizer? piiSanitizer,
        TimeProvider? timeProvider,
        SecretProtector? secretProtector,
        IEnumerable<IConnectorPack>? packs,
        IServiceScopeFactory? scopes)
    {
        _scopes = scopes;
        _packs = IndexPacks(packs ?? BuiltInConnectorPack.All);
        _syncGates = _packs.Keys.ToDictionary(id => id, _ => new SemaphoreSlim(1, 1), StringComparer.OrdinalIgnoreCase);
        var opts = options?.Value ?? new SiemServerOptions();
        string storageDir = Path.IsPathRooted(opts.StorageDirectory)
            ? opts.StorageDirectory
            : Path.Combine(AppContext.BaseDirectory, opts.StorageDirectory);
        Directory.CreateDirectory(storageDir);
        _storePath = Path.Combine(storageDir, StoreFileName);

        _wormStorage = wormStorage ?? throw new ArgumentNullException(nameof(wormStorage));
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
        _piiSanitizer = piiSanitizer;
        _timeProvider = timeProvider ?? TimeProvider.System;
        _secretProtector = secretProtector ?? SecretProtector.Create(new ConfigurationBuilder().Build(), storageDir);
        _allowedHosts = opts.CloudConnectorAllowedHosts ?? [];

        LoadFromDisk();
        SeedDefaults();
    }

    public IReadOnlyList<CloudConnectorDto> GetConnectors()
    {
        lock (_lock)
        {
            return _packs.Keys
                .Select(id => _configs[id])
                .OrderBy(c => c.Category, StringComparer.OrdinalIgnoreCase)
                .ThenBy(c => c.DisplayName, StringComparer.OrdinalIgnoreCase)
                .Select(ToDto)
                .ToList();
        }
    }

    public CloudConnectorDto UpdateConnector(string connectorId, UpdateCloudConnectorRequest request)
    {
        ArgumentNullException.ThrowIfNull(request);
        IConnectorPack pack = FindPack(connectorId);
        string key = pack.ConnectorId;
        string endpoint = (request.EndpointUrl ?? string.Empty).Trim().TrimEnd('/');
        string directoryId = (request.DirectoryId ?? string.Empty).Trim();
        string clientId = (request.ClientId ?? string.Empty).Trim();
        if (!string.IsNullOrWhiteSpace(endpoint))
        {
            ValidateConnectorEndpointUrl(endpoint, "EndpointUrl", _allowedHosts);
            RefuseSecretInQuery(endpoint);
        }
        else if (request.Enabled)
        {
            throw new ArgumentException("EndpointUrl is required when enabling a connector.");
        }

        lock (_lock)
        {
            var cfg = _configs[key];
            bool takesToken = pack.ConfigSchema.Properties.ContainsKey(ConnectorConfigSchema.AccessToken);
            ValidateAgainstSchema(pack.ConfigSchema, request, endpoint, hasStoredToken: !string.IsNullOrWhiteSpace(cfg.AccessToken));
            if (request.Enabled)
            {
                _ = pack.BuildRequestUrl(endpoint, (request.TargetScope ?? string.Empty).Trim());   // the pack may refuse the combination
            }

            // A token saved before any endpoint counts too: whoever sets the endpoint must bring their own token.
            if (takesToken &&
                !string.Equals(cfg.EndpointUrl, endpoint, StringComparison.Ordinal) &&
                !string.IsNullOrWhiteSpace(cfg.AccessToken) &&
                !request.ClearAccessToken &&
                string.IsNullOrWhiteSpace(request.AccessToken))
            {
                throw new ArgumentException("Cannot retain existing AccessToken when EndpointUrl changes; provide a new AccessToken or set ClearAccessToken=true.");
            }

            // A token must not be sent as a secret, nor a secret as a token, nor either to another directory.
            bool otherSignIn = !string.Equals(cfg.DirectoryId, directoryId, StringComparison.OrdinalIgnoreCase) || !string.Equals(cfg.ClientId, clientId, StringComparison.OrdinalIgnoreCase);
            if (takesToken && otherSignIn && !string.IsNullOrWhiteSpace(cfg.AccessToken) && !request.ClearAccessToken && string.IsNullOrWhiteSpace(request.AccessToken))
            {
                throw new ArgumentException("The directory or application changed: enter the client secret (or the access token) again.");
            }

            bool otherDirectory = cfg.DirectoryId.Length > 0 && directoryId.Length > 0 && !string.Equals(cfg.DirectoryId, directoryId, StringComparison.OrdinalIgnoreCase);
            if (otherDirectory || !string.Equals(cfg.EndpointUrl, endpoint, StringComparison.Ordinal) || cfg.TargetScope != (request.TargetScope ?? string.Empty).Trim())
            {
                cfg.NextPage = null;   // another source: how far the old one was read says nothing about it
                cfg.WindowUntil = cfg.ReadUntil = cfg.RetryAtUtc = null;
            }

            cfg.Enabled = request.Enabled;
            cfg.EndpointUrl = endpoint;
            cfg.TargetScope = (request.TargetScope ?? string.Empty).Trim();
            cfg.DirectoryId = directoryId;
            cfg.ClientId = clientId;
            if (request.ClearAccessToken || !takesToken)   // a token saved for an earlier version of the pack goes too
            {
                cfg.AccessToken = null;
            }
            else if (!string.IsNullOrWhiteSpace(request.AccessToken))
            {
                cfg.AccessToken = request.AccessToken.Trim();
            }

            cfg.UpdatedAtUtc = _timeProvider.GetUtcNow();
            if (!cfg.Enabled)
            {
                cfg.Status = string.IsNullOrWhiteSpace(cfg.EndpointUrl) ? "NotConfigured" : "Disabled";
            }
            else
            {
                cfg.Status = "Configured";
            }

            PersistAtomically();
            return ToDto(cfg);
        }
    }

    public Task<CloudConnectorSyncResult> TestConnectorAsync(string connectorId, CancellationToken cancellationToken = default)
        => ExecuteProbeOrSyncAsync(connectorId, ingestEvents: false, cancellationToken);

    /// <summary>One sync of a connector at a time: a second one waits, then goes on where the first stopped.</summary>
    public async Task<CloudConnectorSyncResult> SyncConnectorAsync(string connectorId, CancellationToken cancellationToken = default)
    {
        var gate = _syncGates[FindPack(connectorId).ConnectorId];
        await gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            return await ExecuteProbeOrSyncAsync(connectorId, ingestEvents: true, cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            gate.Release();
        }
    }

    private async Task<CloudConnectorSyncResult> ExecuteProbeOrSyncAsync(
        string connectorId,
        bool ingestEvents,
        CancellationToken cancellationToken)
    {
        IConnectorPack pack = FindPack(connectorId);
        PersistedConnectorConfig snapshot;
        lock (_lock)
        {
            var src = _configs[pack.ConnectorId];
            snapshot = new PersistedConnectorConfig
            {
                ConnectorId = src.ConnectorId,
                DisplayName = src.DisplayName,
                EndpointUrl = src.EndpointUrl,
                TargetScope = src.TargetScope,
                DirectoryId = src.DirectoryId,
                ClientId = src.ClientId,
                // A token saved for an earlier version of the pack is not sent once the pack no longer takes one.
                AccessToken = pack.ConfigSchema.Properties.ContainsKey(ConnectorConfigSchema.AccessToken) ? src.AccessToken : null,
                Enabled = src.Enabled,
                NextPage = src.NextPage,
                WindowUntil = src.WindowUntil,
                ReadUntil = src.ReadUntil,
                RetryAtUtc = src.RetryAtUtc
            };
        }

        if (string.IsNullOrWhiteSpace(snapshot.EndpointUrl))
        {
            return new CloudConnectorSyncResult
            {
                Success = false,
                ConnectorId = snapshot.ConnectorId,
                StatusCode = 400,
                Message = $"Connector '{snapshot.DisplayName}' has no EndpointUrl configured.",
                CheckedAtUtc = _timeProvider.GetUtcNow()
            };
        }

        string probeUrl;
        bool paged;
        DateTimeOffset started = _timeProvider.GetUtcNow();
        try
        {
            // The saved settings (or the defaults, when none are saved) must satisfy the pack, as they must when it is enabled.
            var saved = new UpdateCloudConnectorRequest { Enabled = true, EndpointUrl = snapshot.EndpointUrl, TargetScope = snapshot.TargetScope, DirectoryId = snapshot.DirectoryId, ClientId = snapshot.ClientId };
            ValidateAgainstSchema(pack.ConfigSchema, saved, snapshot.EndpointUrl, hasStoredToken: !string.IsNullOrWhiteSpace(snapshot.AccessToken));
            string? window = pack.BuildWindowUrl(snapshot.EndpointUrl, snapshot.TargetScope, snapshot.ReadUntil - Overlap ?? started - FirstWindow, started);
            paged = window != null;
            if (snapshot.NextPage == null)
            {
                snapshot.WindowUntil = started;
            }

            probeUrl = (paged ? snapshot.NextPage : null) ?? window ?? pack.BuildRequestUrl(snapshot.EndpointUrl, snapshot.TargetScope);
        }
        catch (ArgumentException ex)
        {
            return new CloudConnectorSyncResult
            {
                Success = false,
                ConnectorId = snapshot.ConnectorId,
                StatusCode = 400,
                Message = $"Connector '{snapshot.DisplayName}' is not ready: {ex.Message}",
                CheckedAtUtc = _timeProvider.GetUtcNow()
            };
        }

        ValidateConnectorEndpointUrl(snapshot.EndpointUrl, "EndpointUrl", _allowedHosts);
        RefuseSecretInQuery(snapshot.EndpointUrl);
        ValidateConnectorEndpointUrl(probeUrl, "ProbeUrl", _allowedHosts);
        EnsureSameOrigin(snapshot.EndpointUrl, probeUrl);

        var sw = Stopwatch.StartNew();
        SyncCounts sync = default;
        CloudConnectorSyncResult SourceFailure(int code, string reason) => new()
        {
            Success = false,
            ConnectorId = snapshot.ConnectorId,
            SourceFailed = true,
            StatusCode = code,
            EventsIngested = sync.Ingested,
            LatencyMs = sw.ElapsedMilliseconds,
            Message = reason,
            CheckedAtUtc = _timeProvider.GetUtcNow()
        };
        if (snapshot.RetryAtUtc > started)
        {
            return SourceFailure(429, $"{snapshot.DisplayName} asked to wait. {WaitUntil(snapshot.RetryAtUtc.Value)}");
        }

        try
        {
            HttpClient client = _directHttpClient ?? _httpClientFactory!.CreateClient(_allowedHosts.Count > 0 ? HttpClientName : RestrictedHttpClientName);
            List<string> samples = [];
            int code, pages = 0;
            bool more = false;
            do
            {
                using var resp = await RequestAsync(client, pack, snapshot, probeUrl, cancellationToken).ConfigureAwait(false);
                string body = await resp.Content.ReadAsStringAsync(cancellationToken).ConfigureAwait(false);

                code = (int)resp.StatusCode;
                if (!resp.IsSuccessStatusCode)
                {
                    string errMsg = $"Upstream {snapshot.DisplayName} endpoint returned HTTP {code}.{NoteSourceFailure(snapshot, resp, paged)}{StoredBefore(sync)}";
                    UpdateConnectorStatus(snapshot.ConnectorId, "Unavailable", errMsg, null, 0);
                    return SourceFailure(code, errMsg);
                }

                string? next = null;
                bool caughtUp = true;
                if (paged)
                {
                    (next, caughtUp) = NextPage(pack, resp, body);
                    if (next != null)
                    {
                        // The source chose this address, and the token is sent to it. Checked before the page is stored.
                        ValidateConnectorEndpointUrl(next, "Next page", _allowedHosts);
                        EnsureSameOrigin(snapshot.EndpointUrl, next);
                    }
                }

                if (pages == 0)
                {
                    samples = ExtractSummarySamples(pack, body);
                }

                if (!ingestEvents)
                {
                    break;
                }

                var page = await IngestItemsAsync(pack, body, paged).ConfigureAwait(false);
                sync += page;
                // A page that was not stored whole is read again by the next sync, which skips what was stored.
                more = paged && page.Failed == 0 && page.Waiting == 0 && SavePosition(snapshot, next, caughtUp, started) && !caughtUp;
                probeUrl = next ?? probeUrl;
            }
            while (more && ++pages < MaxPagesPerSync && sync.Ingested < MaxItemsPerSync);

            sw.Stop();
            bool ok = sync.Ingested > 0 || sync.Failed == 0;

            string okMsg = ingestEvents
                ? SyncMessage(sync, snapshot.DisplayName, sw.ElapsedMilliseconds) + (more ? " The source has more: sync again to go on." : string.Empty)
                : $"Verified connectivity to {snapshot.DisplayName} (HTTP {code}, {samples.Count} sample item(s)).";

            UpdateConnectorStatus(snapshot.ConnectorId, ok ? "Connected" : "Unavailable", okMsg, ingestEvents && ok ? _timeProvider.GetUtcNow() : null, sync.Ingested);

            return new CloudConnectorSyncResult
            {
                Success = ok,
                ConnectorId = snapshot.ConnectorId,
                StatusCode = ok ? code : 503,
                EventsIngested = sync.Ingested,
                LatencyMs = sw.ElapsedMilliseconds,
                Message = okMsg,
                CheckedAtUtc = _timeProvider.GetUtcNow(),
                SampleItems = samples.Take(10).ToList()
            };
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or JsonException or RegexMatchTimeoutException or OidcFederationValidationException)
        {
            sw.Stop();
            _logger.LogWarning(ex, "Cloud connector '{ConnectorId}' probe failed.", snapshot.ConnectorId);

            // A network error can tell whether an internal name exists, so only our own messages are returned.
            string reason = ex is OidcFederationValidationException
                ? ex.Message
                : "the endpoint could not be reached, took too long or sent a response that cannot be used. The server log has the details.";
            string errMsg = $"Connector probe failed closed: {reason}{StoredBefore(sync)}";
            if (!cancellationToken.IsCancellationRequested)   // a server that stops says nothing about the source
            {
                UpdateConnectorStatus(snapshot.ConnectorId, "Unavailable", errMsg, null, 0);
            }

            return new CloudConnectorSyncResult
            {
                Success = false,
                ConnectorId = snapshot.ConnectorId,
                StatusCode = 503,
                EventsIngested = sync.Ingested,
                LatencyMs = sw.ElapsedMilliseconds,
                Message = errMsg,
                CheckedAtUtc = _timeProvider.GetUtcNow()
            };
        }
    }

    /// <summary>Sends the request. When the source refuses a token that Microsoft issued, it is asked once more with a new one.</summary>
    private async Task<HttpResponseMessage> RequestAsync(HttpClient client, IConnectorPack pack, PersistedConnectorConfig snapshot, string url, CancellationToken cancellationToken)
    {
        for (bool again = false; ; again = true)
        {
            string? token = snapshot.SignsIn
                ? await MicrosoftTokenAsync(client, snapshot, renew: again, cancellationToken).ConfigureAwait(false)
                : snapshot.AccessToken;
            using var req = new HttpRequestMessage(HttpMethod.Get, url);
            req.Headers.UserAgent.ParseAdd("TUM-OpenSIEM/2.0");
            req.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
            if (!string.IsNullOrWhiteSpace(token))
            {
                req.Headers.Authorization = new AuthenticationHeaderValue(pack.AuthorizationScheme, token);
            }

            var resp = await client.SendAsync(req, cancellationToken).ConfigureAwait(false);
            if (resp.StatusCode != HttpStatusCode.Unauthorized || !snapshot.SignsIn || again)
            {
                return resp;
            }

            resp.Dispose();
        }
    }

    /// <summary>
    /// Signs in as the application (OAuth 2.0 client credentials) unless an issued token is good for five more minutes.
    /// Errors carry Microsoft's error number, never its text, the secret or the token.
    /// </summary>
    private async Task<string> MicrosoftTokenAsync(HttpClient client, PersistedConnectorConfig snapshot, bool renew, CancellationToken cancellationToken)
    {
        lock (_lock)
        {
            if (!renew && _issuedTokens.TryGetValue(snapshot.ConnectorId, out var issued) && issued.Until > _timeProvider.GetUtcNow() &&
                (issued.DirectoryId, issued.ClientId, issued.Secret) == (snapshot.DirectoryId, snapshot.ClientId, snapshot.AccessToken))
            {
                return issued.Token;
            }
        }

        string url = $"{MicrosoftSignInHost}/{Uri.EscapeDataString(snapshot.DirectoryId)}/oauth2/v2.0/token";
        ValidateConnectorEndpointUrl(url, "Microsoft sign-in", _allowedHosts);
        EnsureSameOrigin(MicrosoftSignInHost, url);
        using var content = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["client_id"] = snapshot.ClientId,
            ["scope"] = $"{MicrosoftGraph}/.default",
            ["client_secret"] = snapshot.AccessToken ?? string.Empty,
            ["grant_type"] = "client_credentials"
        });
        using var resp = await client.PostAsync(url, content, cancellationToken).ConfigureAwait(false);
        string body = await resp.Content.ReadAsStringAsync(cancellationToken).ConfigureAwait(false);
        if (!resp.IsSuccessStatusCode)
        {
            throw new OidcFederationValidationException($"Microsoft refused the sign-in (HTTP {(int)resp.StatusCode}{SignInError(body)}");
        }

        using var doc = JsonDocument.Parse(body);
        if (Text(doc.RootElement, "access_token") is not { Length: > 0 } token)
        {
            throw new OidcFederationValidationException("Microsoft's answer to the sign-in held no token.");
        }

        double seconds = doc.RootElement.TryGetProperty("expires_in", out var life) && life.ValueKind == JsonValueKind.Number ? life.GetDouble() : 0;
        lock (_lock)
        {
            _issuedTokens[snapshot.ConnectorId] = (snapshot.DirectoryId, snapshot.ClientId, snapshot.AccessToken, token,
                _timeProvider.GetUtcNow().AddSeconds(Math.Clamp(seconds - 300, 0, 86_400)));
        }

        return token;
    }

    private static string? Text(JsonElement item, string name)
        => item.ValueKind == JsonValueKind.Object && item.TryGetProperty(name, out var value) && value.ValueKind == JsonValueKind.String ? value.GetString() : null;

    private static string SignInError(string body)
    {
        int code = 0;
        try
        {
            using var doc = JsonDocument.Parse(body);
            if (doc.RootElement.ValueKind == JsonValueKind.Object && doc.RootElement.TryGetProperty("error_codes", out var codes) &&
                codes.ValueKind == JsonValueKind.Array && codes.GetArrayLength() > 0 && codes[0].ValueKind == JsonValueKind.Number)
            {
                _ = codes[0].TryGetInt32(out code);
            }
        }
        catch (JsonException)
        {
            // Not Microsoft's usual answer: the HTTP status must do.
        }

        string advice = code switch
        {
            7000215 => "The client secret is wrong: enter its value, not its ID.",
            7000222 => "The client secret has expired: create a new one and save it here.",
            700016 => "The directory does not know this application: check both IDs.",
            90002 => "Microsoft does not know this directory: check its ID.",
            _ => "Check the directory, the application and the client secret."
        };
        return $"{(code > 0 ? $", AADSTS{code}" : string.Empty)}). {advice}";
    }

    /// <param name="Repeated">Ingested by an earlier sync.</param>
    /// <param name="Waiting">New, but over the limit for one sync.</param>
    /// <param name="LeftOut">Too large, or too far down the response to be read.</param>
    /// <param name="Failed">Not stored; the next sync tries again.</param>
    /// <param name="Unevaluated">Counted in <paramref name="Ingested"/>, but the detection rules did not finish.</param>
    private readonly record struct SyncCounts(int Ingested, int Repeated, int Waiting, int LeftOut, int Failed, int Unevaluated)
    {
        public static SyncCounts operator +(SyncCounts a, SyncCounts b) => new(
            a.Ingested + b.Ingested, a.Repeated + b.Repeated, a.Waiting + b.Waiting, a.LeftOut + b.LeftOut, a.Failed + b.Failed, a.Unevaluated + b.Unevaluated);
    }

    private static string StoredBefore(SyncCounts n)
        => n.Ingested > 0 ? $" {n.Ingested} record(s) were stored before that; the next sync goes on after them." : string.Empty;

    private static string WaitUntil(DateTimeOffset time)
        => $"Sync again after {time.UtcDateTime.ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture)} UTC; it goes on where the last one stopped.";

    /// <summary>
    /// The address of the page after this one, and whether the source has nothing more for now. Graph leaves the link out
    /// on the last page and may send an empty page before it. Okta always sends a link, and an empty page is the end.
    /// </summary>
    private static (string? Next, bool CaughtUp) NextPage(IConnectorPack pack, HttpResponseMessage resp, string body)
    {
        using var doc = JsonDocument.Parse(body);
        if (doc.RootElement.ValueKind == JsonValueKind.Object &&
            doc.RootElement.TryGetProperty("@odata.nextLink", out var link) && link.ValueKind == JsonValueKind.String)
        {
            return (link.GetString(), false);
        }

        string? next = resp.Headers.TryGetValues("Link", out var links)
            ? links.Select(l => Regex.Match(l, "<([^<>]+)>\\s*;\\s*rel=\"?next\"?", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, TimeSpan.FromSeconds(1)))
                .FirstOrDefault(m => m.Success)?.Groups[1].Value
            : null;
        return (next, next == null || !Items(pack, doc.RootElement).Any());
    }

    /// <summary>
    /// Writes down how far the source was read, in the same file write as the items taken. False when another sync has
    /// moved on or the settings were changed meanwhile: then this one stops.
    /// </summary>
    private bool SavePosition(PersistedConnectorConfig snapshot, string? next, bool caughtUp, DateTimeOffset started)
    {
        lock (_lock)
        {
            var cfg = _configs[snapshot.ConnectorId];
            if (cfg.Enabled != snapshot.Enabled || cfg.DirectoryId != snapshot.DirectoryId || cfg.EndpointUrl != snapshot.EndpointUrl || cfg.TargetScope != snapshot.TargetScope || cfg.NextPage != snapshot.NextPage)
            {
                return false;
            }

            cfg.NextPage = snapshot.NextPage = next;
            if (caughtUp)
            {
                cfg.ReadUntil = snapshot.WindowUntil;
                snapshot.WindowUntil = started;   // Okta's pages go on without a new window
            }

            cfg.WindowUntil = snapshot.WindowUntil;
            PersistAtomically();
            return true;
        }
    }

    /// <summary>Remembers what the next sync must know about a refusal, and says what the operator can do. The caller saves.</summary>
    private string NoteSourceFailure(PersistedConnectorConfig snapshot, HttpResponseMessage resp, bool paged)
    {
        DateTimeOffset now = _timeProvider.GetUtcNow();
        lock (_lock)
        {
            var cfg = _configs[snapshot.ConnectorId];
            switch ((int)resp.StatusCode)
            {
                case 401 when snapshot.SignsIn:
                    return " It refused the token that Microsoft had just issued for the application.";

                case 403 when snapshot.SignsIn:
                    return " The application lacks a permission: add it as an application permission and grant admin consent.";

                case 401 when !string.IsNullOrWhiteSpace(snapshot.AccessToken):
                    return " The access token is wrong, expired or revoked: save a new one.";

                case 429:
                    // Graph sends Retry-After. Okta sends the time, by its own clock, at which its limit starts anew.
                    TimeSpan? wait = resp.Headers.RetryAfter?.Delta ?? (resp.Headers.RetryAfter?.Date - now);
                    if (wait == null && resp.Headers.TryGetValues("X-Rate-Limit-Reset", out var reset) &&
                        long.TryParse(reset.First(), NumberStyles.None, CultureInfo.InvariantCulture, out long seconds))
                    {
                        wait = TimeSpan.FromSeconds(Math.Clamp(seconds - (resp.Headers.Date ?? now).ToUnixTimeSeconds(), 1, 3600));
                    }

                    cfg.RetryAtUtc = now + TimeSpan.FromSeconds(Math.Clamp((wait ?? TimeSpan.FromMinutes(1)).TotalSeconds, 1, 3600));
                    return $" It asked to wait. {WaitUntil(cfg.RetryAtUtc.Value)}";

                case 400 or 404 or 410 when paged && snapshot.NextPage != null && cfg.NextPage == snapshot.NextPage:
                    cfg.NextPage = null;   // sources forget old page addresses
                    return " It no longer knows the page to go on with. The next sync reads that time range again and skips what was stored.";

                default:
                    return string.Empty;
            }
        }
    }

    private string SyncMessage(SyncCounts n, string source, long elapsedMs)
        => $"Synced {n.Ingested} authentic record(s) from {source} ({elapsedMs} ms)." +
           (n.Repeated > 0 ? $" {n.Repeated} were ingested before and skipped." : string.Empty) +
           (n.Waiting > 0 ? $" {n.Waiting} more are over the limit of {MaxItemsPerSync} per sync: sync again to take them." : string.Empty) +
           (n.LeftOut > 0 ? $" {n.LeftOut} were left out: longer than {MaxItemCharacters / 1024}K characters, or after the first {MaxItemsRead} of the response." : string.Empty) +
           (n.Failed > 0 ? $" {n.Failed} could not be stored; the next sync tries them again. The server log has the cause." : string.Empty) +
           (n.Unevaluated > 0 ? $" {n.Unevaluated} were stored, but the detection rules did not run on them." : string.Empty);

    /// <summary>
    /// Hands the new items of a response to the ingestion pipeline, which masks, stores and evaluates them in the caller's
    /// tenant. Without a pipeline (no scope factory given) they are masked and stored only.
    /// </summary>
    private async Task<SyncCounts> IngestItemsAsync(IConnectorPack pack, string body, bool paged)
    {
        if (string.IsNullOrWhiteSpace(body))
        {
            return default;
        }

        await using var scope = _scopes?.CreateAsyncScope();
        var pipeline = scope?.ServiceProvider.GetRequiredService<IEventIngestionPipeline>();
        var decoders = scope?.ServiceProvider.GetService<ILogDecoderPipeline>() ?? LogDecoderPipeline.CreateDefault();

        HashSet<string> seen;
        lock (_lock)
        {
            seen = new HashSet<string>(_configs[pack.ConnectorId].SeenItems ?? [], StringComparer.Ordinal);
        }

        var returned = new HashSet<string>(StringComparer.Ordinal);
        var fresh = new List<(string Key, TumLogEntry Entry)>();
        int read = 0, repeated = 0, waiting = 0, leftOut = 0;
        using (var doc = JsonDocument.Parse(body))
        {
            foreach (var item in Items(pack, doc.RootElement))
            {
                if (++read > MaxItemsRead)
                {
                    leftOut++;
                    continue;
                }

                _ = Describe(pack, item, pack.Summarize);   // an item the pack cannot read fails the sync before anything is stored
                if (item.ValueKind == JsonValueKind.Object && !item.EnumerateObject().Any())
                {
                    continue;   // "{}" is how some sources say that there is nothing
                }

                string raw = Describe(pack, item, pack.ToRecord) ?? item.GetRawText();
                if (raw.Length > MaxItemCharacters)
                {
                    leftOut++;
                    continue;
                }

                string key = Convert.ToBase64String(SHA256.HashData(Encoding.UTF8.GetBytes(Describe(pack, item, pack.ItemKey) ?? raw)), 0, 16);
                if (!returned.Add(key) || seen.Contains(key))
                {
                    repeated++;
                }
                else if (fresh.Count == MaxItemsPerSync)
                {
                    waiting++;
                }
                else
                {
                    fresh.Add((key, ToEntry(pack, decoders, item, raw)));
                }
            }
        }

        fresh = fresh.OrderBy(f => f.Entry.TimestampUtc).ToList();   // sources list the newest first; correlation rules need the order of events
        var entries = fresh.Select(f => f.Entry).ToList();
        // Not the caller's token from here on: a closed browser must not leave records stored but not evaluated.
        var results = pipeline != null
            ? await pipeline.IngestBatchAsync(entries, CancellationToken.None).ConfigureAwait(false)
            : await StoreOnlyAsync(entries).ConfigureAwait(false);

        int ingested = 0, failed = 0, unevaluated = 0;
        for (int i = 0; i < results.Count; i++)
        {
            if (results[i].Error is { } error && results[i].SealedEntry == null)
            {
                failed++;
                _logger.LogError(error, "Could not store a record of cloud connector '{ConnectorId}'.", pack.ConnectorId);
                continue;
            }

            ingested++;
            seen.Add(fresh[i].Key);
            if (pipeline == null || !await FinishAsync(pipeline, entries[i], results[i], pack.ConnectorId).ConfigureAwait(false))
            {
                unevaluated++;
            }
        }

        lock (_lock)
        {
            // What the source still returns goes last, so that the limit never drops it and it is not ingested again.
            var cfg = _configs[pack.ConnectorId];
            cfg.SeenItems = (cfg.SeenItems ?? []).Where(k => !returned.Contains(k)).Concat(returned.Where(seen.Contains)).TakeLast(paged ? MaxSeenItemsPaged : MaxSeenItems).ToList();
        }

        return new SyncCounts(ingested, repeated, waiting, leftOut, failed, unevaluated);
    }

    /// <summary>A record that was stored but not evaluated is finished here: ingesting it again would store it twice.</summary>
    private async Task<bool> FinishAsync(IEventIngestionPipeline pipeline, TumLogEntry raw, IngestBatchResult result, string connectorId)
    {
        if (result.SealedEntry is not { } sealedEntry || result.Error == null)
        {
            return true;
        }

        try
        {
            await pipeline.ResumeSealedAsync(raw, sealedEntry, CancellationToken.None).ConfigureAwait(false);
            return true;
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Record {LogId} of cloud connector '{ConnectorId}' was stored, but the detection rules did not finish on it.", sealedEntry.LogId, connectorId);
            return false;
        }
    }

    private async Task<IReadOnlyList<IngestBatchResult>> StoreOnlyAsync(List<TumLogEntry> entries)
    {
        var results = new List<IngestBatchResult>(entries.Count);
        foreach (var storing in new TumLogEngine(_piiSanitizer, storage: _wormStorage).LogMany(entries))
        {
            try
            {
                await storing.ConfigureAwait(false);
                results.Add(new IngestBatchResult(null, null));
            }
            catch (Exception ex)
            {
                results.Add(new IngestBatchResult(null, ex));
            }
        }

        return results;
    }

    /// <summary>Decodes an item like any other raw log. What the decoder found stays; the connector fills in the rest.</summary>
    private TumLogEntry ToEntry(IConnectorPack pack, ILogDecoderPipeline decoders, JsonElement item, string raw)
    {
        var decoded = decoders.Decode(raw);
        if (!decoded.Success || decoded.DecoderName == nameof(GenericJsonDecoder))
        {
            // Plain JSON to the decoders, so the names that cloud audit logs use are read here.
            if (FirstText(item, EventNameFields) is { } name)
            {
                decoded.EventName = decoded.StandardAction = name;
            }
            else if (decoded.EventName is "JSON.EVENT" or "JSON.ERROR" or "RAW.LOG" or "RAW.OVERSIZED")
            {
                decoded.EventName = $"CLOUD.{pack.ConnectorId.ToUpperInvariant().Replace('-', '_')}.EVENT";
                decoded.StandardAction = "CLOUD.CONNECTOR.SYNC";
            }

            decoded.TimestampUtc ??= ParseTime(FirstText(item, TimeFields));
            decoded.UserId ??= FirstText(item, UserFields);
            if (string.IsNullOrWhiteSpace(decoded.ClientIp) && IPAddress.TryParse(FirstText(item, AddressFields), out var address))
            {
                decoded.ClientIp = address.ToString();   // CloudTrail also puts names there, such as "ec2.amazonaws.com"
            }

            if (pack.LogSource is { } source)
            {
                (decoded.LogSourceProduct, decoded.LogSourceService) = source;
            }
        }

        // The whole record, also when the decoder took only its title or cut it at its own limit.
        decoded.Message = !decoded.Success || decoded.Message == raw ? raw : $"{decoded.Message} {raw}";
        decoded.TimestampUtc ??= _timeProvider.GetUtcNow();
        var entry = decoded.ToTumLogEntry();
        if (!string.IsNullOrWhiteSpace(decoded.ApplicationName))
        {
            (entry.Attributes ??= new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase))["source_app"] = decoded.ApplicationName;
        }

        entry.ApplicationName = $"connector:{pack.ConnectorId}";
        return entry;
    }

    private static string? FirstText(JsonElement item, string[] paths)
    {
        foreach (string path in paths)
        {
            var at = item;
            if (path.Split('.').All(name => at.ValueKind == JsonValueKind.Object && at.TryGetProperty(name, out at)) &&
                at.ValueKind is JsonValueKind.String or JsonValueKind.Number)
            {
                try
                {
                    if (at.ToString() is { Length: > 0 } text)
                    {
                        return text;
                    }
                }
                catch (InvalidOperationException)
                {
                    // Half a surrogate pair: not text, and no reason to fail the other records.
                }
            }
        }

        return null;
    }

    private static DateTimeOffset? ParseTime(string? text)
    {
        if (long.TryParse(text, NumberStyles.None, CultureInfo.InvariantCulture, out long ms))   // GitHub's audit log counts milliseconds
        {
            return ms <= DateTimeOffset.MaxValue.ToUnixTimeMilliseconds() ? DateTimeOffset.FromUnixTimeMilliseconds(ms) : null;
        }

        return DateTimeOffset.TryParse(text, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out var time) ? time : null;
    }

    private void UpdateConnectorStatus(
        string connectorId,
        string status,
        string message,
        DateTimeOffset? syncTime,
        int syncedCount)
    {
        lock (_lock)
        {
            if (_configs.TryGetValue(connectorId, out var cfg))
            {
                cfg.Status = status;
                cfg.LastStatusMessage = message;
                if (syncTime.HasValue)
                {
                    cfg.LastSyncUtc = syncTime.Value;
                    cfg.LastSyncedEventsCount = syncedCount;
                }
                PersistAtomically();
            }
        }
    }

    /// <summary>Throws when a pack is invalid or two share an id. Run at startup, before any request needs the packs.</summary>
    public static void ValidatePacks(IEnumerable<IConnectorPack> packs) => _ = IndexPacks(packs);

    private static Dictionary<string, IConnectorPack> IndexPacks(IEnumerable<IConnectorPack> packs)
    {
        var index = new Dictionary<string, IConnectorPack>(StringComparer.OrdinalIgnoreCase);
        foreach (var pack in packs)
        {
            string id = pack.ConnectorId;
            if (id is not { Length: > 0 and <= 64 } || !id.All(c => char.IsAsciiLetterLower(c) || char.IsAsciiDigit(c) || c == '-'))
            {
                throw new InvalidOperationException($"Connector pack {pack.GetType().Name} has the invalid id '{id}': use lowercase letters, digits and dashes, 64 at most.");
            }

            string? unknown = pack.ConfigSchema.Properties.Keys.Concat(pack.ConfigSchema.Required)
                .FirstOrDefault(k => k is not (ConnectorConfigSchema.EndpointUrl or ConnectorConfigSchema.TargetScope or ConnectorConfigSchema.AccessToken or ConnectorConfigSchema.DirectoryId or ConnectorConfigSchema.ClientId));
            if (unknown != null)
            {
                throw new InvalidOperationException($"Connector pack '{id}' has the unsupported setting '{unknown}'.");
            }

            // Only the token is stored encrypted and withheld from responses.
            if (pack.ConfigSchema.Properties.Any(p => p.Value.WriteOnly != (p.Key == ConnectorConfigSchema.AccessToken)))
            {
                throw new InvalidOperationException($"Connector pack '{id}' must mark '{ConnectorConfigSchema.AccessToken}', and nothing else, as write-only.");
            }

            if (!index.TryAdd(id, pack))
            {
                throw new InvalidOperationException($"Two connector packs use the id '{id}'.");
            }
        }

        return index;
    }

    private IConnectorPack FindPack(string connectorId)
        => _packs.GetValueOrDefault((connectorId ?? string.Empty).Trim())
            ?? throw new ArgumentException($"Unsupported connector '{connectorId}'.");

    private static void ValidateAgainstSchema(ConnectorConfigSchema schema, UpdateCloudConnectorRequest request, string endpoint, bool hasStoredToken)
    {
        string scope = (request.TargetScope ?? string.Empty).Trim();
        string token = request.ClearAccessToken ? string.Empty : (request.AccessToken ?? string.Empty).Trim();   // clearing wins over a new token
        string directoryId = (request.DirectoryId ?? string.Empty).Trim();
        string clientId = (request.ClientId ?? string.Empty).Trim();
        foreach (var (name, value) in new[]
        {
            (ConnectorConfigSchema.EndpointUrl, endpoint), (ConnectorConfigSchema.TargetScope, scope), (ConnectorConfigSchema.DirectoryId, directoryId),
            (ConnectorConfigSchema.ClientId, clientId), (ConnectorConfigSchema.AccessToken, token)
        })
        {
            var field = schema.Properties.GetValueOrDefault(name);
            string title = field?.Title ?? name;
            if (value.Length == 0)
            {
                bool tokenKept = name == ConnectorConfigSchema.AccessToken && hasStoredToken && !request.ClearAccessToken;
                if (request.Enabled && !tokenKept && schema.Required.Contains(name))
                {
                    throw new ArgumentException($"{title} is required to enable or run this connector.");
                }

                continue;
            }

            // Messages name the setting, never its value: it can be the token.
            if (field == null)
            {
                throw new ArgumentException($"This connector does not take the setting '{name}'.");
            }

            if (value.Length > field.MaxLength)
            {
                throw new ArgumentException($"{title} is longer than {field.MaxLength} characters.");
            }

            if (field.Pattern != null && !Regex.IsMatch(value, field.Pattern, RegexOptions.CultureInvariant, TimeSpan.FromSeconds(1)))
            {
                throw new ArgumentException($"{title} does not have the expected format.");
            }
        }

        if ((directoryId.Length > 0) != (clientId.Length > 0))
        {
            throw new ArgumentException("To sign in as an application, enter both the directory and the application ID. For a pasted access token, leave both empty.");
        }

        if (directoryId.Length > 0 && request.Enabled)
        {
            if (token.Length == 0 && (!hasStoredToken || request.ClearAccessToken))
            {
                throw new ArgumentException("The client secret is required to sign in as an application.");
            }

            if (!Uri.TryCreate(endpoint, UriKind.Absolute, out var uri) || !string.Equals(uri.GetLeftPart(UriPartial.Authority), MicrosoftGraph, StringComparison.OrdinalIgnoreCase))
            {
                throw new ArgumentException($"The sign-in as an application works only with an address on {MicrosoftGraph}.");
            }
        }
    }

    /// <summary>The access token was given for the configured endpoint, so a pack cannot direct it elsewhere.</summary>
    private static void EnsureSameOrigin(string endpointUrl, string requestUrl)
    {
        if (Uri.Compare(new Uri(endpointUrl), new Uri(requestUrl), UriComponents.SchemeAndServer, UriFormat.Unescaped, StringComparison.OrdinalIgnoreCase) != 0)
        {
            throw new OidcFederationValidationException("The next address to read is outside the configured endpoint's host.");
        }
    }

    internal List<string> ExtractSummarySamples(IConnectorPack pack, string body)
    {
        var items = new List<string>();
        if (string.IsNullOrWhiteSpace(body)) return items;

        try
        {
            using var doc = JsonDocument.Parse(body);
            foreach (var item in Items(pack, doc.RootElement).Take(50))
            {
                items.Add(SanitizeAndTruncate(Describe(pack, item, pack.Summarize) ?? item.GetRawText(), 300));
            }
        }
        catch (JsonException)
        {
            items.Add(SanitizeAndTruncate(body, 240));
        }

        return items;
    }

    private static IEnumerable<JsonElement> Items(IConnectorPack pack, JsonElement root)
    {
        if (root.ValueKind == JsonValueKind.Array)
        {
            return root.EnumerateArray();
        }

        if (root.ValueKind != JsonValueKind.Object)
        {
            return [];
        }

        // "value" too: relays were built for it before a pack could name another property.
        return (root.TryGetProperty(pack.ItemsProperty, out var list) && list.ValueKind == JsonValueKind.Array) ||
               (root.TryGetProperty("value", out list) && list.ValueKind == JsonValueKind.Array)
            ? list.EnumerateArray()
            : [root];
    }

    private static string? Describe(IConnectorPack pack, JsonElement item, Func<JsonElement, string?> describe)
    {
        try
        {
            return describe(item);
        }
        catch (Exception ex) when (ex is JsonException or InvalidOperationException or KeyNotFoundException or FormatException)
        {
            // The pack expects another shape. Not a JsonException, which would keep the raw body as a sample: the caller fails the sync closed.
            throw new OidcFederationValidationException($"The '{pack.ConnectorId}' connector pack could not read the response.");
        }
    }

    private string SanitizeAndTruncate(string raw, int maxLength)
    {
        if (raw.Length > MaxItemCharacters)
        {
            // Not cut and then masked: a token split by the cut would no longer be recognized.
            return $"[item of {raw.Length} characters left out]";
        }

        string sanitized = _piiSanitizer != null ? _piiSanitizer.SanitizeText(raw).SanitizedText : raw;
        return sanitized.Length > maxLength ? sanitized[..maxLength] : sanitized;
    }

    internal static void ValidateConnectorEndpointUrl(string url, string fieldName, IReadOnlyList<string>? allowedHosts = null)
    {
        OidcFederationService.ValidateEndpointUrl(url, fieldName);

        if (!Uri.TryCreate(url.Trim(), UriKind.Absolute, out var uri))
        {
            return;
        }

        string host = uri.DnsSafeHost.Trim().TrimEnd('.');
        if (OutboundHttpSecurity.IsHostAllowlisted(host, allowedHosts))
        {
            return;
        }

        if (string.Equals(host, "localhost", StringComparison.OrdinalIgnoreCase)
            || host.EndsWith(".localhost", StringComparison.OrdinalIgnoreCase)
            || (IPAddress.TryParse(host, out var ip) && OutboundHttpSecurity.IsPrivateOrLoopbackAddress(ip)))
        {
            throw new OidcFederationValidationException(
                $"{fieldName} host '{host}' is blocked by SSRF loopback and private-network protection.");
        }
    }

    private static IEnumerable<string> SecretQueryParameters(string url)
        => Uri.TryCreate(url, UriKind.Absolute, out var uri)
            ? uri.Query.TrimStart('?').Split('&').Select(p => Uri.UnescapeDataString(p.Split('=')[0])).Where(SecretQueryNames.Contains)
            : [];

    private static void RefuseSecretInQuery(string endpoint)
    {
        if (SecretInQueryMessage(endpoint) is { } message)
        {
            throw new OidcFederationValidationException(message);
        }
    }

    private static string? SecretInQueryMessage(string endpoint)
        => SecretQueryParameters(endpoint).FirstOrDefault() is { } name
            ? $"EndpointUrl must not carry a credential in its query ('{name}'): the address is stored and shown as plain text. Enter an address without it, or use the access token."
            : null;

    /// <summary>
    /// An address saved before credentials were refused in it is shown with its query values replaced. The names stay, so
    /// saving the form unchanged is refused instead of silently storing another address.
    /// </summary>
    private static string DisplayEndpoint(string endpoint)
    {
        if (SecretInQueryMessage(endpoint) == null)
        {
            return endpoint;
        }

        int query = endpoint.IndexOf('?', StringComparison.Ordinal) + 1;
        return endpoint[..query] + string.Join('&', endpoint[query..].Split('&').Select(p => $"{p.Split('=')[0]}=REDACTED"));
    }

    /// <summary>At most the last four characters, and only of a token long enough for them to say little.</summary>
    private static string? MaskToken(string? token)
        => string.IsNullOrWhiteSpace(token) ? null : token.Length < 16 ? "****" : $"****{token[^4..]}";

    /// <summary>Adds packs seen for the first time. Settings saved for a pack that is no longer installed stay in the file.</summary>
    private void SeedDefaults()
    {
        lock (_lock)
        {
            bool changed = false;
            foreach (var (id, pack) in _packs)
            {
                if (!_configs.TryGetValue(id, out var cfg))
                {
                    _configs[id] = cfg = new PersistedConnectorConfig
                    {
                        EndpointUrl = pack.DefaultEndpointUrl,
                        TargetScope = pack.DefaultTargetScope
                    };
                    changed = true;
                }

                cfg.ConnectorId = id;
                cfg.DisplayName = pack.DisplayName;
                cfg.Category = pack.Category;
                cfg.Description = pack.Description;
            }

            if (changed) PersistAtomically();
        }
    }

    private void LoadFromDisk()
    {
        if (!File.Exists(_storePath)) return;
        OutboundHttpSecurity.RestrictUnixFilePermissions(_storePath);
        try
        {
            string json = File.ReadAllText(_storePath, Encoding.UTF8);
            var loaded = AotJson.Deserialize<Dictionary<string, PersistedConnectorConfig>>(json, JsonOptions);
            if (loaded == null) return;

            bool needsReencryption = false;
            foreach (var kvp in loaded)
            {
                if (!string.IsNullOrWhiteSpace(kvp.Value.AccessToken))
                {
                    if (SecretProtector.IsProtected(kvp.Value.AccessToken))
                    {
                        if (_secretProtector.TryUnprotect(kvp.Value.AccessToken, AccessTokenPurposePrefix + kvp.Key, out string? plaintext))
                        {
                            kvp.Value.AccessToken = plaintext;
                        }
                        else
                        {
                            _logger.LogError(
                                "Stored access token for cloud connector '{ConnectorId}' could not be decrypted (different {Variable}, or value was altered); ignoring stored token.",
                                kvp.Key,
                                SecretProtector.KeyEnvironmentVariable);
                            kvp.Value.AccessToken = null;
                        }
                    }
                    else
                    {
                        // Legacy plaintext token: keep in memory for backwards compatibility and re-encrypt on disk.
                        needsReencryption = true;
                    }
                }

                _configs[kvp.Key] = kvp.Value;
            }

            if (needsReencryption)
            {
                PersistAtomically();
            }
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Failed loading cloud connectors config at '{Path}'.", _storePath);
        }
    }

    private void PersistAtomically()
    {
        var persisted = new Dictionary<string, PersistedConnectorConfig>(_configs.Count, StringComparer.OrdinalIgnoreCase);
        foreach (var kvp in _configs)
        {
            var src = kvp.Value;
            persisted[kvp.Key] = new PersistedConnectorConfig
            {
                ConnectorId = src.ConnectorId,
                DisplayName = src.DisplayName,
                Category = src.Category,
                Description = src.Description,
                Enabled = src.Enabled,
                EndpointUrl = src.EndpointUrl,
                TargetScope = src.TargetScope,
                DirectoryId = src.DirectoryId,
                ClientId = src.ClientId,
                AccessToken = string.IsNullOrWhiteSpace(src.AccessToken)
                    ? null
                    : _secretProtector.Protect(src.AccessToken, AccessTokenPurposePrefix + kvp.Key),
                Status = src.Status,
                LastStatusMessage = src.LastStatusMessage,
                LastSyncUtc = src.LastSyncUtc,
                LastSyncedEventsCount = src.LastSyncedEventsCount,
                UpdatedAtUtc = src.UpdatedAtUtc,
                SeenItems = src.SeenItems,
                NextPage = src.NextPage,
                WindowUntil = src.WindowUntil,
                ReadUntil = src.ReadUntil,
                RetryAtUtc = src.RetryAtUtc
            };
        }

        string tmp = $"{_storePath}.{Guid.NewGuid():N}.tmp";
        try
        {
            byte[] bytes = Encoding.UTF8.GetBytes(AotJson.Serialize(persisted, JsonOptions));
            var options = new FileStreamOptions
            {
                Mode = FileMode.CreateNew,
                Access = FileAccess.Write,
                Share = FileShare.None,
                Options = FileOptions.WriteThrough
            };
            if (!OperatingSystem.IsWindows())
            {
                options.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
            }

            using (var fs = new FileStream(tmp, options))
            {
                fs.Write(bytes, 0, bytes.Length);
                fs.Flush(flushToDisk: true);
            }
            File.Move(tmp, _storePath, overwrite: true);
            OutboundHttpSecurity.RestrictUnixFilePermissions(_storePath);
        }
        finally
        {
            if (File.Exists(tmp)) { try { File.Delete(tmp); } catch { } }
        }
    }

    private CloudConnectorDto ToDto(PersistedConnectorConfig cfg) => new()
    {
        ConnectorId = cfg.ConnectorId,
        DisplayName = cfg.DisplayName,
        Category = cfg.Category,
        Description = cfg.Description,
        ConfigSchema = _packs[cfg.ConnectorId].ConfigSchema,
        Enabled = cfg.Enabled,
        EndpointUrl = DisplayEndpoint(cfg.EndpointUrl),
        TargetScope = cfg.TargetScope,
        DirectoryId = cfg.DirectoryId,
        ClientId = cfg.ClientId,
        HasAccessToken = !string.IsNullOrWhiteSpace(cfg.AccessToken),
        AccessTokenMasked = cfg.SignsIn && !string.IsNullOrWhiteSpace(cfg.AccessToken) ? "****" : MaskToken(cfg.AccessToken),   // nothing at all of a secret
        // An address that is no longer accepted needs replacing, whatever the last run said.
        Status = SecretInQueryMessage(cfg.EndpointUrl) == null ? cfg.Status : "Unavailable",
        LastStatusMessage = SecretInQueryMessage(cfg.EndpointUrl) ?? cfg.LastStatusMessage,
        LastSyncUtc = cfg.LastSyncUtc,
        LastSyncedEventsCount = cfg.LastSyncedEventsCount,
        UpdatedAtUtc = cfg.UpdatedAtUtc
    };
}
