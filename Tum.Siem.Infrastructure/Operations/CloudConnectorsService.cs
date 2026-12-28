// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Tum.Trust.Security.Core.Interfaces.Logging;
using Tum.Trust.Security.Core.Models.Logging;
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

    /// <summary>Client for services without a host allowlist (every tenant's): it never applies the platform's.</summary>
    public const string RestrictedHttpClientName = "CloudConnectorsRestricted";

    internal const int MaxResponseBytes = 8 * 1024 * 1024;
    private const int MaxItemCharacters = 256 * 1024;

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
        public string? AccessToken { get; set; }
        public string Status { get; set; } = "NotConfigured";
        public string? LastStatusMessage { get; set; }
        public DateTimeOffset? LastSyncUtc { get; set; }
        public int LastSyncedEventsCount { get; set; }
        public DateTimeOffset? UpdatedAtUtc { get; set; }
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
    private readonly object _lock = new();
    private readonly Dictionary<string, PersistedConnectorConfig> _configs = new(StringComparer.OrdinalIgnoreCase);

    public CloudConnectorsService(
        IHttpClientFactory httpClientFactory,
        ITamperProofLogStorage wormStorage,
        IOptions<SiemServerOptions> options,
        ILogger<CloudConnectorsService> logger,
        ITumPiiSanitizer? piiSanitizer = null,
        TimeProvider? timeProvider = null,
        SecretProtector? secretProtector = null,
        IEnumerable<IConnectorPack>? packs = null)
        : this(options, wormStorage, logger, piiSanitizer, timeProvider, secretProtector, packs)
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
        IEnumerable<IConnectorPack>? packs = null)
        : this(options, wormStorage, logger, piiSanitizer, timeProvider, secretProtector, packs)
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
        IEnumerable<IConnectorPack>? packs)
    {
        _packs = IndexPacks(packs ?? BuiltInConnectorPack.All);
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

            cfg.Enabled = request.Enabled;
            cfg.EndpointUrl = endpoint;
            cfg.TargetScope = (request.TargetScope ?? string.Empty).Trim();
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

    public Task<CloudConnectorSyncResult> SyncConnectorAsync(string connectorId, CancellationToken cancellationToken = default)
        => ExecuteProbeOrSyncAsync(connectorId, ingestEvents: true, cancellationToken);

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
                // A token saved for an earlier version of the pack is not sent once the pack no longer takes one.
                AccessToken = pack.ConfigSchema.Properties.ContainsKey(ConnectorConfigSchema.AccessToken) ? src.AccessToken : null,
                Enabled = src.Enabled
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
        try
        {
            // The saved settings (or the defaults, when none are saved) must satisfy the pack, as they must when it is enabled.
            var saved = new UpdateCloudConnectorRequest { Enabled = true, EndpointUrl = snapshot.EndpointUrl, TargetScope = snapshot.TargetScope };
            ValidateAgainstSchema(pack.ConfigSchema, saved, snapshot.EndpointUrl, hasStoredToken: !string.IsNullOrWhiteSpace(snapshot.AccessToken));
            probeUrl = pack.BuildRequestUrl(snapshot.EndpointUrl, snapshot.TargetScope);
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
        try
        {
            HttpClient client = _directHttpClient ?? _httpClientFactory!.CreateClient(_allowedHosts.Count > 0 ? HttpClientName : RestrictedHttpClientName);
            using var req = new HttpRequestMessage(HttpMethod.Get, probeUrl);
            req.Headers.UserAgent.ParseAdd("TUM-OpenSIEM/2.0");
            req.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
            if (!string.IsNullOrWhiteSpace(snapshot.AccessToken))
            {
                req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", snapshot.AccessToken);
            }

            using var resp = await client.SendAsync(req, cancellationToken).ConfigureAwait(false);
            string body = await resp.Content.ReadAsStringAsync(cancellationToken).ConfigureAwait(false);
            sw.Stop();

            int code = (int)resp.StatusCode;
            if (!resp.IsSuccessStatusCode)
            {
                string errMsg = $"Upstream {snapshot.DisplayName} endpoint returned HTTP {code}.";
                UpdateConnectorStatus(snapshot.ConnectorId, "Unavailable", errMsg, null, 0);
                return new CloudConnectorSyncResult
                {
                    Success = false,
                    ConnectorId = snapshot.ConnectorId,
                    SourceFailed = true,
                    StatusCode = code,
                    LatencyMs = sw.ElapsedMilliseconds,
                    Message = errMsg,
                    CheckedAtUtc = _timeProvider.GetUtcNow()
                };
            }

            var samples = ExtractSummarySamples(pack, body);
            int ingested = 0;

            if (ingestEvents)
            {
                foreach (string sample in samples.Take(50))
                {
                    string safeText = _piiSanitizer != null ? _piiSanitizer.SanitizeText(sample).SanitizedText : sample;
                    await _wormStorage.AppendEntryAsync(new TumLogEntry
                    {
                        ApplicationName = $"connector:{snapshot.ConnectorId}",
                        Environment = "Production",
                        EventName = $"CLOUD.{snapshot.ConnectorId.ToUpperInvariant().Replace('-', '_')}.EVENT",
                        Category = LogCategory.AuditTrail,
                        Severity = "Information",
                        ClientIp = "127.0.0.1",
                        TimestampUtc = _timeProvider.GetUtcNow(),
                        StandardAction = "CLOUD.CONNECTOR.SYNC",
                        PayloadSanitized = safeText
                    }, cancellationToken).ConfigureAwait(false);
                    ingested++;
                }
            }

            string okMsg = ingestEvents
                ? $"Synced {ingested} authentic record(s) from {snapshot.DisplayName} ({sw.ElapsedMilliseconds} ms)."
                : $"Verified connectivity to {snapshot.DisplayName} (HTTP {code}, {samples.Count} sample item(s)).";

            UpdateConnectorStatus(snapshot.ConnectorId, "Connected", okMsg, ingestEvents ? _timeProvider.GetUtcNow() : null, ingested);

            return new CloudConnectorSyncResult
            {
                Success = true,
                ConnectorId = snapshot.ConnectorId,
                StatusCode = code,
                EventsIngested = ingested,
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
            string errMsg = $"Connector probe failed closed: {reason}";
            UpdateConnectorStatus(snapshot.ConnectorId, "Unavailable", errMsg, null, 0);
            return new CloudConnectorSyncResult
            {
                Success = false,
                ConnectorId = snapshot.ConnectorId,
                StatusCode = 503,
                LatencyMs = sw.ElapsedMilliseconds,
                Message = errMsg,
                CheckedAtUtc = _timeProvider.GetUtcNow()
            };
        }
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
                .FirstOrDefault(k => k is not (ConnectorConfigSchema.EndpointUrl or ConnectorConfigSchema.TargetScope or ConnectorConfigSchema.AccessToken));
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
        foreach (var (name, value) in new[] { (ConnectorConfigSchema.EndpointUrl, endpoint), (ConnectorConfigSchema.TargetScope, scope), (ConnectorConfigSchema.AccessToken, token) })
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
    }

    /// <summary>The access token was given for the configured endpoint, so a pack cannot direct it elsewhere.</summary>
    private static void EnsureSameOrigin(string endpointUrl, string requestUrl)
    {
        if (Uri.Compare(new Uri(endpointUrl), new Uri(requestUrl), UriComponents.SchemeAndServer, UriFormat.Unescaped, StringComparison.OrdinalIgnoreCase) != 0)
        {
            throw new OidcFederationValidationException("The connector pack built a request URL outside the configured endpoint's host.");
        }
    }

    internal List<string> ExtractSummarySamples(IConnectorPack pack, string body)
    {
        var items = new List<string>();
        if (string.IsNullOrWhiteSpace(body)) return items;

        try
        {
            using var doc = JsonDocument.Parse(body);
            JsonElement root = doc.RootElement;
            JsonElement list = root;
            if (root.ValueKind == JsonValueKind.Object && root.TryGetProperty(pack.ItemsProperty, out var inner))
            {
                list = inner;
            }

            if (list.ValueKind == JsonValueKind.Array)
            {
                foreach (var el in list.EnumerateArray().Take(50))
                {
                    items.Add(SanitizeAndTruncate(Summarize(pack, el) ?? el.GetRawText(), 300));
                }
            }
            else if (root.ValueKind == JsonValueKind.Object)
            {
                items.Add(SanitizeAndTruncate(Summarize(pack, root) ?? root.GetRawText(), 300));
            }
        }
        catch (JsonException)
        {
            items.Add(SanitizeAndTruncate(body, 240));
        }

        return items;
    }

    private static string? Summarize(IConnectorPack pack, JsonElement item)
    {
        try
        {
            return pack.Summarize(item);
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
                AccessToken = string.IsNullOrWhiteSpace(src.AccessToken)
                    ? null
                    : _secretProtector.Protect(src.AccessToken, AccessTokenPurposePrefix + kvp.Key),
                Status = src.Status,
                LastStatusMessage = src.LastStatusMessage,
                LastSyncUtc = src.LastSyncUtc,
                LastSyncedEventsCount = src.LastSyncedEventsCount,
                UpdatedAtUtc = src.UpdatedAtUtc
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
        HasAccessToken = !string.IsNullOrWhiteSpace(cfg.AccessToken),
        AccessTokenMasked = MaskToken(cfg.AccessToken),
        // An address that is no longer accepted needs replacing, whatever the last run said.
        Status = SecretInQueryMessage(cfg.EndpointUrl) == null ? cfg.Status : "Unavailable",
        LastStatusMessage = SecretInQueryMessage(cfg.EndpointUrl) ?? cfg.LastStatusMessage,
        LastSyncUtc = cfg.LastSyncUtc,
        LastSyncedEventsCount = cfg.LastSyncedEventsCount,
        UpdatedAtUtc = cfg.UpdatedAtUtc
    };
}
