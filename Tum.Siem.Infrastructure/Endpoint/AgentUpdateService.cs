// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System.Text.Json;
using Microsoft.Extensions.Logging;
using Tum.Siem.Application.Ports.Endpoint;
using Tum.Siem.Application.Ports.Persistence;
using Tum.Siem.Domain.Entities.Operations;
using Tum.Siem.Infrastructure.Serialization;
using Tum.Trust.Security.Infrastructure.Logging;

namespace Tum.Siem.Infrastructure.Endpoint;

/// <summary>
/// Updates agents from the console. A few computers get the new agent first; the others follow when those have run it for
/// ten minutes, and the rollout stops by itself when it goes wrong. The server only hands out files: an agent installs
/// nothing that was not signed when the release was built, and never an older version.
/// </summary>
public sealed class AgentUpdateService
{
    public const string ManifestFile = "agent-manifest.json";
    public const string SignatureFile = ManifestFile + ".sig";
    public static readonly TimeSpan HealthyFor = TimeSpan.FromMinutes(10);
    public static readonly TimeSpan GiveUpAfter = TimeSpan.FromMinutes(30);
    private const int FailuresToStop = 3;
    private const int AtTheSameTime = 20;   // each one downloads about 70 MB from this server
    private const string StateKey = "agent_updates";

    internal sealed class State
    {
        public bool Automatic { get; set; }
        public Rollout? Current { get; set; }
        public Dictionary<string, Entry> Agents { get; set; } = new(StringComparer.OrdinalIgnoreCase);
    }

    internal sealed class Rollout
    {
        public string Id { get; set; } = string.Empty;
        public string Version { get; set; } = string.Empty;
        public string StartedBy { get; set; } = string.Empty;
        public DateTimeOffset StartedAtUtc { get; set; }
        public int FirstComputers { get; set; }
        public bool OpenToAll { get; set; }
        public string? StoppedReason { get; set; }
    }

    internal sealed class Entry
    {
        public string? Version { get; set; }
        public DateTimeOffset VersionSinceUtc { get; set; }
        public string? Runtime { get; set; }
        public string? RolloutId { get; set; }
        public DateTimeOffset OfferedAtUtc { get; set; }
        public string? Error { get; set; }
    }

    private readonly string _releaseDirectory;
    private readonly string _stateFile;
    private readonly IAgentFleetService _fleet;
    private readonly ILogger<AgentUpdateService> _logger;
    private readonly TimeProvider _time;
    private readonly IControlPlaneStore? _store;
    private readonly Lazy<AgentReleaseManifest?> _release;
    private readonly object _lock = new();
    private State? _state;

    public AgentUpdateService(string releaseDirectory, string storageDirectory, IAgentFleetService fleet,
        ILogger<AgentUpdateService> logger, TimeProvider? time = null, IControlPlaneStore? store = null)
    {
        _releaseDirectory = releaseDirectory;
        _stateFile = Path.Combine(storageDirectory, "agent_updates.json");
        _fleet = fleet;
        _logger = logger;
        _time = time ?? TimeProvider.System;
        _store = store;
        _release = new Lazy<AgentReleaseManifest?>(ReadRelease);
    }

    private AgentReleaseManifest? ReadRelease()
    {
        string manifest = Path.Combine(_releaseDirectory, ManifestFile);
        if (!File.Exists(manifest) || !File.Exists(Path.Combine(_releaseDirectory, SignatureFile)))
        {
            return null;
        }

        AgentReleaseManifest? release = AgentReleaseManifest.Parse(File.ReadAllText(manifest), out string? error);
        if (release == null)
        {
            _logger.LogWarning("The agent release of this server cannot be used ({Reason}).", error);
        }

        return release;
    }

    /// <summary>A file of the release for an agent: the manifest, its signature, or the program for a runtime. Null when there is none.</summary>
    public string? FindFile(string name)
    {
        string? file = name is ManifestFile or SignatureFile ? name
            : _release.Value?.Artifacts.TryGetValue(name, out AgentReleaseArtifact? artifact) == true ? Path.GetFileName(new Uri(artifact.Url).AbsolutePath)
            : null;
        string path = Path.Combine(_releaseDirectory, file ?? "none");
        return _release.Value != null && file != null && File.Exists(path) ? path : null;
    }

    /// <summary>Notes what an agent reported and says whether it should update now.</summary>
    public AgentUpdateOffer? OnHeartbeat(AgentSummaryDto agent, AgentHeartbeatRequest heartbeat)
    {
        ArgumentNullException.ThrowIfNull(agent);
        ArgumentNullException.ThrowIfNull(heartbeat);
        string? version = Clean(heartbeat.AgentVersion, 64);
        if (version == null)
        {
            return null;   // 2.x, or a request that only carries events
        }

        lock (_lock)
        {
            State state = Load();
            DateTimeOffset now = _time.GetUtcNow();
            bool changed = false;
            if (!state.Agents.TryGetValue(agent.AgentId, out Entry? entry))
            {
                state.Agents[agent.AgentId] = entry = new Entry { Version = version, VersionSinceUtc = now };
                changed = true;
            }

            if (entry.Version != version)
            {
                entry.Version = version;
                entry.VersionSinceUtc = now;
                changed = true;
            }

            string? runtime = AgentReleaseManifest.SupportedRids.FirstOrDefault(r => r == heartbeat.UpdateRuntime);
            if (entry.Runtime != runtime)
            {
                entry.Runtime = runtime;
                changed = true;
            }

            if (entry.Error == null && heartbeat.UpdateError != null && heartbeat.UpdateRollout != null && heartbeat.UpdateRollout == entry.RolloutId)
            {
                entry.Error = Clean(heartbeat.UpdateError, 300) ?? "unknown error";
                changed = true;
            }

            AgentUpdateOffer? offer = Decide(state, entry, now, ref changed);
            if (changed)
            {
                Save(state);
            }

            return offer;
        }
    }

    private AgentUpdateOffer? Decide(State state, Entry entry, DateTimeOffset now, ref bool changed)
    {
        if (_release.Value is not { } release)
        {
            return null;
        }

        if (state.Automatic && state.Current?.Version != release.Version && CanUpdate(entry, release))
        {
            Begin(state, release, "automatic", now);
            changed = true;
        }

        if (state.Current is not { StoppedReason: null } rollout || rollout.Version != release.Version)
        {
            return null;
        }

        changed |= Judge(state, rollout, now);
        if (rollout.StoppedReason != null || !CanUpdate(entry, release) || (entry.RolloutId == rollout.Id && entry.Error != null))
        {
            return null;
        }

        if (entry.RolloutId != rollout.Id)
        {
            List<Entry> offered = [.. state.Agents.Values.Where(e => e.RolloutId == rollout.Id)];
            if ((!rollout.OpenToAll && offered.Count >= rollout.FirstComputers) ||
                offered.Count(e => e.Error == null && AgentInstallLayout.IsNewer(rollout.Version, e.Version)) >= AtTheSameTime)
            {
                return null;
            }

            entry.RolloutId = rollout.Id;
            entry.OfferedAtUtc = now;
            entry.Error = null;
            changed = true;
        }

        return new AgentUpdateOffer(rollout.Id, rollout.Version);
    }

    /// <summary>Opens the rollout to all computers, or stops it. True when it changed something.</summary>
    private bool Judge(State state, Rollout rollout, DateTimeOffset now)
    {
        var offered = state.Agents.Where(a => a.Value.RolloutId == rollout.Id).ToList();
        bool changed = false;
        foreach ((string id, Entry entry) in offered.Where(a => a.Value.Error == null && now - a.Value.OfferedAtUtc > GiveUpAfter).ToList())
        {
            if (_fleet.GetEnrolledAgent(id) == null)
            {
                state.Agents.Remove(id);   // deleted in the console meanwhile
                offered.RemoveAll(a => a.Key == id);
                changed = true;
                continue;
            }

            if (AgentInstallLayout.IsNewer(rollout.Version, entry.Version))
            {
                entry.Error = "The new version did not report within 30 minutes.";
                changed = true;
            }
            else if (!rollout.OpenToAll && !IsActive(id))
            {
                entry.Error = "The computer went silent after the update.";
                changed = true;
            }
        }

        var failed = offered.Where(a => a.Value.Error != null).ToList();
        if (failed.Count >= (rollout.OpenToAll ? Math.Max(FailuresToStop, offered.Count / 10) : 1))
        {
            (string id, Entry entry) = failed[0];
            rollout.StoppedReason = $"{_fleet.GetEnrolledAgent(id)?.Hostname ?? id}: {entry.Error}";
            _logger.LogWarning("The update of the agents to {Version} stopped after {Count} failure(s). {Reason}", rollout.Version, failed.Count, LogText.Sanitize(rollout.StoppedReason));
            changed = true;
        }
        else if (!rollout.OpenToAll && offered.Count >= rollout.FirstComputers && offered.All(a =>
            !AgentInstallLayout.IsNewer(rollout.Version, a.Value.Version) && now - a.Value.VersionSinceUtc >= HealthyFor && IsActive(a.Key)))
        {
            rollout.OpenToAll = true;
            _logger.LogInformation("The first {Count} computer(s) run agent {Version}; the others follow.", offered.Count, rollout.Version);
            changed = true;
        }

        return changed;
    }

    private bool IsActive(string agentId) => _fleet.GetEnrolledAgent(agentId)?.Status == AgentStatusValues.Active;

    private static bool CanUpdate(Entry entry, AgentReleaseManifest release) =>
        entry.Runtime != null && release.Artifacts.ContainsKey(entry.Runtime) && AgentInstallLayout.IsNewer(release.Version, entry.Version);

    private void Begin(State state, AgentReleaseManifest release, string actor, DateTimeOffset now)
    {
        int waiting = state.Agents.Values.Count(e => CanUpdate(e, release));
        state.Current = new Rollout
        {
            Id = Guid.NewGuid().ToString("N"),
            Version = release.Version,
            StartedBy = actor,
            StartedAtUtc = now,
            FirstComputers = Math.Clamp((waiting + 9) / 10, 1, 5)
        };
        _logger.LogInformation("Update of {Count} agent(s) to {Version} started by {Actor}.", waiting, release.Version, LogText.Sanitize(actor));
    }

    /// <summary>Starts, or after a stop starts again.</summary>
    /// <exception cref="InvalidOperationException">There is nothing to update.</exception>
    public void Start(string actor)
    {
        lock (_lock)
        {
            State state = Load();
            RemoveDeleted(state);
            if (_release.Value is not { } release || !state.Agents.Values.Any(e => CanUpdate(e, release)))
            {
                throw new InvalidOperationException("No agent can be updated from here.");
            }

            if (state.Current is { StoppedReason: null } running && running.Version == release.Version)
            {
                throw new InvalidOperationException("The update is already running.");
            }

            Begin(state, release, actor, _time.GetUtcNow());
            Save(state);
        }
    }

    public void Stop(string actor)
    {
        lock (_lock)
        {
            State state = Load();
            if (state.Current is { StoppedReason: null } rollout)
            {
                rollout.StoppedReason = $"Stopped by {actor}.";
                Save(state);
            }
        }
    }

    public void SetAutomatic(bool on)
    {
        lock (_lock)
        {
            State state = Load();
            state.Automatic = on;
            Save(state);
        }
    }

    public AgentUpdateStatus GetStatus()
    {
        AgentReleaseManifest? release = _release.Value;
        IReadOnlyList<AgentSummaryDto> fleet = _fleet.GetFleetSummary().Agents;   // only what the caller may see
        lock (_lock)
        {
            State state = Load();
            Rollout? rollout = state.Current?.Version == release?.Version ? state.Current : null;
            var agents = fleet.Where(a => a.Status != AgentStatusValues.Pending).Select(a =>
            {
                Entry? e = state.Agents.GetValueOrDefault(a.AgentId);
                bool offered = rollout != null && e?.RolloutId == rollout.Id;
                string status = release == null || (e != null && !AgentInstallLayout.IsNewer(release.Version, e.Version)) ? AgentUpdateStates.Current
                    : e == null || !CanUpdate(e, release) ? AgentUpdateStates.ByHand
                    : offered && e.Error != null ? AgentUpdateStates.Failed
                    : offered && rollout!.StoppedReason == null ? AgentUpdateStates.Updating
                    : AgentUpdateStates.Outdated;
                return new AgentUpdateItem(a.AgentId, a.Hostname, e?.Version, status, offered ? e!.Error : null);
            }).ToList();
            return new AgentUpdateStatus(release?.Version, state.Automatic,
                rollout == null ? null : new(rollout.Version, rollout.StartedBy, rollout.StartedAtUtc, rollout.FirstComputers, rollout.OpenToAll, rollout.StoppedReason),
                agents, LinuxCommand(release?.ForOs("linux")), WindowsCommand(release?.ForOs("windows")));
        }
    }

    // URL and hash were checked by AgentReleaseManifest.Parse: nothing in them can end the quotes.
    private static string? LinuxCommand(AgentReleaseArtifact? a) => a == null ? null :
        $"curl -fsSL --proto '=https' --tlsv1.2 '{a.Url}' -o alak-agent && echo '{a.Sha256}  alak-agent' | sha256sum -c - && chmod +x alak-agent && sudo ./alak-agent --upgrade";

    private static string? WindowsCommand(AgentReleaseArtifact? a) => a == null ? null :
        "[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12; $ProgressPreference = 'SilentlyContinue'; $f = \"$env:TEMP\\alak-agent.exe\"; " +
        $"Invoke-WebRequest -UseBasicParsing '{a.Url}' -OutFile $f; if ((Get-FileHash $f).Hash -ne '{a.Sha256}') {{ throw 'The download is damaged.' }}; & $f --upgrade";

    private void RemoveDeleted(State state)
    {
        foreach (string id in state.Agents.Keys.Where(id => _fleet.GetEnrolledAgent(id) == null).ToList())
        {
            state.Agents.Remove(id);
        }
    }

    private static string? Clean(string? text, int length)
    {
        string clean = LogText.Sanitize(text ?? string.Empty).Trim();
        return clean.Length == 0 ? null : clean.Length > length ? clean[..length] : clean;
    }

    /// <summary>ponytail: read once, so one server at a time, as in <see cref="AgentFleetService"/>.</summary>
    private State Load()
    {
        if (_state != null)
        {
            return _state;
        }

        try
        {
            string? json = _store != null ? _store.LoadSettingJson(StateKey)?.SettingValueJson : File.Exists(_stateFile) ? File.ReadAllText(_stateFile) : null;
            _state = json == null ? null : JsonSerializer.Deserialize(json, SiemInfrastructureJsonContext.Default.AgentUpdateState);
        }
        catch (JsonException ex)
        {
            _logger.LogWarning(ex, "The state of the agent updates could not be read; it starts anew.");
            _state = null;
        }

        return _state ??= new State();
    }

    private void Save(State state)
    {
        string json = JsonSerializer.Serialize(state, SiemInfrastructureJsonContext.Default.AgentUpdateState);
        if (_store != null)
        {
            _store.UpsertSettingJson(StateKey, json, null, _time.GetUtcNow());
            return;
        }

        string temp = _stateFile + ".tmp";
        File.WriteAllText(temp, json);
        File.Move(temp, _stateFile, overwrite: true);
    }
}
