// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text.Json;
using Tum.Siem.Agent.Models;
using Tum.Siem.Infrastructure.Endpoint;

namespace Tum.Siem.Agent.Services;

/// <summary>
/// Installs a new version when the server asks for it. The server is not trusted with this: the release must carry the
/// signature made when it was published, be newer than this agent, and match the signed hash. <see cref="AgentUpgrade"/>
/// then does the exchange, in a process of its own because this one is stopped on the way.
/// </summary>
public sealed class AgentUpdate(AgentPlace place, string version, string? runtime, IReadOnlyList<string> keys,
    Func<string, string, long, CancellationToken, Task> download, Func<string, string, Task<(int ExitCode, string Output)>> run)
{
    /// <summary>Public keys (base64, P-256) of the key that signs releases. Empty: this build installs no update.</summary>
    public static readonly IReadOnlyList<string> ReleaseKeys = ["MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE8dNe4jk71RTBMIDF+Q1cNbstb7Jz28IOAqrsvWRZ29SCNp8s7XUeh30Sb5K+zK4dVFcjZ92ZsT2XpnZEQw4Ibg=="];

    private const string WindowsTask = AgentInstallLayout.WindowsTaskName + "Update";
    private const string Manifest = "agent-manifest.json";
    private const long MaxManifestBytes = 64 * 1024;
    private const long MaxProgramBytes = 500L * 1024 * 1024;

    private readonly string _folder = FolderOf(place);
    private bool _busy;
    private bool _launched;

    public static string FolderOf(AgentPlace place) => Path.Combine(place.ConfigDir, "update");

    private string StartedFile => Path.Combine(_folder, "started");
    private string LogFile => Path.Combine(_folder, "log");

    public static AgentUpdate ForThisComputer(SiemServerClient client) => new(AgentPlace.Current, AgentCliSupport.GetAgentVersion(),
        RuntimeOfThisComputer(), ReleaseKeys, client.DownloadUpdateFileAsync, AgentCliSupport.DefaultHost.RunCommandAsync);

    /// <summary>Null when this agent cannot replace itself: started by hand, or not as administrator.</summary>
    private static string? RuntimeOfThisComputer()
    {
        if (ReleaseKeys.Count == 0 || RuntimeInformation.OSArchitecture != Architecture.X64 || !AgentPlace.Current.IsInstalled ||
            !string.Equals(Environment.ProcessPath, AgentPlace.Current.Binary, OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal))
        {
            return null;
        }

        return OperatingSystem.IsWindows() ? AgentCliSupport.DefaultHost.IsWindowsAdministrator() ? "win-x64" : null
            : OperatingSystem.IsLinux() && Environment.UserName == "root" && Directory.Exists("/run/systemd/system") ? "linux-x64" : null;
    }

    /// <summary>Adds what the server has to know about updates.</summary>
    public AgentHeartbeatPayload AddTo(AgentHeartbeatPayload payload)
    {
        (string Rollout, string Version)? started = Started();
        string? error = started is { } s && s.Version != version ? Error() ?? (_launched ? null : "The new version did not start.") : null;
        return payload with { AgentVersion = version, UpdateRuntime = runtime, UpdateRollout = error is null ? null : started!.Value.Rollout, UpdateError = error };
    }

    /// <summary>Call after each heartbeat that the server accepted. Never throws: an update must not stop the agent.</summary>
    public async Task OnHeartbeatAsync(AgentUpdateOffer? offer, CancellationToken cancellationToken)
    {
        _launched = _launched && Error() is null;   // it failed before it stopped this agent
        if (_busy || _launched)
        {
            return;
        }

        _busy = true;
        try
        {
            await CleanUpAsync().ConfigureAwait(false);
            if (offer is { RolloutId.Length: > 0 } && AgentInstallLayout.IsNewer(offer.Version, version) && runtime is not null && Started()?.Rollout != offer.RolloutId)
            {
                await InstallAsync(offer, cancellationToken).ConfigureAwait(false);
            }
        }
        catch (Exception ex)
        {
            // A lost connection or a full disk: the server offers it again, and gives up on this computer after a while.
            await Console.Error.WriteLineAsync($"[TUM-AGENT] The update did not start: {ex.Message}").ConfigureAwait(false);
        }
        finally
        {
            _busy = false;
        }
    }

    private async Task InstallAsync(AgentUpdateOffer offer, CancellationToken cancellationToken)
    {
        if (Directory.Exists(_folder))
        {
            Directory.Delete(_folder, recursive: true);
        }

        Directory.CreateDirectory(_folder);   // inside the settings folder, which only administrators can write to
        string manifest = Path.Combine(_folder, Manifest);
        string program = Path.Combine(_folder, Path.GetFileName(place.Binary));
        await download(Manifest, manifest, MaxManifestBytes, cancellationToken).ConfigureAwait(false);
        await download(Manifest + ".sig", manifest + ".sig", MaxManifestBytes, cancellationToken).ConfigureAwait(false);
        string? refusal = Check(await File.ReadAllBytesAsync(manifest, cancellationToken).ConfigureAwait(false),
            await File.ReadAllBytesAsync(manifest + ".sig", cancellationToken).ConfigureAwait(false), offer.Version, out string sha256);
        if (refusal is null)
        {
            await download(runtime!, program, MaxProgramBytes, cancellationToken).ConfigureAwait(false);
            using FileStream file = File.OpenRead(program);
            if (Convert.ToHexString(await SHA256.HashDataAsync(file, cancellationToken).ConfigureAwait(false)).ToLowerInvariant() != sha256)
            {
                refusal = "The downloaded program is not the one that was signed.";
            }
        }

        await File.WriteAllTextAsync(StartedFile, offer.RolloutId + "\n" + offer.Version, cancellationToken).ConfigureAwait(false);
        if (refusal is null)
        {
            Console.WriteLine($"[TUM-AGENT] Updating to version {offer.Version}.");
            _launched = true;
            refusal = await LaunchAsync(program).ConfigureAwait(false);
        }

        if (refusal is not null)
        {
            _launched = false;
            await File.WriteAllTextAsync(LogFile, "[ERROR] " + refusal, cancellationToken).ConfigureAwait(false);
            await Console.Error.WriteLineAsync($"[TUM-AGENT] Update to {offer.Version} refused: {refusal}").ConfigureAwait(false);
        }
    }

    /// <summary>Why this release must not be installed; null when it may be.</summary>
    private string? Check(byte[] manifest, byte[] signature, string wanted, out string sha256)
    {
        sha256 = string.Empty;
        if (!keys.Any(key =>
        {
            using var ecdsa = ECDsa.Create();
            ecdsa.ImportSubjectPublicKeyInfo(Convert.FromBase64String(key), out _);
            return ecdsa.VerifyData(manifest, signature, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence);
        }))
        {
            return "The release is not signed with the key this agent knows.";
        }

        using JsonDocument json = JsonDocument.Parse(manifest);
        string? offered = json.RootElement.GetProperty("version").GetString();
        if (offered != wanted || !AgentInstallLayout.IsNewer(offered, version))
        {
            return $"The release is version {offered}; this agent has {version} and was asked to install {wanted}.";
        }

        if (!json.RootElement.GetProperty("artifacts").TryGetProperty(runtime!, out JsonElement artifact))
        {
            return $"The release has no agent for {runtime}.";
        }

        sha256 = artifact.GetProperty("sha256").GetString()!.ToLowerInvariant();
        return null;
    }

    /// <summary>Starts "--upgrade" where stopping this agent does not stop it too. Returns the reason when that fails.</summary>
    private async Task<string?> LaunchAsync(string program)
    {
        (int code, string output) result;
        if (OperatingSystem.IsWindows())
        {
            // Also at startup: if the power fails half way, the agent's own task is still disabled.
            string shell = Path.Combine(Environment.SystemDirectory, @"WindowsPowerShell\v1.0\powershell.exe");
            result = await run(shell, "-NoProfile -NonInteractive -Command \"Register-ScheduledTask -Force -ErrorAction Stop -TaskName '" + WindowsTask +
                "' -User 'SYSTEM' -RunLevel Highest -Trigger (New-ScheduledTaskTrigger -AtStartup) -Action (New-ScheduledTaskAction -Execute '" + program +
                "' -Argument '--upgrade') -Settings (New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries) | Out-Null; " +
                "Start-ScheduledTask -ErrorAction Stop -TaskName '" + WindowsTask + "'\"").ConfigureAwait(false);
        }
        else
        {
            File.SetUnixFileMode(program, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
            result = await run("systemd-run", $"--collect --unit=alak-agent-update \"{program}\" --upgrade").ConfigureAwait(false);
        }

        return result.code == 0 ? null : $"The update could not be started: {result.output}";
    }

    /// <summary>After an update that worked, once the server has accepted the new agent. On Windows the files can be busy for a moment; the next heartbeat tries again.</summary>
    private async Task CleanUpAsync()
    {
        string program = Path.Combine(_folder, Path.GetFileName(place.Binary));
        bool failed = Started() is { } started && started.Version != version;
        if (!Directory.Exists(_folder) || (failed && !File.Exists(program)))
        {
            return;
        }

        if (OperatingSystem.IsWindows())
        {
            _ = await run("schtasks", $"/Delete /TN \"{WindowsTask}\" /F").ConfigureAwait(false);
        }

        if (failed)
        {
            File.Delete(program);   // the note and the reason stay, so that it is not tried again
            return;
        }

        Directory.Delete(_folder, recursive: true);
    }

    private (string Rollout, string Version)? Started()
    {
        try
        {
            string[] lines = File.ReadAllLines(StartedFile);
            return lines.Length == 2 ? (lines[0], lines[1]) : null;
        }
        catch (IOException)
        {
            return null;
        }
    }

    private string? Error()
    {
        try
        {
            using var reader = new StreamReader(new FileStream(LogFile, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete));
            return reader.ReadToEnd().Split('\n').FirstOrDefault(l => l.StartsWith("[ERROR] ", StringComparison.Ordinal))?[8..].Trim();
        }
        catch (IOException)
        {
            return null;
        }
    }
}
