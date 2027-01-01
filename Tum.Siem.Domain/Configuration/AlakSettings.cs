// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

namespace Tum.Siem.Domain.Configuration;

/// <summary>
/// Reads a setting named ALAK_...; up to 2.x its name began with TUM_, which still works when the new name is missing or
/// empty (Compose passes an unset variable as an empty one).
/// </summary>
#if TUM_AGENT
internal   // the endpoint agent compiles this file in; it does not reference this project
#else
public
#endif
static class AlakSettings
{
    private const string Prefix = "ALAK_";
    private const string OldPrefix = "TUM_";

    /// <param name="read">Gives the value of a name, or null: environment variables or the configuration.</param>
    /// <param name="name">The new name, with ALAK_.</param>
    public static string? Read(Func<string, string?> read, string name)
    {
        ArgumentNullException.ThrowIfNull(read);
        ArgumentNullException.ThrowIfNull(name);
        string? value = read(name);
        return string.IsNullOrWhiteSpace(value) && name.StartsWith(Prefix, StringComparison.Ordinal)
            ? read(OldPrefix + name[Prefix.Length..]) ?? value
            : value;
    }

    public static string? Env(string name) => Read(Environment.GetEnvironmentVariable, name);
}
