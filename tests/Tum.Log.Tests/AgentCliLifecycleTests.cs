// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.IO;
using System.Threading.Tasks;
using Tum.Siem.Agent.Services;
using Xunit;
using AgentProgram = Tum.Siem.Agent.Program;

namespace Tum.Log.Tests;

public sealed class AgentCliLifecycleTests
{
    [Fact]
    public void FormatInteractiveBanner_StatesNoChangesMade_AndListsNextSteps()
    {
        string banner = AgentCliSupport.FormatInteractiveBanner("2.1.1");

        Assert.Contains("TUM-OpenSIEM Endpoint Agent v2.1.1", banner, StringComparison.Ordinal);
        Assert.Contains("Nothing was installed or modified on your computer.", banner, StringComparison.Ordinal);
        Assert.Contains("--status", banner, StringComparison.Ordinal);
        Assert.Contains("--posture-once", banner, StringComparison.Ordinal);
        Assert.Contains("--uninstall", banner, StringComparison.Ordinal);
        Assert.Contains("--help", banner, StringComparison.Ordinal);
        Assert.Contains(".msi", banner, StringComparison.Ordinal);
    }

    [Fact]
    public void RunInteractiveNoArgBanner_PrintsBannerAndWaitsForEnter()
    {
        using var sw = new StringWriter();
        bool readLineCalled = false;

        int exitCode = AgentCliSupport.RunInteractiveNoArgBanner(sw, () =>
        {
            readLineCalled = true;
            return string.Empty;
        });

        Assert.Equal(0, exitCode);
        Assert.True(readLineCalled);
        string output = sw.ToString();
        Assert.Contains("Nothing was installed or modified on your computer.", output, StringComparison.Ordinal);
        Assert.Contains("Press Enter to exit...", output, StringComparison.Ordinal);
    }

    [Fact]
    public void FormatStatusReport_FormatsInstalledAndUninstalledStatesCleanly()
    {
        var uninstalled = new AgentCliSupport.AgentStatusSnapshot(
            "2.1.1",
            "Windows (X64)",
            Array.Empty<int>(),
            "Scheduled Task",
            "Not registered",
            Array.Empty<string>(),
            @"C:\ProgramData\TumSiemAgent",
            false,
            @"C:\ProgramData\TumSiemAgent\appsettings.json",
            false);

        string text = AgentCliSupport.FormatStatusReport(uninstalled);
        Assert.Contains("TUM-OpenSIEM Endpoint Agent v2.1.1", text, StringComparison.Ordinal);
        Assert.Contains("Process State  : Not running", text, StringComparison.Ordinal);
        Assert.Contains("Scheduled Task : Not registered", text, StringComparison.Ordinal);
        Assert.Contains("Install Path   : Not installed", text, StringComparison.Ordinal);
        Assert.Contains("appsettings.json (not found)", text, StringComparison.Ordinal);

        var installed = new AgentCliSupport.AgentStatusSnapshot(
            "2.1.1",
            "Windows (X64)",
            new[] { 4242 },
            "Scheduled Task",
            "Registered (Ready)",
            new[] { AgentCliSupport.WindowsProgramFilesMsiDir },
            @"C:\ProgramData\TumSiemAgent",
            true,
            @"C:\ProgramData\TumSiemAgent\appsettings.json",
            true);

        string installedText = AgentCliSupport.FormatStatusReport(installed);
        Assert.Contains("Process State  : Running (PID 4242)", installedText, StringComparison.Ordinal);
        Assert.Contains("Scheduled Task : Registered (Ready)", installedText, StringComparison.Ordinal);
        Assert.Contains(AgentCliSupport.WindowsProgramFilesMsiDir, installedText, StringComparison.Ordinal);
        Assert.Contains("appsettings.json (exists)", installedText, StringComparison.Ordinal);
    }

    [Fact]
    public async Task ProgramMain_HandlesHelpStatusAndUnknownFlagsFailClosed()
    {
        Assert.Equal(0, await AgentProgram.Main(["--help"]));
        Assert.Equal(0, await AgentProgram.Main(["-h"]));
        Assert.Equal(0, await AgentProgram.Main(["--status"]));
        Assert.Equal(2, await AgentProgram.Main(["--unknown-flag-xyz"]));
        Assert.Equal(2, await AgentProgram.Main(["--status", "--unknown-flag-xyz"]));
        Assert.Equal(2, await AgentProgram.Main(["--uninstall", "--unknown-flag-xyz"]));
    }
}
