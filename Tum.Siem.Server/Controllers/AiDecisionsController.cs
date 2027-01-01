// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Tum.Siem.Domain.Authorization;
using Tum.Siem.Domain.Entities.Detection;
using Tum.Trust.Security.Core.Interfaces.Logging;
using Tum.Trust.Security.Core.Models.Logging;

namespace Tum.Siem.Server.Controllers;

/// <summary>For an auditor: one AI analysis and everything that followed from it, or the guardrail history, read from the caller's tenant's ledger.</summary>
[Authorize(Policy = SiemPermissions.AuditExport)]
[ApiController]
[Route("api/ai/decisions")]
[Produces("application/json")]
public sealed class AiDecisionsController : ControllerBase
{
    private const int MaxHistory = 200;

    // ponytail: every call reads the whole ledger, one at a time per server; an index by analysis id if that gets slow.
    private static readonly SemaphoreSlim Reading = new(1, 1);
    private readonly ITamperProofLogStorage _ledger;

    public AiDecisionsController(ITamperProofLogStorage ledger)
        => _ledger = ledger ?? throw new ArgumentNullException(nameof(ledger));

    /// <summary>The analysis, the rule verdicts, the proposals, the decisions and their outcomes, oldest first.</summary>
    [HttpGet("{analysisId}")]
    [ProducesResponseType(typeof(AiDecisionTrailDto), StatusCodes.Status200OK)]
    [ProducesResponseType(typeof(ProblemDetails), StatusCodes.Status404NotFound)]
    public async Task<IActionResult> Get(string analysisId, CancellationToken cancellationToken)
    {
        string correlation = Guid.TryParse(analysisId, out var id) ? AiDecisionTrailDto.CorrelationPrefix + id.ToString("N") : string.Empty;
        var (intact, entries) = correlation.Length == 0 ? (true, []) : await ReadAsync(e => e.CorrelationId == correlation, cancellationToken);
        if (entries.Count == 0)
        {
            return NotFound(new ProblemDetails
            {
                Title = "Analysis Not Found",
                Detail = intact ? "The ledger has no analysis with this id." : "The ledger has no analysis with this id, and the ledger does not verify.",
                Status = StatusCodes.Status404NotFound
            });
        }

        return Ok(new AiDecisionTrailDto
        {
            AnalysisId = id.ToString("N"),
            ChainIntact = intact,
            Entries = entries.Select(Shown).ToList()
        });
    }

    /// <summary>
    /// The latest 200 verdicts of the tenant's guardrail rules and changes of those rules, newest first. A sender cannot add
    /// to it: ingestion takes the correlation id off incoming events.
    /// </summary>
    [HttpGet("guardrails")]
    [ProducesResponseType(typeof(AiDecisionTrailDto), StatusCodes.Status200OK)]
    public async Task<IActionResult> Guardrails(CancellationToken cancellationToken)
    {
        var (intact, entries) = await ReadAsync(
            e => e.EventName.StartsWith("GUARDRAIL.", StringComparison.Ordinal) && e.CorrelationId?.StartsWith(AiDecisionTrailDto.CorrelationPrefix, StringComparison.Ordinal) == true,
            cancellationToken);
        return Ok(new AiDecisionTrailDto { ChainIntact = intact, Entries = entries.TakeLast(MaxHistory).Reverse().Select(Shown).ToList() });
    }

    private async Task<(bool Intact, IReadOnlyList<TumLogEntry> Entries)> ReadAsync(Func<TumLogEntry, bool> match, CancellationToken cancellationToken)
    {
        await Reading.WaitAsync(cancellationToken);
        try
        {
            return await _ledger.FindSealedEntriesAsync(match, cancellationToken);
        }
        finally
        {
            Reading.Release();
        }
    }

    private static AiDecisionEntryDto Shown(TumLogEntry e) => new()
    {
        LogId = e.LogId,
        TimestampUtc = e.TimestampUtc,
        EventName = e.EventName,
        Actor = e.UserId,
        Detail = e.PayloadSanitized,
        TamperProofHash = e.TamperProofHash,
        PreviousEntryHash = e.PreviousEntryHash
    };
}
