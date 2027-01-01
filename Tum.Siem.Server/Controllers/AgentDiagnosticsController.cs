// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Tum.Siem.Application.Ports.Endpoint;
using Tum.Siem.Domain.Authorization;
using Tum.Siem.Domain.Entities.Endpoint;
using Tum.Siem.Domain.Entities.Operations;

namespace Tum.Siem.Server.Controllers;

/// <summary>Experimental read-only checks on agents: operators ask (agents:manage), agents fetch with their token.</summary>
[ApiController]
[Route("api/agents")]
[Produces("application/json")]
public sealed class AgentDiagnosticsController : ControllerBase
{
    private const int MaxAnswerBytes = 256 * 1024;

    private readonly IRemoteDiagnosticsService _diagnostics;
    private readonly IAgentFleetService _fleet;

    public AgentDiagnosticsController(IRemoteDiagnosticsService diagnostics, IAgentFleetService fleet)
    {
        _diagnostics = diagnostics ?? throw new ArgumentNullException(nameof(diagnostics));
        _fleet = fleet ?? throw new ArgumentNullException(nameof(fleet));
    }

    private string Actor => HttpContext?.User?.Identity?.Name ?? string.Empty;

    [Authorize(Policy = SiemPermissions.AgentsRead)]
    [HttpGet("diagnostics")]
    [ProducesResponseType(typeof(DiagnosticsStatusDto), StatusCodes.Status200OK)]
    public IActionResult GetStatus() => Ok(_diagnostics.GetStatus());

    /// <summary>Asks one agent to run the four checks. It fetches the request after its next heartbeat, within 5 minutes or not at all.</summary>
    [Authorize(Policy = SiemPermissions.AgentsManage)]
    [HttpPost("{agentId}/diagnostics")]
    [ProducesResponseType(typeof(DiagnosticsRequestDto), StatusCodes.Status202Accepted)]
    [ProducesResponseType(typeof(ProblemDetails), StatusCodes.Status404NotFound)]
    [ProducesResponseType(typeof(ProblemDetails), StatusCodes.Status409Conflict)]
    public async Task<IActionResult> RequestChecks(string agentId, CancellationToken cancellationToken)
    {
        try
        {
            return Accepted(await _diagnostics.RequestAsync(agentId, Actor, cancellationToken));
        }
        catch (KeyNotFoundException ex)
        {
            return NotFound(Problem("Agent Not Found", ex.Message, StatusCodes.Status404NotFound));
        }
        catch (InvalidOperationException ex)
        {
            return Refused(ex);
        }
    }

    /// <summary>Stops all checks for the caller's tenant; for every tenant when a platform operator asks.</summary>
    [Authorize(Policy = SiemPermissions.AgentsManage)]
    [HttpPost("diagnostics/pause")]
    [ProducesResponseType(typeof(DiagnosticsStatusDto), StatusCodes.Status200OK)]
    [ProducesResponseType(typeof(ProblemDetails), StatusCodes.Status409Conflict)]
    public Task<IActionResult> Pause(CancellationToken cancellationToken) => Change(() => _diagnostics.PauseAsync(Actor, cancellationToken));

    [Authorize(Policy = SiemPermissions.AgentsManage)]
    [HttpPost("diagnostics/resume")]
    [ProducesResponseType(typeof(DiagnosticsStatusDto), StatusCodes.Status200OK)]
    [ProducesResponseType(typeof(ProblemDetails), StatusCodes.Status409Conflict)]
    public Task<IActionResult> Resume(CancellationToken cancellationToken) => Change(() => _diagnostics.ResumeAsync(Actor, cancellationToken));

    /// <summary>For agents: the signed request waiting for this one, or 204.</summary>
    [AllowAnonymous]
    [HttpPost("{agentId}/diagnostics/next")]
    [ProducesResponseType(typeof(SignedDiagnosticsCommand), StatusCodes.Status200OK)]
    [ProducesResponseType(StatusCodes.Status204NoContent)]
    [ProducesResponseType(StatusCodes.Status401Unauthorized)]
    public IActionResult Next(string agentId, [FromHeader(Name = AgentsController.AgentTokenHeaderName)] string? agentToken = null)
        => Authenticate(agentId, agentToken) is not { } agent ? AgentDenied()
            : _diagnostics.TakeNext(agent) is { } command ? Ok(command)
            : NoContent();

    /// <summary>For agents: what the checks found, or why the request was refused.</summary>
    [AllowAnonymous]
    [HttpPost("{agentId}/diagnostics/{requestId}/result")]
    [RequestSizeLimit(MaxAnswerBytes)]
    [ProducesResponseType(StatusCodes.Status204NoContent)]
    [ProducesResponseType(typeof(ProblemDetails), StatusCodes.Status400BadRequest)]
    [ProducesResponseType(StatusCodes.Status401Unauthorized)]
    [ProducesResponseType(StatusCodes.Status404NotFound)]
    public async Task<IActionResult> Result(
        string agentId,
        string requestId,
        [FromBody] DiagnosticsResultRequest? result,
        [FromHeader(Name = AgentsController.AgentTokenHeaderName)] string? agentToken = null,
        CancellationToken cancellationToken = default)
    {
        if (Authenticate(agentId, agentToken) is not { } agent)
        {
            return AgentDenied();
        }

        try
        {
            return await _diagnostics.CompleteAsync(agent, requestId, result ?? new DiagnosticsResultRequest(), cancellationToken) ? NoContent() : NotFound();
        }
        catch (ArgumentException ex)
        {
            return BadRequest(Problem("Invalid Diagnostics Result", ex.Message, StatusCodes.Status400BadRequest));
        }
    }

    private AgentSummaryDto? Authenticate(string agentId, string? token) => _fleet.RecordHeartbeat(agentId, token, new AgentHeartbeatRequest());

    private UnauthorizedObjectResult AgentDenied()
        => Unauthorized(Problem("Agent Authentication Failed", "Invalid agent identifier or X-Agent-Token.", StatusCodes.Status401Unauthorized));

    private async Task<IActionResult> Change(Func<Task> change)
    {
        try
        {
            await change();
            return Ok(_diagnostics.GetStatus());
        }
        catch (InvalidOperationException ex)
        {
            return Refused(ex);
        }
    }

    private ConflictObjectResult Refused(InvalidOperationException ex) => Conflict(Problem("Remote Diagnostics Unavailable", ex.Message, StatusCodes.Status409Conflict));

    private static ProblemDetails Problem(string title, string detail, int status) => new() { Title = title, Detail = detail, Status = status };
}
