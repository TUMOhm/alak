// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Tum.Siem.Application.Ports.Identity;
using Tum.Siem.Application.Ports.Operations;
using Tum.Siem.Domain.Authorization;
using Tum.Siem.Domain.Entities.Identity;
using Tum.Siem.Domain.Entities.Operations;

namespace Tum.Siem.Server.Controllers;

/// <summary>
/// SOAR playbooks (alerts:manage to define), runs (alerts:read or incidents:write to view) and approvals (incidents:write + justification).
/// </summary>
[ApiController]
[Route("api/soar")]
[Produces("application/json")]
public sealed class SoarController : ControllerBase
{
    private readonly ISoarPlaybookService _soar;
    private readonly IAuthorizationService _authorization;
    private readonly ITenantContext? _tenants;

    public SoarController(ISoarPlaybookService soar, IAuthorizationService authorization, ITenantContext? tenants = null)
    {
        _soar = soar ?? throw new ArgumentNullException(nameof(soar));
        _authorization = authorization ?? throw new ArgumentNullException(nameof(authorization));
        _tenants = tenants;
    }

    private string Actor => HttpContext?.User?.Identity?.Name ?? string.Empty;

    /// <summary>Playbooks act on the alerts of every tenant, so a tenant's own administrator may not change them.</summary>
    private ObjectResult? PlatformOnly()
        => (_tenants?.TenantId ?? TenantIds.Default) == TenantIds.Default
            ? null
            : StatusCode(StatusCodes.Status403Forbidden, new ProblemDetails
            {
                Title = "Platform Administrator Required",
                Detail = "Playbooks are shared across tenants on this node and can only be changed by platform administrators.",
                Status = StatusCodes.Status403Forbidden
            });

    [Authorize(Policy = SiemPermissions.AlertsRead)]
    [HttpGet("playbooks")]
    [ProducesResponseType(typeof(IReadOnlyList<SoarPlaybookDto>), StatusCodes.Status200OK)]
    public IActionResult GetPlaybooks()
        => Ok(PlatformOnly() is null ? _soar.GetPlaybooks() : _soar.GetPlaybooks().Select(p => p with { WebhookUrl = null }).ToList());

    /// <summary>
    /// Whether the caller may see webhook addresses, which can carry a token. Whoever may approve a run must see the run,
    /// but not that.
    /// </summary>
    private async Task<bool> SeesWebhookAsync() => PlatformOnly() is null && await MayAsync(SiemPermissions.AlertsRead);

    private static SoarRunDto WithoutWebhook(SoarRunDto run) => run with { Definition = run.Definition with { WebhookUrl = null } };

    [Authorize(Policy = SiemPermissions.AlertsManage)]
    [HttpPut("playbooks/{id}")]
    [ProducesResponseType(typeof(SoarPlaybookDto), StatusCodes.Status200OK)]
    [ProducesResponseType(typeof(ProblemDetails), StatusCodes.Status400BadRequest)]
    [ProducesResponseType(typeof(ProblemDetails), StatusCodes.Status403Forbidden)]
    public async Task<IActionResult> UpsertPlaybook(string id, [FromBody] SoarPlaybookDto playbook)
    {
        if (PlatformOnly() is { } denied)
        {
            return denied;
        }

        // Switching approval off in advance takes the permission that approving takes. Anything but a trial counts as switching it off.
        bool mayApprove = await MayAsync(SiemPermissions.IncidentsWrite);
        if (!mayApprove && playbook.AutoBlock is { Mode: not SoarAutoBlockModes.Trial })
        {
            return StatusCode(StatusCodes.Status403Forbidden, new ProblemDetails
            {
                Title = "Automatic blocking not allowed",
                Detail = $"A playbook that blocks automatically also requires the '{SiemPermissions.IncidentsWrite}' permission.",
                Status = StatusCodes.Status403Forbidden
            });
        }

        try
        {
            return Ok(_soar.UpsertPlaybook(playbook with { Id = id }, Actor));
        }
        catch (ArgumentException ex)
        {
            return BadRequest(new ProblemDetails { Title = "Invalid playbook", Detail = ex.Message, Status = StatusCodes.Status400BadRequest });
        }
    }

    [Authorize(Policy = SiemPermissions.AlertsManage)]
    [HttpDelete("playbooks/{id}")]
    public IActionResult DeletePlaybook(string id) => PlatformOnly() is { } denied ? denied : _soar.DeletePlaybook(id, Actor) ? NoContent() : NotFound();

    [Authorize]
    [HttpGet("runs")]
    [ProducesResponseType(typeof(IReadOnlyList<SoarRunDto>), StatusCodes.Status200OK)]
    public async Task<IActionResult> GetRuns([FromQuery] string? status = null)
    {
        if (!await MayAsync(SiemPermissions.AlertsRead) && !await MayAsync(SiemPermissions.IncidentsWrite))
        {
            return Forbid();
        }

        var runs = _soar.GetRuns(status);
        return Ok(await SeesWebhookAsync() ? runs : runs.Select(WithoutWebhook).ToList());
    }

    [Authorize(Policy = SiemPermissions.IncidentsWrite)]
    [HttpPost("runs/{id}/approve")]
    public Task<IActionResult> Approve(string id, [FromBody] SoarDecisionRequest? request, CancellationToken cancellationToken)
        => Decide(() => _soar.ApproveAsync(id, Actor, request?.Justification ?? string.Empty, cancellationToken));

    [Authorize(Policy = SiemPermissions.IncidentsWrite)]
    [HttpPost("runs/{id}/reject")]
    public Task<IActionResult> Reject(string id, [FromBody] SoarDecisionRequest? request, CancellationToken cancellationToken)
        => Decide(() => _soar.RejectAsync(id, Actor, request?.Justification ?? string.Empty, cancellationToken));

    /// <summary>IP blocks in force or released within the last hour, trial ones included.</summary>
    [Authorize]
    [HttpGet("blocks")]
    [ProducesResponseType(typeof(IReadOnlyList<SoarBlockDto>), StatusCodes.Status200OK)]
    public async Task<IActionResult> GetBlocks() => 
        await MayAsync(SiemPermissions.AlertsRead) || await MayAsync(SiemPermissions.IncidentsWrite) ? Ok(_soar.GetBlocks()) : Forbid();

    /// <summary>Cancels a block now. No justification: undoing a wrong block must not wait.</summary>
    [Authorize(Policy = SiemPermissions.IncidentsWrite)]
    [HttpPost("blocks/{runId}/release")]
    [ProducesResponseType(typeof(SoarBlockDto), StatusCodes.Status200OK)]
    [ProducesResponseType(typeof(ProblemDetails), StatusCodes.Status502BadGateway)]
    public async Task<IActionResult> ReleaseBlock(string runId, CancellationToken cancellationToken)
    {
        try
        {
            var block = await _soar.ReleaseBlockAsync(runId, Actor, cancellationToken);
            return block.ReleasedAtUtc != null
                ? Ok(block)
                : StatusCode(StatusCodes.Status502BadGateway, new ProblemDetails
                {
                    Title = "Still blocked",
                    Detail = "The unblock has not gone through yet. It is tried again every 30 s, after 10 failures every 5 min; unblock the address by hand if this goes on.",
                    Status = StatusCodes.Status502BadGateway
                });
        }
        catch (UnauthorizedAccessException ex)
        {
            return StatusCode(StatusCodes.Status403Forbidden, new ProblemDetails { Title = "Cross-tenant release forbidden", Detail = ex.Message, Status = StatusCodes.Status403Forbidden });
        }
        catch (KeyNotFoundException ex)
        {
            return NotFound(new ProblemDetails { Title = "No active block", Detail = ex.Message, Status = StatusCodes.Status404NotFound });
        }
        catch (InvalidOperationException ex)
        {
            return Conflict(new ProblemDetails { Title = "Nothing to release", Detail = ex.Message, Status = StatusCodes.Status409Conflict });
        }
    }

    /// <summary>
    /// The automation's report of a step it performed. No user token: the request is authenticated by its HMAC
    /// signature (Siem:SoarWebhookSigningKey) over "{X-Tum-Timestamp}.{body}", within a 5-minute window.
    /// </summary>
    [AllowAnonymous]
    [HttpPost("runs/{id}/callback")]
    [RequestSizeLimit(16 * 1024)]
    public async Task<IActionResult> Callback(
        string id,
        [FromHeader(Name = SoarHeaders.Timestamp)] string? timestamp = null,
        [FromHeader(Name = SoarHeaders.Signature)] string? signature = null,
        CancellationToken cancellationToken = default)
    {
        string body;
        using (var reader = new StreamReader(Request.Body, Encoding.UTF8))
        {
            body = await reader.ReadToEndAsync(cancellationToken);
        }

        try
        {
            var run = await _soar.RecordCallbackAsync(id, timestamp, signature, body, cancellationToken);
            return Ok(new { runId = run.Id, status = run.Status });   // the run itself stays behind the analyst API
        }
        catch (UnauthorizedAccessException ex)
        {
            return Unauthorized(new ProblemDetails { Title = "Callback not authenticated", Detail = ex.Message, Status = StatusCodes.Status401Unauthorized });
        }
        catch (KeyNotFoundException ex)
        {
            return NotFound(new ProblemDetails { Title = "Unknown run or delivery", Detail = ex.Message, Status = StatusCodes.Status404NotFound });
        }
        catch (InvalidOperationException ex)
        {
            return Conflict(new ProblemDetails { Title = "Delivery already reported", Detail = ex.Message, Status = StatusCodes.Status409Conflict });
        }
        catch (ArgumentException ex)
        {
            return BadRequest(new ProblemDetails { Title = "Invalid callback", Detail = ex.Message, Status = StatusCodes.Status400BadRequest });
        }
    }

    private async Task<bool> MayAsync(string permission) => (await _authorization.AuthorizeAsync(User, permission)).Succeeded;

    private async Task<IActionResult> Decide(Func<Task<SoarRunDto>> decide)
    {
        try
        {
            var run = await decide();
            return Ok(await SeesWebhookAsync() ? run : WithoutWebhook(run));
        }
        catch (UnauthorizedAccessException ex)
        {
            return StatusCode(StatusCodes.Status403Forbidden, new ProblemDetails { Title = "Cross-tenant decision forbidden", Detail = ex.Message, Status = StatusCodes.Status403Forbidden });
        }
        catch (KeyNotFoundException ex)
        {
            return NotFound(new ProblemDetails { Title = "Run not found", Detail = ex.Message, Status = StatusCodes.Status404NotFound });
        }
        catch (InvalidOperationException ex)
        {
            return Conflict(new ProblemDetails { Title = "Run not awaiting approval", Detail = ex.Message, Status = StatusCodes.Status409Conflict });
        }
        catch (ArgumentException ex)
        {
            return BadRequest(new ProblemDetails { Title = "Invalid decision", Detail = ex.Message, Status = StatusCodes.Status400BadRequest });
        }
    }
}
