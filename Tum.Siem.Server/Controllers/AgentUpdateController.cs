// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System.Security.Claims;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Tum.Siem.Application.Ports.Endpoint;
using Tum.Siem.Application.Ports.Identity;
using Tum.Siem.Domain.Authorization;
using Tum.Siem.Domain.Entities.Identity;
using Tum.Siem.Domain.Entities.Operations;
using Tum.Siem.Infrastructure.Endpoint;
using Tum.Siem.Server.Authentication;

namespace Tum.Siem.Server.Controllers;

public sealed record AutomaticAgentUpdateRequest(bool Automatic);

/// <summary>Updates agents from the console. See <see cref="AgentUpdateService"/>.</summary>
[Authorize]
[ApiController]
[Route("api/agents")]
[Produces("application/json")]
public sealed class AgentUpdateController(AgentUpdateService updates, IAgentFleetService fleet, ITenantContext? tenant = null) : ControllerBase
{
    [Authorize(Policy = SiemPermissions.AgentsRead)]
    [HttpGet("update")]
    [ProducesResponseType(typeof(AgentUpdateStatus), StatusCodes.Status200OK)]
    public IActionResult Get() => Ok(IsPlatform ? updates.GetStatus() : updates.GetStatus() with { Rollout = null });   // it names computers of other tenants

    private bool IsPlatform => (tenant?.TenantId ?? TenantIds.Default) == TenantIds.Default;

    [Authorize(Policy = SiemPermissions.AgentsManage)]
    [HttpPost("update/start")]
    [ProducesResponseType(typeof(AgentUpdateStatus), StatusCodes.Status200OK)]
    [ProducesResponseType(typeof(ProblemDetails), StatusCodes.Status403Forbidden)]
    [ProducesResponseType(typeof(ProblemDetails), StatusCodes.Status409Conflict)]
    public IActionResult Start() => Change(() => updates.Start(User.FindFirstValue(ClaimTypes.NameIdentifier) ?? User.Identity?.Name ?? "unknown"));

    [Authorize(Policy = SiemPermissions.AgentsManage)]
    [HttpPost("update/stop")]
    [ProducesResponseType(typeof(AgentUpdateStatus), StatusCodes.Status200OK)]
    public IActionResult Stop() => Change(() => updates.Stop(User.FindFirstValue(ClaimTypes.NameIdentifier) ?? User.Identity?.Name ?? "unknown"));

    [Authorize(Policy = SiemPermissions.AgentsManage)]
    [HttpPut("update/automatic")]
    [ProducesResponseType(typeof(AgentUpdateStatus), StatusCodes.Status200OK)]
    public IActionResult SetAutomatic([FromBody] AutomaticAgentUpdateRequest request) => Change(() => updates.SetAutomatic(request.Automatic));

    /// <summary>A file of the release, for an agent that was asked to update.</summary>
    [AllowAnonymous]
    [HttpGet("{agentId}/update/{name}")]
    [Produces("application/octet-stream")]
    [ProducesResponseType(StatusCodes.Status200OK)]
    [ProducesResponseType(StatusCodes.Status401Unauthorized)]
    [ProducesResponseType(StatusCodes.Status404NotFound)]
    public IActionResult Download(string agentId, string name, [FromHeader(Name = AgentsController.AgentTokenHeaderName)] string? agentToken = null)
    {
        if (fleet.RecordHeartbeat(agentId, agentToken, new AgentHeartbeatRequest()) == null)
        {
            return Unauthorized();
        }

        return updates.FindFile(name) is { } path ? PhysicalFile(path, "application/octet-stream") : NotFound();
    }

    /// <summary>One release goes to the agents of every tenant, so only platform administrators change this.</summary>
    private IActionResult Change(Action action)
    {
        if (User.HasClaim(BearerAuthenticationDefaults.AuthSourceClaimType, "api_key") || User.IsInRole("ReadOnlyApiKey") || !IsPlatform)
        {
            return Fail(StatusCodes.Status403Forbidden, "Platform Administrator Required", "Only platform administrators can update the agents.");
        }

        try
        {
            action();
            return Ok(updates.GetStatus());
        }
        catch (InvalidOperationException ex)
        {
            return Fail(StatusCodes.Status409Conflict, "Update Not Started", ex.Message);
        }
    }

    private ObjectResult Fail(int status, string title, string detail)
        => StatusCode(status, new ProblemDetails { Title = title, Detail = detail, Status = status });
}
