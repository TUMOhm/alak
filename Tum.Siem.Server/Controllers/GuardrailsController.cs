// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Tum.Siem.Application.Ports.Detection;
using Tum.Siem.Application.Ports.Identity;
using Tum.Siem.Domain.Authorization;
using Tum.Siem.Domain.Entities.Detection;
using Tum.Siem.Domain.Entities.Identity;

namespace Tum.Siem.Server.Controllers;

/// <summary>
/// The caller's own tenant's guardrail rules. Changing them takes both ai:configure and alerts:manage, because a rule can
/// hold back AI calls and containment steps.
/// </summary>
[Authorize(Policy = SiemPermissions.AiConfigure)]
[Authorize(Policy = SiemPermissions.AlertsManage)]
[ApiController]
[Route("api/ai/guardrails")]
[Produces("application/json")]
public sealed class GuardrailsController : ControllerBase
{
    private readonly IGuardrailService _guardrails;
    private readonly ITenantContext? _tenants;

    public GuardrailsController(IGuardrailService guardrails, ITenantContext? tenants = null)
    {
        _guardrails = guardrails ?? throw new ArgumentNullException(nameof(guardrails));
        _tenants = tenants;
    }

    private string Tenant => _tenants?.TenantId ?? TenantIds.Default;

    /// <summary>The rules. The ETag header names this version of them, also when they cannot be read.</summary>
    [HttpGet]
    [ProducesResponseType(typeof(GuardrailPackDto), StatusCodes.Status200OK)]
    [ProducesResponseType(typeof(ProblemDetails), StatusCodes.Status409Conflict)]
    public IActionResult Get()
    {
        try
        {
            return Versioned(_guardrails.GetPack(Tenant));
        }
        catch (InvalidOperationException ex)
        {
            NameVersion(null);
            return Conflict(new ProblemDetails { Title = "Rules unreadable", Detail = ex.Message, Status = StatusCodes.Status409Conflict });
        }
    }

    /// <summary>
    /// Replaces all rules and the autonomy level. A change that loosens what is saved is a 409 that lists the conflicts,
    /// until it is sent with a justification. With an If-Match header, only if the saved rules are still that version.
    /// </summary>
    [HttpPut]
    [RequestSizeLimit(256 * 1024)]
    [ProducesResponseType(typeof(GuardrailPackDto), StatusCodes.Status200OK)]
    [ProducesResponseType(typeof(ProblemDetails), StatusCodes.Status400BadRequest)]
    [ProducesResponseType(typeof(ProblemDetails), StatusCodes.Status409Conflict)]
    [ProducesResponseType(typeof(ProblemDetails), StatusCodes.Status412PreconditionFailed)]
    public async Task<IActionResult> Put([FromBody] GuardrailPackDto pack, CancellationToken cancellationToken, [FromHeader(Name = "If-Match")] string? ifMatch = null)
    {
        try
        {
            // A proxy that compresses may have marked the version as weak (W/).
            string? version = string.IsNullOrWhiteSpace(ifMatch) || ifMatch.Trim() == "*" ? null : ifMatch.Trim().Replace("W/", string.Empty, StringComparison.Ordinal).Trim('"');
            return Versioned(await _guardrails.SavePackAsync(Tenant, pack, User.Identity?.Name ?? string.Empty, cancellationToken, version));
        }
        catch (GuardrailRulesChangedException ex)
        {
            return StatusCode(StatusCodes.Status412PreconditionFailed, new ProblemDetails { Title = "Rules changed", Detail = ex.Message, Status = StatusCodes.Status412PreconditionFailed });
        }
        catch (GovernanceConflictException ex)
        {
            return Conflict(new ProblemDetails
            {
                Title = "Governance conflict", Detail = ex.Message, Status = StatusCodes.Status409Conflict,
                Extensions = { ["conflicts"] = ex.Conflicts }
            });
        }
        catch (ArgumentException ex)
        {
            return Invalid(ex);
        }
    }

    /// <summary>Tries rules on a sample: nothing is saved, sent or ordered.</summary>
    [HttpPost("dry-run")]
    [RequestSizeLimit(512 * 1024)]
    [ProducesResponseType(typeof(GuardrailVerdict), StatusCodes.Status200OK)]
    [ProducesResponseType(typeof(ProblemDetails), StatusCodes.Status400BadRequest)]
    public IActionResult DryRun([FromBody] GuardrailDryRunRequest request)
    {
        try
        {
            return Ok(_guardrails.DryRun(Tenant, request));
        }
        catch (ArgumentException ex)
        {
            return Invalid(ex);
        }
    }

    private void NameVersion(GuardrailPackDto? pack) => Response.Headers.ETag = $"\"{_guardrails.VersionOf(pack)}\"";

    private OkObjectResult Versioned(GuardrailPackDto pack)
    {
        NameVersion(pack);
        return Ok(pack);
    }

    private BadRequestObjectResult Invalid(ArgumentException ex)
        => BadRequest(new ProblemDetails { Title = "Invalid guardrail rules", Detail = ex.Message, Status = StatusCodes.Status400BadRequest });
}
