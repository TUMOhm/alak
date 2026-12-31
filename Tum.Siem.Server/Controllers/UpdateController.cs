// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System;
using System.Net.Http;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.RateLimiting;
using Microsoft.Extensions.Logging;
using Tum.Siem.Application.Contracts.Identity;
using Tum.Siem.Application.Contracts.Operations;
using Tum.Siem.Application.Ports.Identity;
using Tum.Siem.Application.Ports.Operations;
using Tum.Siem.Domain.Authorization;
using Tum.Siem.Domain.Entities.Identity;
using Tum.Siem.Server.Authentication;
using Tum.Siem.Server.Extensions;
using Tum.Siem.Server.Middleware;

namespace Tum.Siem.Server.Controllers;

public sealed record StartUpdateRequest(string? Version, string? Password);

/// <summary>Checks for a new version and asks the helper on the host to install it. See <see cref="IUpdateService"/>.</summary>
/// <remarks>Platform administrators only: an update stops the whole node, whichever tenant is signed in.</remarks>
[Authorize(Policy = SiemPermissions.SettingsManage)]
[ApiController]
[Route("api/settings/update")]
[Produces("application/json")]
public sealed class UpdateController : ControllerBase
{
    private readonly IUpdateService _updates;
    private readonly IAuthService _auth;
    private readonly ITenantContext? _tenant;
    private readonly ILogger<UpdateController> _logger;

    public UpdateController(IUpdateService updates, IAuthService auth, ILogger<UpdateController> logger, ITenantContext? tenant = null)
    {
        _updates = updates;
        _auth = auth;
        _logger = logger;
        _tenant = tenant;
    }

    [HttpGet]
    [ProducesResponseType(typeof(UpdateStatus), StatusCodes.Status200OK)]
    public IActionResult Get() => Denied() ?? Ok(_updates.GetStatus());

    /// <summary>Asks GitHub for the newest release; <c>release</c> is null when this is the newest version.</summary>
    [HttpPost("check")]
    [EnableRateLimiting(ServiceCollectionExtensions.StatusRateLimitPolicyName)]
    [ProducesResponseType(StatusCodes.Status200OK)]
    [ProducesResponseType(typeof(ProblemDetails), StatusCodes.Status502BadGateway)]
    public async Task<IActionResult> Check(CancellationToken cancellationToken)
    {
        if (Denied() is { } denied)
        {
            return denied;
        }

        try
        {
            return Ok(new { Release = await _updates.CheckAsync(cancellationToken) });
        }
        catch (HttpRequestException ex)
        {
            _logger.LogWarning(ex, "The check for a new version failed.");
            return Fail(StatusCodes.Status502BadGateway, "Check Failed", "GitHub could not be reached or gave no usable answer.");
        }
    }

    /// <summary>Starts the update after the administrator's password was given again.</summary>
    [HttpPost("start")]
    [EnableRateLimiting(ServiceCollectionExtensions.AuthRateLimitPolicyName)]
    [ProducesResponseType(typeof(UpdateStatus), StatusCodes.Status202Accepted)]
    [ProducesResponseType(typeof(ProblemDetails), StatusCodes.Status403Forbidden)]
    [ProducesResponseType(typeof(ProblemDetails), StatusCodes.Status409Conflict)]
    public async Task<IActionResult> Start([FromBody] StartUpdateRequest request, CancellationToken cancellationToken)
    {
        if (Denied() is { } denied)
        {
            return denied;
        }

        string actor = User.FindFirstValue(ClaimTypes.NameIdentifier) ?? User.Identity?.Name ?? string.Empty;
        // 403, not 401: the session is still good, and the console signs out on a 401.
        // A federated user can carry the name of a local account, so only local sessions are asked for a local password.
        if (!User.HasClaim(BearerAuthenticationDefaults.AuthSourceClaimType, BearerAuthenticationDefaults.LocalAuthSource)
            || !PasswordIsRight(actor, request.Password))
        {
            return Fail(StatusCodes.Status403Forbidden, "Password Required", "The password is not right. Accounts that sign in with SSO cannot start an update.");
        }

        try
        {
            await _updates.RequestAsync(request.Version ?? string.Empty, actor, cancellationToken);
            return Accepted(_updates.GetStatus());
        }
        catch (InvalidOperationException ex)
        {
            return Fail(StatusCodes.Status409Conflict, "Update Not Started", ex.Message);
        }
    }

    private bool PasswordIsRight(string username, string? password)
    {
        if (string.IsNullOrEmpty(username) || string.IsNullOrEmpty(password))
        {
            return false;
        }

        var login = _auth.Authenticate(new LoginRequest { Username = username, Password = password });
        if (login == null)
        {
            return false;
        }

        _auth.RevokeToken(login.Token);   // only the answer was wanted, not a second session
        return true;
    }

    private IActionResult? Denied()
        => User.HasClaim(BearerAuthenticationDefaults.AuthSourceClaimType, "api_key") || User.IsInRole("ReadOnlyApiKey")
            || (_tenant?.TenantId ?? TenantIds.Default) != TenantIds.Default
            ? Fail(StatusCodes.Status403Forbidden, "Platform Administrator Required", "An update stops the whole node, so only platform administrators can start one.")
            : null;

    private ObjectResult Fail(int status, string title, string detail)
        => StatusCode(status, new ProblemDetails { Title = title, Detail = detail, Status = status });
}
