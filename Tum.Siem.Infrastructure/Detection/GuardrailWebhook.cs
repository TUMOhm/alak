// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.

using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Tum.Siem.Domain.Entities.Detection;
using Tum.Siem.Domain.Entities.Operations;
using Tum.Siem.Infrastructure.Operations;
using Tum.Siem.Infrastructure.Serialization;
using Tum.Trust.Security.Infrastructure.Logging;

namespace Tum.Siem.Infrastructure.Detection;

/// <summary>What the external policy service is asked. The text of an AI call is never in it, only its SHA-256.</summary>
internal sealed record GuardrailQuestion(string RequestId, string Tenant, string Stage, string? CorrelationId, Dictionary<string, string> Fields, string RulesEffect, IReadOnlyList<string> RuleIds);

/// <summary>Its answer: <c>allow</c>, <c>warn</c>, <c>require_approval</c> or <c>deny</c>, and why.</summary>
internal sealed record GuardrailAnswer(string? Effect, string? Reason);

/// <summary>Asks a tenant's own policy service about one call: signed, over HTTPS, bounded in time and size.</summary>
internal sealed class GuardrailWebhook(IHttpClientFactory? http, string? signingKey, TimeProvider time)
{
    public const string HttpClientName = "guardrail-webhook";
    public const string Allow = "allow";
    private const int MaxAnswerBytes = 16 * 1024;
    private const int MaxReasonLength = 200;
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web);

    /// <returns>The effect, <see cref="GuardrailEffects.None"/> for "allow", and the reason it gave.</returns>
    /// <exception cref="Exception">Any failure to get a valid answer in time.</exception>
    public async Task<(string Effect, string Reason)> AskAsync(GuardrailWebhookDto webhook, GuardrailQuestion question, IReadOnlyList<string> effects)
    {
        if (http == null || signingKey == null)
        {
            throw new InvalidOperationException("Siem:GuardrailWebhookSigningKey is not set.");
        }

        using var limit = new CancellationTokenSource(TimeSpan.FromMilliseconds(webhook.TimeoutMs));
        string body = AotJson.Serialize(question, Json);
        long timestamp = time.GetUtcNow().ToUnixTimeSeconds();
        using var request = new HttpRequestMessage(HttpMethod.Post, webhook.Url) { Content = new StringContent(body, Encoding.UTF8, "application/json") };
        request.Headers.TryAddWithoutValidation(SoarHeaders.Delivery, question.RequestId);
        request.Headers.TryAddWithoutValidation(SoarHeaders.Timestamp, timestamp.ToString(CultureInfo.InvariantCulture));
        request.Headers.TryAddWithoutValidation(SoarHeaders.Signature, SoarPlaybookService.Sign(signingKey, timestamp, body));

        using var client = http.CreateClient(HttpClientName);
        client.MaxResponseContentBufferSize = MaxAnswerBytes;
        using var response = await client.SendAsync(request, limit.Token).ConfigureAwait(false);
        response.EnsureSuccessStatusCode();
        var answer = AotJson.Deserialize<GuardrailAnswer>(await response.Content.ReadAsByteArrayAsync(limit.Token).ConfigureAwait(false), Json);
        string effect = answer?.Effect == Allow ? GuardrailEffects.None : answer?.Effect ?? string.Empty;
        if (effect != GuardrailEffects.None && !effects.Contains(effect))
        {
            throw new InvalidDataException("The answer has no effect that is valid at this stage.");
        }

        string reason = LogText.Sanitize(answer!.Reason?.Trim()).Replace('"', '\'');
        return (effect, reason.Length > MaxReasonLength ? reason[..MaxReasonLength] : reason);
    }

    /// <summary>The fields of a call as the service sees them: the text only as a hash and a length.</summary>
    public static Dictionary<string, string> Shown(IReadOnlyDictionary<string, IReadOnlyList<string>> fields)
    {
        var shown = fields.Where(f => f.Key != "text" && f.Value.Count > 0).ToDictionary(f => f.Key, f => f.Value[0], StringComparer.Ordinal);
        if (fields.TryGetValue("text", out var text))
        {
            string all = string.Join('\n', text);
            shown["textSha256"] = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(all))).ToLowerInvariant();
            shown["textLength"] = all.Length.ToString(CultureInfo.InvariantCulture);
        }

        return shown;
    }
}
