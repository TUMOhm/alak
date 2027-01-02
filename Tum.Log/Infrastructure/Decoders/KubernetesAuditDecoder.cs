// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the Apache License, Version 2.0. See Tum.Log/LICENSE for license information.

using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Text.Json;
using Tum.Log.Core.Interfaces;
using Tum.Log.Core.Models;
using Tum.Trust.Security.Core.Models.Logging;

namespace Tum.Log.Infrastructure.Decoders
{
    /// <summary>
    /// Native-AOT-compatible decoder for Kubernetes API Server audit events (<c>audit.k8s.io/v1</c>).
    /// </summary>
    public sealed class KubernetesAuditDecoder : ILogDecoder
    {
        public const int MaxRawLogLength = 32 * 1024;
        private static readonly string[] Formats = ["Kubernetes-Audit-v1"];

        public string Name => nameof(KubernetesAuditDecoder);
        public int Priority => 14;
        public string Description => "Kubernetes API Server audit event decoder (audit.k8s.io/v1).";
        public IReadOnlyList<string> SupportedFormats => Formats;

        public bool CanDecode(string rawLog)
        {
            if (string.IsNullOrWhiteSpace(rawLog) || rawLog.Length > MaxRawLogLength)
            {
                return false;
            }

            ReadOnlySpan<char> span = rawLog.AsSpan().TrimStart();
            if (span.IsEmpty || span[0] != '{')
            {
                return false;
            }

            bool hasApiVersion = span.IndexOf("audit.k8s.io", StringComparison.OrdinalIgnoreCase) >= 0;
            bool hasEventShape = span.IndexOf("\"verb\"", StringComparison.Ordinal) >= 0 &&
                                 span.IndexOf("\"objectRef\"", StringComparison.Ordinal) >= 0;
            return hasApiVersion || hasEventShape;
        }

        public bool TryDecode(string rawLog, out DecodedLogResult? result)
        {
            result = null;
            if (!CanDecode(rawLog))
            {
                return false;
            }

            string trimmed = rawLog.Trim();
            try
            {
                using var doc = JsonDocument.Parse(trimmed, new JsonDocumentOptions { MaxDepth = 32 });
                if (doc.RootElement.ValueKind != JsonValueKind.Object)
                {
                    return false;
                }

                JsonElement root = doc.RootElement;

                // Azure (AKS) puts the event into properties.log, as an object or as text.
                JsonElement? wrapped = Get(Get(root, "properties"), "log");
                using JsonDocument? inner = wrapped is { ValueKind: JsonValueKind.String } innerText
                    ? JsonDocument.Parse(innerText.GetString()!, new JsonDocumentOptions { MaxDepth = 32 })
                    : null;
                root = inner?.RootElement ?? (wrapped is { ValueKind: JsonValueKind.Object } innerObject ? innerObject : root);

                string apiVersion = GetString(root, "apiVersion") ?? string.Empty;
                string kind = GetString(root, "kind") ?? string.Empty;
                string verb = GetString(root, "verb") ?? string.Empty;
                if (string.IsNullOrWhiteSpace(verb))
                {
                    return false;
                }

                string stage = GetString(root, "stage") ?? string.Empty;
                string auditId = GetString(root, "auditID") ?? string.Empty;
                string requestUri = GetString(root, "requestURI") ?? string.Empty;
                bool hasAuditApiVersion = apiVersion.Contains("audit.k8s.io", StringComparison.OrdinalIgnoreCase);
                bool hasAuditMetadata = !string.IsNullOrEmpty(auditId) || !string.IsNullOrEmpty(stage) || !string.IsNullOrEmpty(requestUri);
                bool hasAuditObjectRef = root.TryGetProperty("objectRef", out JsonElement auditObjCheck) && auditObjCheck.ValueKind == JsonValueKind.Object;
                if (!hasAuditApiVersion && !(string.Equals(kind, "Event", StringComparison.Ordinal) && hasAuditObjectRef && hasAuditMetadata))
                {
                    return false;
                }
                string? username = null;
                if (root.TryGetProperty("user", out JsonElement userEl) && userEl.ValueKind == JsonValueKind.Object)
                {
                    username = GetString(userEl, "username");
                }

                string? sourceIp = null;
                if (root.TryGetProperty("sourceIPs", out JsonElement ipsEl) && ipsEl.ValueKind == JsonValueKind.Array)
                {
                    foreach (JsonElement ipEl in ipsEl.EnumerateArray())
                    {
                        if (ipEl.ValueKind == JsonValueKind.String)
                        {
                            sourceIp = ipEl.GetString();
                            if (!string.IsNullOrWhiteSpace(sourceIp))
                            {
                                break;
                            }
                        }
                    }
                }

                string resource = string.Empty;
                string subresource = string.Empty;
                string ns = string.Empty;
                string objName = string.Empty;
                if (root.TryGetProperty("objectRef", out JsonElement objEl) && objEl.ValueKind == JsonValueKind.Object)
                {
                    resource = GetString(objEl, "resource") ?? string.Empty;
                    subresource = GetString(objEl, "subresource") ?? string.Empty;
                    ns = GetString(objEl, "namespace") ?? string.Empty;
                    objName = GetString(objEl, "name") ?? string.Empty;
                }

                int? statusCode = null;
                if (root.TryGetProperty("responseStatus", out JsonElement statusEl) && statusEl.ValueKind == JsonValueKind.Object &&
                    statusEl.TryGetProperty("code", out JsonElement codeEl) &&
                    codeEl.ValueKind == JsonValueKind.Number &&
                    codeEl.TryGetInt32(out int code))
                {
                    statusCode = code;
                }

                DateTimeOffset? timestampUtc = ParseTimestamp(GetString(root, "stageTimestamp") ?? GetString(root, "requestReceivedTimestamp"));

                var fields = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
                {
                    ["k8s_verb"] = verb,
                    ["k8s_resource"] = resource
                };
                if (!string.IsNullOrEmpty(subresource)) fields["k8s_subresource"] = subresource;
                if (!string.IsNullOrEmpty(ns)) fields["k8s_namespace"] = ns;
                if (!string.IsNullOrEmpty(objName)) fields["k8s_object"] = objName;
                if (!string.IsNullOrEmpty(stage)) fields["k8s_stage"] = stage;
                if (!string.IsNullOrEmpty(auditId)) fields["k8s_audit_id"] = auditId;
                if (!string.IsNullOrEmpty(requestUri)) fields["request_uri"] = requestUri;
                if (!string.IsNullOrEmpty(username)) fields["user"] = username;
                if (!string.IsNullOrEmpty(sourceIp)) fields["src_ip"] = sourceIp;
                if (root.TryGetProperty("impersonatedUser", out JsonElement actsAs) && actsAs.ValueKind == JsonValueKind.Object &&
                    GetString(actsAs, "username") is { Length: > 0 } actsAsName)
                {
                    fields["k8s_impersonated_user"] = actsAsName;
                    string groups = string.Join(',', Items(Get(actsAs, "groups")).Where(g => g.ValueKind == JsonValueKind.String).Select(g => g.GetString()));
                    if (groups.Length > 0) fields["k8s_impersonated_groups"] = groups;
                }

                if (root.TryGetProperty("requestObject", out JsonElement requestObject))
                {
                    AddRequestFields(requestObject, fields);
                }

                if (statusCode.HasValue) fields["http_status"] = statusCode.Value.ToString(CultureInfo.InvariantCulture);

                (string eventName, LogCategory category, string severity) = ClassifyEvent(verb, resource, subresource, statusCode);

                // The sign-in server of OpenShift writes who signed in, and whether it let them in, into the annotations.
                if (Get(root, "annotations") is { ValueKind: JsonValueKind.Object } notes &&
                    GetString(notes, "authentication.openshift.io/username") is { Length: > 0 } signsIn &&
                    GetString(notes, "authentication.openshift.io/decision") is "allow" or "deny" or "error")
                {
                    bool letIn = GetString(notes, "authentication.openshift.io/decision") == "allow";
                    (eventName, category, severity) = letIn
                        ? ("AUTH.LOGIN", LogCategory.AuditTrail, "Information")
                        : ("AUTH.FAILED", LogCategory.SecurityThreat, "Warning");
                    fields["user"] = username = signsIn;
                }

                string summary = $"k8s_verb={verb} resource={resource} subresource={(string.IsNullOrEmpty(subresource) ? "-" : subresource)} " +
                                 $"namespace={(string.IsNullOrEmpty(ns) ? "cluster" : ns)} name={(string.IsNullOrEmpty(objName) ? "-" : objName)} " +
                                 $"user={username ?? "unknown"} status={(statusCode?.ToString(CultureInfo.InvariantCulture) ?? "-")}";

                result = new DecodedLogResult
                {
                    Success = true,
                    DecoderName = Name,
                    Format = Formats[0],
                    LogSourceProduct = "kubernetes",
                    LogSourceService = "audit",
                    LogSourceCategory = "kubernetes_audit",
                    EventName = eventName,
                    StandardAction = eventName,
                    Category = category,
                    Severity = severity,
                    TimestampUtc = timestampUtc,
                    ApplicationName = "kube-apiserver",
                    ClientIp = sourceIp,
                    UserId = username,
                    Action = verb,
                    Message = summary,
                    RawLog = trimmed,
                    ExtractedFields = fields,
                    AppliedDecoders = [Name]
                };
                return true;
            }
            catch (Exception ex) when (ex is JsonException or InvalidOperationException) // the latter: half a surrogate pair in a text
            {
                return false;
            }
        }

        // Where a pod, a workload (Deployment, DaemonSet, Job ...) and a CronJob keep the settings of their pods.
        private static readonly string[][] PodSpecPaths =
        [
            ["spec"], ["spec", "template", "spec"], ["spec", "jobTemplate", "spec", "template", "spec"]
        ];

        private static readonly string[] ContainerLists = ["containers", "initContainers", "ephemeralContainers"];

        /// <summary>
        /// What a new or changed object may do on its node, and the role that a binding gives. Each list is read once and no
        /// other nesting is followed, so the work is bounded by the 32 KB of the line.
        /// </summary>
        private static void AddRequestFields(JsonElement request, Dictionary<string, string> fields)
        {
            if (Get(request, "roleRef") is { ValueKind: JsonValueKind.Object } role && GetString(role, "name") is { Length: > 0 } roleName)
            {
                fields["k8s_role_ref"] = roleName;
            }

            foreach (JsonElement rule in Items(Get(request, "rules")))
            {
                if (HasStar(rule, "verbs") && HasStar(rule, "resources")) fields["k8s_role_allows_all"] = "true";
            }

            // Text of these annotations goes into the settings of the ingress server as it stands.
            if (Get(Get(request, "metadata"), "annotations") is { ValueKind: JsonValueKind.Object } annotations &&
                annotations.EnumerateObject().Any(a => a.Name.Contains("ingress", StringComparison.OrdinalIgnoreCase) && a.Name.EndsWith("-snippet", StringComparison.Ordinal)))
            {
                fields["k8s_ingress_snippet"] = "true";
            }

            if (Get(Get(request, "metadata"), "labels") is { ValueKind: JsonValueKind.Object } labels &&
                GetString(labels, "pod-security.kubernetes.io/enforce") is { Length: > 0 } podGuard)
            {
                fields["k8s_pod_guard"] = podGuard;
            }

            if (Get(Get(request, "spec"), "type") is { ValueKind: JsonValueKind.String } serviceType)
            {
                fields["k8s_service_type"] = serviceType.GetString()!;
            }

            AddImages(request, fields);

            // Shortest first: an attribute ends at 2048 characters, and long made-up names must not push "/" or "ALL" out.
            var shortestFirst = Comparer<string>.Create((a, b) => a.Length != b.Length ? a.Length - b.Length : string.CompareOrdinal(a, b));
            var hostPaths = new SortedSet<string>(shortestFirst);
            var capabilities = new SortedSet<string>(shortestFirst);
            foreach (string[] path in PodSpecPaths)
            {
                JsonElement? spec = request;
                foreach (string step in path)
                {
                    spec = Get(spec, step);
                }

                if (IsTrue(spec, "hostPID")) fields["k8s_host_pid"] = "true";
                if (IsTrue(spec, "hostNetwork")) fields["k8s_host_network"] = "true";

                foreach (JsonElement volume in Items(Get(spec, "volumes")))
                {
                    if (Get(Get(volume, "hostPath"), "path") is { ValueKind: JsonValueKind.String } hostPath)
                    {
                        hostPaths.Add(hostPath.GetString()!);
                    }
                }

                foreach (string list in ContainerLists)
                {
                    foreach (JsonElement container in Items(Get(spec, list)))
                    {
                        JsonElement? security = Get(container, "securityContext");
                        if (IsTrue(security, "privileged")) fields["k8s_privileged"] = "true";
                        foreach (JsonElement capability in Items(Get(Get(security, "capabilities"), "add")))
                        {
                            if (capability.ValueKind == JsonValueKind.String)
                            {
                                capabilities.Add(capability.GetString()!);
                            }
                        }
                    }
                }
            }

            if (hostPaths.Count > 0) fields["k8s_host_path"] = string.Join(',', hostPaths);
            if (capabilities.Count > 0) fields["k8s_added_capabilities"] = string.Join(',', capabilities);
        }

        private static bool HasStar(JsonElement rule, string list) =>
            Items(Get(rule, list)).Any(item => item.ValueKind == JsonValueKind.String && item.ValueEquals("*"));

        /// <summary>The images of a pod or workload; for a message of a node, the image that it fetches.</summary>
        private static void AddImages(JsonElement request, Dictionary<string, string> fields)
        {
            var images = new SortedSet<string>(StringComparer.Ordinal);
            foreach (string[] path in PodSpecPaths)
            {
                JsonElement? spec = request;
                foreach (string step in path)
                {
                    spec = Get(spec, step);
                }

                foreach (string list in ContainerLists)
                {
                    foreach (JsonElement container in Items(Get(spec, list)))
                    {
                        if (Get(container, "image") is { ValueKind: JsonValueKind.String } image)
                        {
                            images.Add(image.GetString()!);
                        }
                    }
                }
            }

            const string Pulling = "Pulling image \"";
            if (Get(request, "message") is { ValueKind: JsonValueKind.String } text && text.GetString() is { } message &&
                message.StartsWith(Pulling, StringComparison.Ordinal) && message.EndsWith('"') && message.Length > Pulling.Length)
            {
                images.Add(message[Pulling.Length..^1]);
            }

            if (images.Count > 0) fields["k8s_image"] = string.Join(',', images);
        }

        private static JsonElement? Get(JsonElement? obj, string name) =>
            obj is { ValueKind: JsonValueKind.Object } o && o.TryGetProperty(name, out JsonElement value) ? value : null;

        private static bool IsTrue(JsonElement? obj, string name) => Get(obj, name) is { ValueKind: JsonValueKind.True };

        private static IEnumerable<JsonElement> Items(JsonElement? list) =>
            list is { ValueKind: JsonValueKind.Array } items ? items.EnumerateArray() : [];

        private static (string EventName, LogCategory Category, string Severity) ClassifyEvent(
            string verb, string resource, string subresource, int? statusCode)
        {
            if (string.Equals(resource, "pods", StringComparison.OrdinalIgnoreCase) &&
                (string.Equals(subresource, "exec", StringComparison.OrdinalIgnoreCase) ||
                 string.Equals(subresource, "attach", StringComparison.OrdinalIgnoreCase)))
            {
                return ("K8S.AUDIT.POD_EXEC", LogCategory.SecurityThreat, "Warning");
            }

            if (string.Equals(resource, "secrets", StringComparison.OrdinalIgnoreCase))
            {
                string sev = statusCode is 401 or 403 ? "Warning" : "Information";
                return ("K8S.AUDIT.SECRET_ACCESS", LogCategory.AuditTrail, sev);
            }

            if ((string.Equals(resource, "clusterrolebindings", StringComparison.OrdinalIgnoreCase) ||
                 string.Equals(resource, "rolebindings", StringComparison.OrdinalIgnoreCase)) &&
                (string.Equals(verb, "create", StringComparison.OrdinalIgnoreCase) ||
                 string.Equals(verb, "update", StringComparison.OrdinalIgnoreCase) ||
                 string.Equals(verb, "patch", StringComparison.OrdinalIgnoreCase) ||
                 string.Equals(verb, "delete", StringComparison.OrdinalIgnoreCase) ||
                 string.Equals(verb, "deletecollection", StringComparison.OrdinalIgnoreCase)))
            {
                return ("K8S.AUDIT.RBAC_CHANGE", LogCategory.SecurityThreat, "Warning");
            }

            if (statusCode is 401 or 403)
            {
                return ("K8S.AUDIT.AUTH_DENIED", LogCategory.SecurityThreat, "Warning");
            }

            string normalizedVerb = verb.ToUpperInvariant();
            return ($"K8S.AUDIT.{normalizedVerb}", LogCategory.AuditTrail, "Information");
        }

        private static string? GetString(JsonElement obj, string prop)
        {
            return obj.TryGetProperty(prop, out JsonElement el) && el.ValueKind == JsonValueKind.String
                ? el.GetString()
                : null;
        }

        private static DateTimeOffset? ParseTimestamp(string? value)
        {
            if (string.IsNullOrWhiteSpace(value))
            {
                return null;
            }

            return DateTimeOffset.TryParse(value, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out DateTimeOffset dto)
                ? dto
                : null;
        }
    }
}
