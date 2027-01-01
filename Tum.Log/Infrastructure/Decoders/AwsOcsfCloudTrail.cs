// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the Apache License, Version 2.0. See Tum.Log/LICENSE for license information.

using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace Tum.Log.Infrastructure.Decoders
{
    /// <summary>
    /// Amazon Security Lake stores CloudTrail in OCSF form, where the request and the answer are text inside the record
    /// (OCSF 1.x) or a list of dotted names (0.26). This writes the CloudTrail record back, so that the CloudTrail pack and
    /// its rules read both forms.
    /// </summary>
    internal static class AwsOcsfCloudTrail
    {
        public static bool TryToCloudTrail(string json, out string cloudTrail)
        {
            cloudTrail = string.Empty;
            if (json.Length < 2 || json[0] != '{' || json[^1] != '}' ||
                !json.Contains("\"CloudTrail\"", StringComparison.Ordinal) ||
                !json.Contains("\"src_endpoint\"", StringComparison.Ordinal) ||
                !json.Contains("\"operation\"", StringComparison.Ordinal))
            {
                return false;
            }

            try
            {
                using var doc = JsonDocument.Parse(json, new JsonDocumentOptions { MaxDepth = 32 });
                JsonElement root = doc.RootElement;
                string? name = Text(root, "api", "operation");
                string? service = Text(root, "api", "service", "name");
                if (name is null || service is null || Text(root, "metadata", "product", "name") != "CloudTrail")
                {
                    return false;
                }

                var record = new JsonObject();
                if (At(root, "time") is { ValueKind: JsonValueKind.Number } time && time.TryGetInt64(out long ms))
                {
                    record["eventTime"] = DateTimeOffset.FromUnixTimeMilliseconds(ms).ToString("yyyy-MM-ddTHH:mm:ss.fffZ", CultureInfo.InvariantCulture);
                }

                Set(record, "eventSource", service);
                Set(record, "eventName", name);
                Set(record, "awsRegion", Text(root, "cloud", "region"));
                Set(record, "sourceIPAddress", Text(root, "src_endpoint", "ip") ?? Text(root, "src_endpoint", "domain"));
                Set(record, "userAgent", Text(root, "http_request", "user_agent"));
                Set(record, "errorCode", Text(root, "api", "response", "error"));
                Set(record, "errorMessage", Text(root, "api", "response", "message"));
                Set(record, "eventID", Text(root, "metadata", "uid") ?? Text(root, "ref_event_uid"));
                Set(record, "eventType", Text(root, "metadata", "event_code"));

                // OCSF 1.x has "actor", 0.26 has "identity" with the ARN in "uuid".
                string who = At(root, "actor") is null ? "identity" : "actor";
                var identity = new JsonObject();
                Set(identity, "type", Text(root, who, "user", "type"));
                Set(identity, "userName", Text(root, who, "user", "name"));
                Set(identity, "arn", who == "actor" ? Text(root, who, "user", "uid") : Text(root, who, "user", "uuid"));
                Set(identity, "principalId", who == "actor" ? Text(root, who, "user", "uid_alt") : Text(root, who, "user", "uid"));
                Set(identity, "accountId", Text(root, who, "user", "account", "uid") ?? Text(root, who, "user", "account_uid"));
                Set(identity, "accessKeyId", Text(root, who, "user", "credential_uid"));
                Set(identity, "invokedBy", Text(root, who, "invoked_by"));
                record["userIdentity"] = identity;

                if (At(root, "unmapped") is { } unmapped)
                {
                    foreach ((string path, string value) in Pairs(unmapped))
                    {
                        Place(record, path, value);
                    }
                }

                SetParsed(record, "requestParameters", Text(root, "api", "request", "data"));
                SetParsed(record, "responseElements", Text(root, "api", "response", "data"));

                using var buffer = new MemoryStream();
                using (var writer = new Utf8JsonWriter(buffer, new JsonWriterOptions { Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping }))
                {
                    record.WriteTo(writer);
                }

                cloudTrail = Encoding.UTF8.GetString(buffer.GetBuffer(), 0, (int)buffer.Length);
                return true;
            }
            catch (Exception ex) when (ex is JsonException or InvalidOperationException or ArgumentException)
            {
                return false;   // Not a record after all: the other decoders read it.
            }
        }

        private static JsonElement? At(JsonElement element, params string[] path)
        {
            foreach (string name in path)
            {
                if (element.ValueKind != JsonValueKind.Object || !element.TryGetProperty(name, out element))
                {
                    return null;
                }
            }

            return element;
        }

        // OCSF writes "" or null where CloudTrail leaves the field out.
        private static string? Text(JsonElement root, params string[] path) =>
            At(root, path) is { ValueKind: JsonValueKind.String } value && value.GetString() is { Length: > 0 } text ? text : null;

        private static void Set(JsonObject target, string name, string? value)
        {
            if (value is not null)
            {
                target[name] = value;
            }
        }

        private static void SetParsed(JsonObject target, string name, string? data)
        {
            if (data is null || data[0] is not ('{' or '['))
            {
                return;
            }

            try
            {
                target[name] = JsonNode.Parse(data, documentOptions: new JsonDocumentOptions { MaxDepth = 24 });
            }
            catch (JsonException)
            {
                target[name] = data;   // Cut by the sender: still text that the rules can search.
            }
        }

        private static IEnumerable<(string Path, string Value)> Pairs(JsonElement unmapped)
        {
            if (unmapped.ValueKind == JsonValueKind.Object)
            {
                foreach (JsonProperty p in unmapped.EnumerateObject())
                {
                    if (p.Value.ValueKind == JsonValueKind.String)
                    {
                        yield return (p.Name, p.Value.GetString()!);
                    }
                }
            }
            else if (unmapped.ValueKind == JsonValueKind.Array)
            {
                foreach (JsonElement e in unmapped.EnumerateArray())
                {
                    if (Text(e, "key") is { } key && Text(e, "value") is { } value)
                    {
                        yield return (key, value);
                    }
                }
            }
        }

        /// <summary>"requestParameters.policyArn" becomes a field inside requestParameters; what is there already stays.</summary>
        private static void Place(JsonObject record, string path, string value)
        {
            string[] names = path.Split('.');
            if (names.Length > 12)
            {
                return;
            }

            JsonObject at = record;
            for (int i = 0; i < names.Length - 1; i++)
            {
                if (at[names[i]] is null)
                {
                    at[names[i]] = new JsonObject();
                }

                if (at[names[i]] is not JsonObject next)
                {
                    return;
                }

                at = next;
            }

            string last = names[^1];
            if (!last.EndsWith("[]", StringComparison.Ordinal))
            {
                if (!at.ContainsKey(last))
                {
                    at[last] = value;
                }

                return;
            }

            last = last[..^2];
            if (at[last] is null)
            {
                at[last] = new JsonArray();
            }

            (at[last] as JsonArray)?.Add((JsonNode?)JsonValue.Create(value));
        }
    }
}
