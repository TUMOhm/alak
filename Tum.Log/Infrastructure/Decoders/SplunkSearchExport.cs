// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the Apache License, Version 2.0. See Tum.Log/LICENSE for license information.

using System;
using System.IO;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace Tum.Log.Infrastructure.Decoders
{
    /// <summary>
    /// Splunk exports search results as <c>{"preview":false,"result":{...}}</c>, one on each line. The original log is in
    /// <c>_raw</c>. Without it the fields have flat names ("userIdentity.arn", "Actor{}.ID"), and this puts them back into
    /// each other, so that the reader of the product can read them.
    /// </summary>
    internal static class SplunkSearchExport
    {
        private const int MaxListItems = 64;

        public static bool TryToRecord(string json, out string record)
        {
            record = string.Empty;
            if (!json.StartsWith("{\"preview\":", StringComparison.Ordinal) || json[^1] != '}' ||
                !json.Contains("\"result\":{", StringComparison.Ordinal))
            {
                return false;
            }

            try
            {
                using var doc = JsonDocument.Parse(json, new JsonDocumentOptions { MaxDepth = 32 });
                if (!doc.RootElement.TryGetProperty("result", out JsonElement result) || result.ValueKind != JsonValueKind.Object)
                {
                    return false;
                }

                if (result.TryGetProperty("_raw", out JsonElement raw) && raw.ValueKind == JsonValueKind.String)
                {
                    record = raw.GetString()!.Trim();
                    return record.Length > 0;
                }

                var target = new JsonObject();
                foreach (JsonProperty field in result.EnumerateObject())
                {
                    Place(target, field.Name, field.Value);
                }

                using var buffer = new MemoryStream();
                using (var writer = new Utf8JsonWriter(buffer, new JsonWriterOptions { Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping }))
                {
                    target.WriteTo(writer);
                }

                record = Encoding.UTF8.GetString(buffer.GetBuffer(), 0, (int)buffer.Length);
                return true;
            }
            catch (Exception ex) when (ex is JsonException or InvalidOperationException or ArgumentException)
            {
                return false;   // Not an export after all: the other decoders read it.
            }
        }

        /// <summary>"a.b" becomes a field b inside a; "a{}.b" becomes a list a whose items have a field b.</summary>
        private static void Place(JsonObject at, string path, JsonElement value)
        {
            string[] names = path.Split('.');
            if (names.Length > 12)
            {
                return;
            }

            for (int i = 0; i < names.Length - 1; i++)
            {
                if (names[i].EndsWith("{}", StringComparison.Ordinal))
                {
                    PlaceInList(at, names[i][..^2], string.Join('.', names[(i + 1)..]), value);
                    return;
                }

                at[names[i]] ??= new JsonObject();
                if (at[names[i]] is not JsonObject next)
                {
                    return;
                }

                at = next;
            }

            string last = names[^1].EndsWith("{}", StringComparison.Ordinal) ? names[^1][..^2] : names[^1];
            if (!at.ContainsKey(last))
            {
                at[last] = JsonNode.Parse(value.GetRawText());
            }
        }

        private static void PlaceInList(JsonObject at, string name, string rest, JsonElement value)
        {
            at[name] ??= new JsonArray();
            if (at[name] is not JsonArray list)
            {
                return;
            }

            int count = value.ValueKind == JsonValueKind.Array ? Math.Min(value.GetArrayLength(), MaxListItems) : 1;
            for (int i = 0; i < count; i++)
            {
                if (i == list.Count)
                {
                    list.Add((JsonNode?)new JsonObject());
                }

                if (list[i] is JsonObject item)
                {
                    Place(item, rest, value.ValueKind == JsonValueKind.Array ? value[i] : value);
                }
            }
        }
    }
}
