// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the Apache License, Version 2.0. See Tum.Log/LICENSE for license information.

using System.Globalization;
using Tum.Trust.Security.Core.Models.Logging;

namespace Tum.Trust.Security.Infrastructure.Sigma
{
    /// <summary>
    /// Maps Sigma field names (and their common aliases) to <see cref="TumLogEntry"/> properties.
    /// Shared by detection compilation and correlation (group-by / value_count field) so a field name
    /// means the same thing everywhere.
    /// </summary>
    public static class SigmaFieldMap
    {
        /// <summary>Prefix of a resolved name that reads <see cref="TumLogEntry.Attributes"/> rather than a property.</summary>
        public const string AttributePrefix = "Attributes.";

        /// <summary>
        /// Resolves a Sigma field name to a <see cref="TumLogEntry"/> property name, or to
        /// <see cref="AttributePrefix"/> + key for a field kept in <see cref="TumLogEntry.Attributes"/>.
        /// </summary>
        public static bool TryResolve(string? fieldName, out string propertyName)
        {
            if (TryResolveStatic(fieldName, out propertyName))
            {
                return true;
            }

            if (fieldName is not null)
            {
                propertyName = fieldName.Length == 0
                    ? nameof(TumLogEntry.PayloadSanitized)
                    : AttributePrefix + fieldName.Trim();
                return true;
            }

            propertyName = string.Empty;
            return false;
        }

        /// <summary>Resolves only statically mapped core properties and known attribute keys.</summary>
        public static bool TryResolveStatic(string? fieldName, out string propertyName)
        {
            propertyName = fieldName?.Trim().ToLowerInvariant() switch
            {
                "parentimage" or "parent_image" or "parentprocessname" or "parent_process" => AttributePrefix + TumLogAttributes.ParentImage,
                "processname" => ProcessNameProperty,
                "image" or "process_name" or "newprocessname" => AttributePrefix + TumLogAttributes.Image,
                "destinationip" or "destination_ip" or "dst_ip" or "dest_ip" => AttributePrefix + TumLogAttributes.DestinationIp,
                "destinationport" or "destination_port" or "dst_port" or "dest_port" => AttributePrefix + TumLogAttributes.DestinationPort,
                "bytesreceived" or "bytes_received" or "bytes_in" => AttributePrefix + TumLogAttributes.BytesReceived,
                "hostname" or "host" or "computer" => AttributePrefix + TumLogAttributes.Hostname,
                "provider_name" or "providername" or "provider" => AttributePrefix + "provider",
                "processid" or "process_id" or "pid" => AttributePrefix + TumLogAttributes.ProcessId,
                "eventname" or "event_name" => nameof(TumLogEntry.EventName),
                "commandline" => CommandLineProperty,
                "user" => UserProperty,
                "c-uri" or "cs-uri" or "cs-uri-query" or "c-uri-query" or "cs-uri-stem" or "c-uri-stem" or "cs-method" or "sc-status"
                    or "c-ip" or "c-useragent" or "cs-user-agent" or "cs(user-agent)" or "cs-referer" or "c-referer" or "cs-username"
                    => AttributePrefix + fieldName!.Trim().ToLowerInvariant(),
                "payload" or "payloadsanitized" or "message" => nameof(TumLogEntry.PayloadSanitized),
                "clientip" or "client_ip" or "ip" or "src_ip" => nameof(TumLogEntry.ClientIp),
                "requestpath" or "request_path" or "path" or "uri" or "url" => nameof(TumLogEntry.RequestPath),
                "httpmethod" or "http_method" or "method" => nameof(TumLogEntry.HttpMethod),
                "statuscode" or "status_code" => nameof(TumLogEntry.StatusCode),
                "status" => AttributePrefix + "status",
                "userid" or "user_id" or "username" => nameof(TumLogEntry.UserId),
                "severity" => nameof(TumLogEntry.Severity),
                "standardaction" or "action" => nameof(TumLogEntry.StandardAction),
                "applicationname" or "app" => nameof(TumLogEntry.ApplicationName),
                "environment" or "env" => nameof(TumLogEntry.Environment),
                _ => string.Empty
            };

            return propertyName.Length > 0;
        }

        internal const string CommandLineProperty = AttributePrefix + "CommandLine";
        internal const string UserProperty = AttributePrefix + "User";
        internal const string ProcessNameProperty = AttributePrefix + "ProcessName";

        /// <summary>
        /// The command line a decoder kept on its own, so <c>endswith</c> and exact values work; the whole message when there
        /// is none, or when it was cut at <see cref="TumLogAttributes.MaxValueLength"/> and the rest is only in the message.
        /// </summary>
        public static string? GetCommandLine(TumLogEntry entry)
            => TumLogAttributes.Get(entry, "CommandLine") is { Length: < TumLogAttributes.MaxValueLength } commandLine
                ? commandLine
                : entry.PayloadSanitized;

        /// <summary>
        /// Whether a rule value is YAML's null, which in Sigma means "the event has no such field". The parser keeps it as
        /// text, so a field that really holds the word is matched too.
        /// </summary>
        internal static bool IsNullValue(string value) => value is "null" or "Null" or "NULL";

        /// <summary>The entry's user, or the <c>User</c> attribute (Sysmon) when the decoder set no user.</summary>
        public static string? GetUser(TumLogEntry entry)
            => entry.UserId ?? TumLogAttributes.Get(entry, "User");

        /// <summary>The program: <c>Image</c>, or the event's own <c>ProcessName</c> (Windows Security events other than 4688).</summary>
        public static string? GetProcessName(TumLogEntry entry)
            => TumLogAttributes.Get(entry, TumLogAttributes.Image) ?? TumLogAttributes.Get(entry, "ProcessName");

        /// <summary>A name in the style of the W3C extended log format, which SigmaHQ web and proxy rules use.</summary>
        internal static bool IsWebField(string name)
            => name.StartsWith("c-", System.StringComparison.Ordinal) || name.StartsWith("cs", System.StringComparison.Ordinal) ||
               name.StartsWith("sc-", System.StringComparison.Ordinal);

        /// <summary>Reads a web field: the attribute of that name, else where the decoders put the same thing.</summary>
        public static string? GetWebField(TumLogEntry entry, string name)
            => TumLogAttributes.Get(entry, name) ?? name switch
            {
                "cs-uri-stem" or "c-uri-stem" => entry.RequestPath?.Split('?', 2)[0],
                "c-uri" or "cs-uri" or "cs-uri-query" or "c-uri-query" => entry.RequestPath,
                "cs-method" => entry.HttpMethod,
                "sc-status" => entry.StatusCode?.ToString(CultureInfo.InvariantCulture),
                "c-ip" => entry.ClientIp,
                "cs-username" => entry.UserId,
                "c-useragent" or "cs-user-agent" or "cs(user-agent)" => TumLogAttributes.Get(entry, "user_agent"),
                "cs-referer" or "c-referer" => TumLogAttributes.Get(entry, "referer"),
                _ => null
            };

        /// <summary>Reads <c>Attributes["provider"]</c>, falling back to <paramref name="originalFieldName"/>.</summary>
        public static string? GetProviderOrAttribute(TumLogEntry entry, string originalFieldName)
            => TumLogAttributes.Get(entry, "provider")
               ?? TumLogAttributes.Get(entry, originalFieldName);

        /// <summary>Reads <c>Attributes["status"]</c>, falling back to <see cref="TumLogEntry.StatusCode"/>.</summary>
        public static string? GetStatusOrAttribute(TumLogEntry entry)
            => TumLogAttributes.Get(entry, "status")
               ?? entry.StatusCode?.ToString(CultureInfo.InvariantCulture);

        /// <summary>Reads a mapped field as text (null when unset); returns false for unknown fields.</summary>
        public static bool TryGetValue(TumLogEntry entry, string fieldName, out string? value)
        {
            value = null;
            if (!TryResolve(fieldName, out string property))
            {
                return false;
            }

            if (property.StartsWith(AttributePrefix, System.StringComparison.Ordinal))
            {
                string attrKey = property[AttributePrefix.Length..];
                if (string.Equals(attrKey, "status", System.StringComparison.Ordinal))
                {
                    value = GetStatusOrAttribute(entry);
                }
                else if (string.Equals(attrKey, "provider", System.StringComparison.Ordinal))
                {
                    value = GetProviderOrAttribute(entry, fieldName.Trim());
                }
                else if (string.Equals(property, CommandLineProperty, System.StringComparison.Ordinal))
                {
                    value = GetCommandLine(entry);
                }
                else if (string.Equals(property, UserProperty, System.StringComparison.Ordinal))
                {
                    value = GetUser(entry);
                }
                else if (string.Equals(property, ProcessNameProperty, System.StringComparison.Ordinal))
                {
                    value = GetProcessName(entry);
                }
                else if (IsWebField(attrKey))
                {
                    value = GetWebField(entry, attrKey);
                }
                else
                {
                    value = TumLogAttributes.Get(entry, attrKey);
                }
                return true;
            }

            value = property switch
            {
                nameof(TumLogEntry.EventName) => entry.EventName,
                nameof(TumLogEntry.PayloadSanitized) => entry.PayloadSanitized,
                nameof(TumLogEntry.ClientIp) => entry.ClientIp,
                nameof(TumLogEntry.RequestPath) => entry.RequestPath,
                nameof(TumLogEntry.HttpMethod) => entry.HttpMethod,
                nameof(TumLogEntry.StatusCode) => entry.StatusCode?.ToString(CultureInfo.InvariantCulture),
                nameof(TumLogEntry.UserId) => entry.UserId,
                nameof(TumLogEntry.Severity) => entry.Severity,
                nameof(TumLogEntry.StandardAction) => entry.StandardAction,
                nameof(TumLogEntry.ApplicationName) => entry.ApplicationName,
                nameof(TumLogEntry.Environment) => entry.Environment,
                _ => null
            };
            return true;
        }
    }
}
