// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the Apache License, Version 2.0. See Tum.Log/LICENSE for license information.

using System.Collections.Generic;
using Tum.Trust.Security.Core.Interfaces.Logging;
using Tum.Trust.Security.Core.Models.Logging;

namespace Tum.Trust.Security.Infrastructure.Logging
{
    /// <summary>Thailand: Computer Crime Act s.26 retention, PDPA s.37(4) breach notification and the national ID.</summary>
    public sealed class ThailandJurisdictionPack : IJurisdictionPack
    {
        /// <summary>Computer Crime Act s.26: traffic data is kept at least 90 days.</summary>
        public const int CcaMinRetentionDays = 90;

        /// <summary>PDPA s.37(4): the PDPC Office is notified within 72 hours of becoming aware of a breach.</summary>
        public const int PdpaBreachNotificationHours = 72;

        private static readonly IPiiDetector[] Detectors = { ThaiNationalIdDetector.Instance };

        /// <inheritdoc />
        public string Code => "TH";

        /// <inheritdoc />
        public string Name => "Thailand (CCA s.26, PDPA)";

        /// <inheritdoc />
        public int MinRetentionDays => CcaMinRetentionDays;

        /// <inheritdoc />
        public int? BreachNotificationHours => PdpaBreachNotificationHours;

        /// <inheritdoc />
        public IReadOnlyList<IPiiDetector> PiiDetectors => Detectors;
    }

    /// <summary>Thai national identification number: 13 digits with a Modulo-11 check digit.</summary>
    public sealed class ThaiNationalIdDetector : IPiiDetector
    {
        /// <summary>The shared instance.</summary>
        public static readonly ThaiNationalIdDetector Instance = new();

        private ThaiNationalIdDetector()
        {
        }

        /// <inheritdoc />
        public PiiType Type => PiiType.ThaiNationalId;

        /// <inheritdoc />
        public int MinDigits => 13;

        /// <inheritdoc />
        public string Mask(string text, List<PiiDetectionResult> detections)
            => TumPiiSanitizer.MaskInDigitRuns(text, 13, 13, (digits, offset) =>
            {
                if (!IsValid(digits))
                {
                    return null;
                }

                string masked = $"{digits[0]}-XXXX-XXXXX-XX-{digits[12]}";
                detections.Add(new PiiDetectionResult
                {
                    Type = PiiType.ThaiNationalId,
                    MaskedSnippet = masked,
                    ConfidenceScore = 0.99,
                    CharacterOffset = offset
                });
                return masked;
            });

        /// <summary>Checks the length and the Modulo-11 check digit; dashes are ignored.</summary>
        public static bool IsValid(string nationalId)
        {
            if (string.IsNullOrWhiteSpace(nationalId))
            {
                return false;
            }

            string digits = nationalId.Replace("-", string.Empty).Trim();
            if (digits.Length != 13 || !long.TryParse(digits, out _))
            {
                return false;
            }

            int sum = 0;
            for (int i = 0; i < 12; i++)
            {
                sum += (digits[i] - '0') * (13 - i);
            }

            int remainder = sum % 11;
            int checkDigit = (11 - remainder) % 10;

            return checkDigit == (digits[12] - '0');
        }
    }
}
