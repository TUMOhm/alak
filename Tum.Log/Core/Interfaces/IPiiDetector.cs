// Copyright (c) 2026 TUM Trust Security. All rights reserved.
// Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
// Licensed under the Apache License, Version 2.0. See Tum.Log/LICENSE for license information.

using System.Collections.Generic;
using Tum.Trust.Security.Core.Models.Logging;

namespace Tum.Trust.Security.Core.Interfaces.Logging
{
    /// <summary>
    /// Recognizes and masks one kind of national identifier. Supplied by an <see cref="IJurisdictionPack"/>.
    /// Implementations are shared between threads.
    /// </summary>
    public interface IPiiDetector
    {
        /// <summary>
        /// The reported type. Its masking switch in <see cref="TumLogOptions"/> applies; a type without a switch
        /// (<see cref="PiiType.NationalId"/>) is masked whenever automatic masking is on.
        /// </summary>
        PiiType Type { get; }

        /// <summary>Text with fewer ASCII digits than this cannot match, so the detector is not run on it.</summary>
        int MinDigits { get; }

        /// <summary>
        /// Returns the text with every match masked, adding one detection for each. The text comes after the built-in
        /// masks, with fullwidth ASCII characters folded and format characters (zero-width) removed: write patterns for
        /// that form. <see cref="PiiDetectionResult.CharacterOffset"/> is a position in that text. The method also runs on
        /// the snippets of earlier detections. A <c>RegexMatchTimeoutException</c> is retried once and then
        /// fails the whole sanitization (nothing is returned unmasked).
        /// </summary>
        /// <param name="text">Text to mask.</param>
        /// <param name="detections">Receives one entry per masked value.</param>
        string Mask(string text, List<PiiDetectionResult> detections);
    }
}
