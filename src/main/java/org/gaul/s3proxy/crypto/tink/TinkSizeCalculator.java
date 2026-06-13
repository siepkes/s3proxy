/*
 * Copyright 2014-2025 Andrew Gaul <andrew@gaul.org>
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * https://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package org.gaul.s3proxy.crypto.tink;

import java.security.GeneralSecurityException;

import com.google.crypto.tink.streamingaead.AesCtrHmacStreamingParameters;
import com.google.crypto.tink.streamingaead.AesGcmHkdfStreamingParameters;
import com.google.crypto.tink.streamingaead.StreamingAeadParameters;

/**
 * Computes the relationship between plaintext and ciphertext sizes for a Tink
 * streaming AEAD key.
 *
 * <p>The Tink streaming ciphertext format is fully deterministic: a header
 * followed by a sequence of equally sized ciphertext segments, each carrying a
 * fixed-size authentication tag.  Knowing the header length, tag length and
 * segment size therefore lets us compute the exact ciphertext length for any
 * plaintext length and, by inversion, recover the plaintext length from a
 * ciphertext length.
 *
 * <p>These figures are used only for advisory purposes (advertising a maximum
 * multipart part size and reporting in-progress part sizes).  Authoritative
 * sizes are always taken from the trailers written next to the ciphertext, so a
 * discrepancy here can never corrupt data.
 */
public final class TinkSizeCalculator {
    /** The nonce prefix length used by the Tink streaming formats. */
    private static final int NONCE_PREFIX_LENGTH = 7;
    private static final int GCM_TAG_LENGTH = 16;

    private final int headerLength;
    private final int tagLength;
    private final int ciphertextSegmentSize;

    TinkSizeCalculator(int headerLength, int tagLength,
        int ciphertextSegmentSize) {
        if (headerLength <= 0 || tagLength <= 0 ||
            ciphertextSegmentSize <= headerLength + tagLength) {
            throw new IllegalArgumentException(
                "Invalid Tink streaming parameters");
        }
        this.headerLength = headerLength;
        this.tagLength = tagLength;
        this.ciphertextSegmentSize = ciphertextSegmentSize;
    }

    /**
     * Derives a calculator from a streaming AEAD key's parameters.
     *
     * @param parameters the primary key's parameters
     * @return a calculator for the parameters
     * @throws GeneralSecurityException if the parameter type is not a supported
     *     streaming AEAD type
     */
    public static TinkSizeCalculator fromParameters(
        StreamingAeadParameters parameters) throws GeneralSecurityException {
        if (parameters instanceof AesGcmHkdfStreamingParameters) {
            var p = (AesGcmHkdfStreamingParameters) parameters;
            int header = 1 + p.getDerivedAesGcmKeySizeBytes() +
                NONCE_PREFIX_LENGTH;
            return new TinkSizeCalculator(header, GCM_TAG_LENGTH,
                p.getCiphertextSegmentSizeBytes());
        } else if (parameters instanceof AesCtrHmacStreamingParameters) {
            var p = (AesCtrHmacStreamingParameters) parameters;
            int header = 1 + p.getDerivedKeySizeBytes() + NONCE_PREFIX_LENGTH;
            return new TinkSizeCalculator(header, p.getHmacTagSizeBytes(),
                p.getCiphertextSegmentSizeBytes());
        }
        throw new GeneralSecurityException(
            "Unsupported Tink streaming AEAD parameters: " +
                parameters.getClass().getName());
    }

    /**
     * Returns the exact ciphertext length Tink produces for the given plaintext
     * length, excluding the trailer.
     *
     * @param plaintextLength the plaintext length, must be non-negative
     * @return the ciphertext length
     */
    public long ciphertextLength(long plaintextLength) {
        if (plaintextLength < 0) {
            throw new IllegalArgumentException(
                "plaintextLength must be non-negative");
        }
        long firstSegment = (long) ciphertextSegmentSize - headerLength -
            tagLength;
        if (plaintextLength <= firstSegment) {
            return (long) headerLength + plaintextLength + tagLength;
        }
        long otherSegment = (long) ciphertextSegmentSize - tagLength;
        long rest = plaintextLength - firstSegment;
        long fullSegments = rest / otherSegment;
        long lastChunk = rest % otherSegment;
        long total = (long) ciphertextSegmentSize * (1 + fullSegments);
        if (lastChunk > 0) {
            total += lastChunk + tagLength;
        }
        return total;
    }

    /**
     * Recovers the plaintext length from a ciphertext length (excluding the
     * trailer) by inverting {@link #ciphertextLength(long)}.
     *
     * @param ciphertextLength the ciphertext length
     * @return the plaintext length, or the closest length that does not exceed
     *     the ciphertext length when there is no exact match
     */
    public long plaintextLength(long ciphertextLength) {
        return largestPlaintextAtMost(ciphertextLength);
    }

    /**
     * Returns the largest plaintext length whose ciphertext (plus the trailer)
     * fits within {@code maxCiphertextWithTrailer}.
     *
     * @param maxCiphertextWithTrailer the ciphertext budget including the
     *     trailer
     * @return the maximum plaintext length, never negative
     */
    public long maxPlaintextForCiphertext(long maxCiphertextWithTrailer) {
        long budget = maxCiphertextWithTrailer -
            TinkConstants.TINK_TRAILER_SIZE;
        if (budget <= headerLength + tagLength) {
            return 0;
        }
        return largestPlaintextAtMost(budget);
    }

    private long largestPlaintextAtMost(long ciphertextBudget) {
        // ciphertextLength is strictly increasing, so binary search the
        // largest plaintext length whose ciphertext does not exceed the budget.
        long low = 0;
        long high = ciphertextBudget;
        while (low < high) {
            long mid = low + (high - low + 1) / 2;
            if (ciphertextLength(mid) <= ciphertextBudget) {
                low = mid;
            } else {
                high = mid - 1;
            }
        }
        return low;
    }
}
