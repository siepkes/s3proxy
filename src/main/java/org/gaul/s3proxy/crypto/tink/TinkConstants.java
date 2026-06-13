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

import java.nio.charset.StandardCharsets;

/**
 * Constants describing the on-disk layout of Tink encrypted blobs.
 *
 * <p>Every stored part has the structure {@code [Tink ciphertext][trailer]}.
 * The trailer is a fixed-size block appended after the Tink streaming-AEAD
 * ciphertext so that, given only the final object, the reader can walk the
 * parts from the end to the beginning to reconstruct the part boundaries.
 */
public final class TinkConstants {
    /**
     * Magic prefix identifying a Tink trailer.  It is deliberately different
     * from the built-in {@code s3proxy} delimiter so the two formats can never
     * be confused with one another or with unencrypted data.
     */
    public static final byte[] TINK_MAGIC =
        "S3PXTINK".getBytes(StandardCharsets.UTF_8);

    /** Current trailer format version. */
    public static final short TINK_TRAILER_VERSION = 1;

    /** Total size of the trailer block appended to every part. */
    public static final int TINK_TRAILER_SIZE = 64;

    // Field sizes within the trailer.
    public static final int TINK_MAGIC_LENGTH = 8;
    public static final int TINK_VERSION_LENGTH = 2;
    public static final int TINK_PART_LENGTH = 4;
    public static final int TINK_PLAINTEXT_SIZE_LENGTH = 8;
    public static final int TINK_CIPHERTEXT_SIZE_LENGTH = 8;

    /**
     * Threshold in bytes below which a part is buffered in memory while being
     * encrypted; larger parts spill to a temporary file.  Tink's encryption
     * API is push-based, so a part must be fully written before its exact
     * ciphertext length (required by the backend PUT) is known.
     */
    public static final int TINK_ENCRYPT_MEMORY_THRESHOLD = 1024 * 1024;

    /**
     * User metadata key holding the total plaintext size of a completed blob.
     * Lets {@code HEAD}/{@code list} report the unencrypted size without
     * reading the trailers.
     */
    public static final String METADATA_TINK_PLAINTEXT_SIZE =
        "s3proxy_tink_plaintext_size";

    /** User metadata key holding the number of parts in a completed blob. */
    public static final String METADATA_TINK_PARTS =
        "s3proxy_tink_parts";

    private TinkConstants() {
        throw new AssertionError("Cannot instantiate utility constructor");
    }
}
