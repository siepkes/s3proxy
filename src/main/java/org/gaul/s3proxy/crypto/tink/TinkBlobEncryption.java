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

import java.io.Closeable;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.security.GeneralSecurityException;

import com.google.common.io.ByteSource;
import com.google.common.io.CountingInputStream;
import com.google.common.io.FileBackedOutputStream;
import com.google.crypto.tink.StreamingAead;

/**
 * Encrypts a single part (or a whole single-shot blob) with Tink streaming
 * AEAD and appends a {@link TinkPartTrailer}.
 *
 * <p>Tink's encryption API writes to an {@link OutputStream}, whereas the
 * backend needs a repeatable payload with a known length.  The ciphertext is
 * therefore buffered through a {@link FileBackedOutputStream} (in memory up to a
 * threshold, then a temporary file) so its exact length is known before the
 * upload starts and so the backend may re-read it on retry.  Only ciphertext is
 * ever buffered; plaintext never touches the temporary file.
 *
 * <p>Instances hold a temporary buffer and must be {@link #close() closed} once
 * the payload has been consumed.
 */
public final class TinkBlobEncryption implements Closeable {
    private final FileBackedOutputStream buffer;
    private final ByteSource source;
    private final long plaintextLength;
    private final long encryptedLength;

    private TinkBlobEncryption(FileBackedOutputStream buffer, ByteSource source,
        long plaintextLength, long encryptedLength) {
        this.buffer = buffer;
        this.source = source;
        this.plaintextLength = plaintextLength;
        this.encryptedLength = encryptedLength;
    }

    /**
     * Encrypts the plaintext stream into ciphertext followed by a trailer.
     *
     * @param streamingAead the streaming AEAD primitive
     * @param plaintext the plaintext stream; fully consumed but not closed
     * @param partNumber the part number (1 for a single-shot upload)
     * @return the encrypted part, ready to be turned into a payload
     * @throws IOException if encryption or buffering fails
     */
    public static TinkBlobEncryption encrypt(StreamingAead streamingAead,
        InputStream plaintext, int partNumber) throws IOException {
        var buffer = new FileBackedOutputStream(
            TinkConstants.TINK_ENCRYPT_MEMORY_THRESHOLD, true);
        boolean success = false;
        try {
            var counting = new CountingInputStream(plaintext);
            byte[] associatedData = TinkPartTrailer.associatedData(partNumber);
            try (OutputStream cipherOut =
                     streamingAead.newEncryptingStream(buffer, associatedData)) {
                counting.transferTo(cipherOut);
            } catch (GeneralSecurityException e) {
                throw new IOException("Tink encryption failed", e);
            }

            ByteSource cipherSource = buffer.asByteSource();
            long ciphertextLength = cipherSource.size();
            long plaintextLength = counting.getCount();
            TinkPartTrailer trailer = TinkPartTrailer.create(partNumber,
                plaintextLength, ciphertextLength);
            ByteSource full = ByteSource.concat(cipherSource,
                ByteSource.wrap(trailer.toByteArray()));
            long encryptedLength =
                ciphertextLength + TinkConstants.TINK_TRAILER_SIZE;

            var result = new TinkBlobEncryption(buffer, full, plaintextLength,
                encryptedLength);
            success = true;
            return result;
        } finally {
            if (!success) {
                buffer.reset();
            }
        }
    }

    /** The repeatable ciphertext-plus-trailer byte source. */
    public ByteSource getSource() {
        return source;
    }

    /** The exact plaintext length consumed. */
    public long getPlaintextLength() {
        return plaintextLength;
    }

    /** The exact encrypted length, including the trailer. */
    public long getEncryptedLength() {
        return encryptedLength;
    }

    @Override
    public void close() throws IOException {
        buffer.reset();
    }
}
