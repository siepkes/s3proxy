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

import java.io.IOException;
import java.io.InputStream;
import java.nio.channels.Channels;
import java.nio.channels.SeekableByteChannel;
import java.security.GeneralSecurityException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Iterator;
import java.util.List;

import com.google.common.io.ByteStreams;
import com.google.crypto.tink.StreamingAead;

import org.jclouds.blobstore.BlobStore;
import org.jclouds.blobstore.domain.Blob;
import org.jclouds.blobstore.domain.BlobMetadata;
import org.jclouds.blobstore.options.GetOptions;

/**
 * Decrypts a Tink encrypted blob, supporting whole-object reads and efficient
 * partial reads.
 *
 * <p>On construction the trailers are walked from the end of the object to the
 * beginning to reconstruct the list of parts.  Whole-object reads stream each
 * part sequentially through Tink; partial reads use Tink's seekable decrypting
 * channel over the relevant parts so only the required ciphertext segments are
 * fetched from the backend.
 *
 * <p>If the object does not carry a valid Tink trailer it is treated as
 * unencrypted and {@link #isEncrypted()} reports false; callers should then
 * stream the object through unchanged.
 */
public final class TinkBlobDecryption {
    private final StreamingAead streamingAead;
    private final BlobStore blobStore;
    private final String container;
    private final String blobName;
    private final List<Part> parts;
    private final long plaintextSize;
    private final boolean encrypted;

    public TinkBlobDecryption(StreamingAead streamingAead, BlobStore blobStore,
        BlobMetadata meta) throws IOException {
        this.streamingAead = streamingAead;
        this.blobStore = blobStore;
        this.container = meta.getContainer();
        this.blobName = meta.getName();

        long objectSize = meta.getSize() == null ? 0 : meta.getSize();
        if (objectSize < TinkConstants.TINK_TRAILER_SIZE) {
            this.parts = List.of();
            this.plaintextSize = objectSize;
            this.encrypted = false;
            return;
        }

        TinkPartTrailer lastTrailer =
            readTrailer(objectSize - TinkConstants.TINK_TRAILER_SIZE);
        if (!lastTrailer.hasValidMagic()) {
            this.parts = List.of();
            this.plaintextSize = objectSize;
            this.encrypted = false;
            return;
        }

        this.parts = walkParts(objectSize, lastTrailer);
        long total = 0;
        for (Part part : parts) {
            total += part.plaintextSize;
        }
        this.plaintextSize = total;
        this.encrypted = true;
    }

    // Walk the parts from the last trailer to the first, validating structure.
    private List<Part> walkParts(long objectSize, TinkPartTrailer lastTrailer)
            throws IOException {
        var reversed = new ArrayList<Part>();
        long cursor = objectSize;
        TinkPartTrailer trailer = lastTrailer;
        long plaintextStart = 0;

        while (cursor > 0) {
            long ciphertextSize = trailer.getCiphertextSize();
            long trailerStart = cursor - TinkConstants.TINK_TRAILER_SIZE;
            long ciphertextStart = trailerStart - ciphertextSize;
            if (ciphertextSize < 0 || ciphertextStart < 0) {
                throw new IOException(
                    "Corrupt Tink trailer in " + blobName);
            }

            reversed.add(new Part(trailer.getPart(), ciphertextStart,
                ciphertextSize, trailer.getPlaintextSize()));

            cursor = ciphertextStart;
            if (cursor == 0) {
                break;
            }
            trailer =
                readTrailer(cursor - TinkConstants.TINK_TRAILER_SIZE);
            if (!trailer.hasValidMagic()) {
                throw new IOException(
                    "Corrupt or truncated Tink blob: " + blobName);
            }
        }

        Collections.reverse(reversed);

        // Assign cumulative plaintext offsets and validate ascending parts.
        int previousPart = Integer.MIN_VALUE;
        for (Part part : reversed) {
            if (part.partNumber <= previousPart) {
                throw new IOException(
                    "Tink parts are not strictly ascending in " + blobName);
            }
            previousPart = part.partNumber;
            part.plaintextStart = plaintextStart;
            plaintextStart += part.plaintextSize;
        }
        return reversed;
    }

    private TinkPartTrailer readTrailer(long start) throws IOException {
        var options = new GetOptions();
        options.range(start, start + TinkConstants.TINK_TRAILER_SIZE - 1);
        Blob blob = blobStore.getBlob(container, blobName, options);
        if (blob == null) {
            throw new IOException(
                "Encrypted blob disappeared while reading trailer: " +
                    blobName);
        }
        return TinkPartTrailer.readFromBlob(blob);
    }

    public boolean isEncrypted() {
        return encrypted;
    }

    public long getPlaintextSize() {
        return plaintextSize;
    }

    /**
     * Returns the number of plaintext bytes a read for the given range will
     * produce.
     *
     * @param offset the plaintext offset
     * @param length the requested length, or negative to read to the end
     * @return the clamped output length
     */
    public long outputLength(long offset, long length) {
        long from = Math.max(0, Math.min(offset, plaintextSize));
        long to = length < 0 ? plaintextSize :
            Math.min(offset + length, plaintextSize);
        return Math.max(0, to - from);
    }

    /**
     * Opens a decrypted stream for the requested plaintext range.
     *
     * @param offset the plaintext offset (0 to read from the start)
     * @param length the requested length, or negative to read to the end
     * @return the decrypted stream
     * @throws IOException if a stream cannot be opened
     */
    public InputStream openStream(long offset, long length) throws IOException {
        if (!encrypted) {
            throw new IllegalStateException(
                "openStream called on an unencrypted blob");
        }

        if (offset == 0 && length < 0) {
            return openFullStream();
        }
        return openRangeStream(offset, length);
    }

    private InputStream openFullStream() {
        var factories = new ArrayList<PartStreamFactory>(parts.size());
        for (Part part : parts) {
            factories.add(() -> openPartStream(part));
        }
        return new ChainedPartInputStream(factories);
    }

    private InputStream openRangeStream(long offset, long length) {
        long from = Math.max(0, Math.min(offset, plaintextSize));
        long to = length < 0 ? plaintextSize :
            Math.min(offset + length, plaintextSize);

        var factories = new ArrayList<PartStreamFactory>();
        for (Part part : parts) {
            long partStart = part.plaintextStart;
            long partEnd = partStart + part.plaintextSize;
            long overlapFrom = Math.max(from, partStart);
            long overlapTo = Math.min(to, partEnd);
            if (overlapFrom >= overlapTo) {
                continue;
            }
            long inPartOffset = overlapFrom - partStart;
            long inPartLength = overlapTo - overlapFrom;
            factories.add(
                () -> openPartRangeStream(part, inPartOffset, inPartLength));
        }
        return new ChainedPartInputStream(factories);
    }

    // Sequentially decrypt a whole part.
    private InputStream openPartStream(Part part) throws IOException {
        var options = new GetOptions();
        options.range(part.ciphertextStart,
            part.ciphertextStart + part.ciphertextSize - 1);
        Blob blob = blobStore.getBlob(container, blobName, options);
        if (blob == null) {
            throw new IOException(
                "Encrypted blob disappeared while reading part: " + blobName);
        }
        InputStream ciphertext = blob.getPayload().openStream();
        try {
            return streamingAead.newDecryptingStream(ciphertext,
                TinkPartTrailer.associatedData(part.partNumber));
        } catch (GeneralSecurityException e) {
            ciphertext.close();
            throw new IOException("Tink decryption failed for " + blobName, e);
        }
    }

    // Seek into a part and decrypt a sub-range.
    private InputStream openPartRangeStream(Part part, long inPartOffset,
        long inPartLength) throws IOException {
        var ciphertextChannel = new BackendSeekableByteChannel(blobStore,
            container, blobName, part.ciphertextStart, part.ciphertextSize);
        try {
            SeekableByteChannel plaintextChannel =
                streamingAead.newSeekableDecryptingChannel(ciphertextChannel,
                    TinkPartTrailer.associatedData(part.partNumber));
            plaintextChannel.position(inPartOffset);
            return ByteStreams.limit(Channels.newInputStream(plaintextChannel),
                inPartLength);
        } catch (GeneralSecurityException e) {
            ciphertextChannel.close();
            throw new IOException("Tink decryption failed for " + blobName, e);
        }
    }

    private interface PartStreamFactory {
        InputStream open() throws IOException;
    }

    // Concatenates the decrypted part streams, opening each lazily so a read
    // only touches the backend for the parts it actually needs.
    private static final class ChainedPartInputStream extends InputStream {
        private final Iterator<PartStreamFactory> iterator;
        private InputStream current;

        ChainedPartInputStream(List<PartStreamFactory> factories) {
            this.iterator = factories.iterator();
        }

        private boolean advance() throws IOException {
            if (current != null) {
                current.close();
                current = null;
            }
            if (!iterator.hasNext()) {
                return false;
            }
            current = iterator.next().open();
            return true;
        }

        @Override
        public int read() throws IOException {
            while (true) {
                if (current == null && !advance()) {
                    return -1;
                }
                int value = current.read();
                if (value != -1) {
                    return value;
                }
                if (!advance()) {
                    return -1;
                }
            }
        }

        @Override
        public int read(byte[] b, int off, int len) throws IOException {
            if (len == 0) {
                return 0;
            }
            while (true) {
                if (current == null && !advance()) {
                    return -1;
                }
                int read = current.read(b, off, len);
                if (read != -1) {
                    return read;
                }
                if (!advance()) {
                    return -1;
                }
            }
        }

        @Override
        public void close() throws IOException {
            if (current != null) {
                current.close();
                current = null;
            }
        }
    }

    private static final class Part {
        private final int partNumber;
        private final long ciphertextStart;
        private final long ciphertextSize;
        private final long plaintextSize;
        private long plaintextStart;

        Part(int partNumber, long ciphertextStart, long ciphertextSize,
            long plaintextSize) {
            this.partNumber = partNumber;
            this.ciphertextStart = ciphertextStart;
            this.ciphertextSize = ciphertextSize;
            this.plaintextSize = plaintextSize;
        }
    }
}
