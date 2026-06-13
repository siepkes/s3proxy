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
import java.nio.ByteBuffer;
import java.nio.channels.ClosedChannelException;
import java.nio.channels.NonWritableChannelException;
import java.nio.channels.SeekableByteChannel;

import org.jclouds.blobstore.BlobStore;
import org.jclouds.blobstore.domain.Blob;
import org.jclouds.blobstore.options.GetOptions;

/**
 * A read-only {@link SeekableByteChannel} over a fixed byte window of a backend
 * blob.  Reads are served by issuing ranged GETs against the backend, which
 * lets Tink's seekable decrypting channel fetch only the ciphertext segments it
 * needs to satisfy a partial read instead of downloading the whole object.
 */
final class BackendSeekableByteChannel implements SeekableByteChannel {
    private final BlobStore blobStore;
    private final String container;
    private final String blobName;
    private final long windowStart;
    private final long windowLength;
    private long position;
    private boolean open = true;

    BackendSeekableByteChannel(BlobStore blobStore, String container,
        String blobName, long windowStart, long windowLength) {
        this.blobStore = blobStore;
        this.container = container;
        this.blobName = blobName;
        this.windowStart = windowStart;
        this.windowLength = windowLength;
    }

    @Override
    public int read(ByteBuffer dst) throws IOException {
        if (!open) {
            throw new ClosedChannelException();
        }
        if (position >= windowLength) {
            return -1;
        }
        int want = dst.remaining();
        if (want == 0) {
            return 0;
        }

        long remaining = windowLength - position;
        int toRead = (int) Math.min(want, remaining);
        long absStart = windowStart + position;
        long absEnd = absStart + toRead - 1;

        var options = new GetOptions();
        options.range(absStart, absEnd);
        Blob blob = blobStore.getBlob(container, blobName, options);
        if (blob == null) {
            throw new IOException(
                "Encrypted blob disappeared during ranged read: " + blobName);
        }

        int read = 0;
        try (InputStream is = blob.getPayload().openStream()) {
            byte[] buffer = new byte[toRead];
            int offset = 0;
            int n;
            while (offset < toRead &&
                (n = is.read(buffer, offset, toRead - offset)) != -1) {
                offset += n;
            }
            dst.put(buffer, 0, offset);
            read = offset;
        }

        if (read == 0) {
            // The backend returned nothing for a non-empty in-window request;
            // signal EOF rather than spin so Tink fails predictably.
            return -1;
        }
        position += read;
        return read;
    }

    @Override
    public int write(ByteBuffer src) {
        throw new NonWritableChannelException();
    }

    @Override
    public long position() {
        return position;
    }

    @Override
    public SeekableByteChannel position(long newPosition) {
        if (newPosition < 0) {
            throw new IllegalArgumentException(
                "position must be non-negative");
        }
        this.position = newPosition;
        return this;
    }

    @Override
    public long size() {
        return windowLength;
    }

    @Override
    public SeekableByteChannel truncate(long size) {
        throw new NonWritableChannelException();
    }

    @Override
    public boolean isOpen() {
        return open;
    }

    @Override
    public void close() {
        open = false;
    }
}
