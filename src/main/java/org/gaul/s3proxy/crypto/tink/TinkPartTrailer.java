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
import java.util.Arrays;

import org.jclouds.blobstore.domain.Blob;

/**
 * The fixed-size trailer appended after the Tink ciphertext of every part.
 *
 * <p>The trailer is intentionally self-describing: it carries the exact
 * plaintext and ciphertext sizes of its part so a reader can walk the parts of
 * a completed (possibly multipart) blob from the end to the beginning without
 * any out-of-band information.
 */
public final class TinkPartTrailer {
    private final int part;
    private final long plaintextSize;
    private final long ciphertextSize;
    private final short version;
    private final boolean validMagic;

    private TinkPartTrailer(int part, long plaintextSize, long ciphertextSize,
        short version, boolean validMagic) {
        this.part = part;
        this.plaintextSize = plaintextSize;
        this.ciphertextSize = ciphertextSize;
        this.version = version;
        this.validMagic = validMagic;
    }

    /**
     * Creates a trailer for a freshly encrypted part.
     *
     * @param part the part number (1 for a single-shot upload)
     * @param plaintextSize the exact number of plaintext bytes in the part
     * @param ciphertextSize the exact number of Tink ciphertext bytes in the
     *     part, excluding this trailer
     * @return the trailer
     */
    public static TinkPartTrailer create(int part, long plaintextSize,
        long ciphertextSize) {
        return new TinkPartTrailer(part, plaintextSize, ciphertextSize,
            TinkConstants.TINK_TRAILER_VERSION, true);
    }

    /** Serializes the trailer to its fixed-size byte representation. */
    public byte[] toByteArray() {
        ByteBuffer bb = ByteBuffer.allocate(TinkConstants.TINK_TRAILER_SIZE);
        bb.put(TinkConstants.TINK_MAGIC);
        bb.putShort(version);
        bb.putInt(part);
        bb.putLong(plaintextSize);
        bb.putLong(ciphertextSize);
        return bb.array();
    }

    /**
     * Parses a trailer from a fixed-size byte block.  When the magic does not
     * match, the returned trailer reports {@link #hasValidMagic()} as false and
     * its other fields must not be trusted.
     *
     * @param bytes a block of at least {@link TinkConstants#TINK_TRAILER_SIZE}
     *     bytes
     * @return the parsed trailer
     */
    public static TinkPartTrailer parse(byte[] bytes) {
        if (bytes.length < TinkConstants.TINK_TRAILER_SIZE) {
            return new TinkPartTrailer(0, 0, 0, (short) 0, false);
        }

        ByteBuffer bb = ByteBuffer.wrap(bytes);
        byte[] magic = new byte[TinkConstants.TINK_MAGIC_LENGTH];
        bb.get(magic);
        boolean valid = Arrays.equals(magic, TinkConstants.TINK_MAGIC);
        if (!valid) {
            return new TinkPartTrailer(0, 0, 0, (short) 0, false);
        }

        short version = bb.getShort();
        int part = bb.getInt();
        long plaintextSize = bb.getLong();
        long ciphertextSize = bb.getLong();
        return new TinkPartTrailer(part, plaintextSize, ciphertextSize, version,
            true);
    }

    /**
     * Reads and parses the trailer contained in the payload of the given blob.
     *
     * @param blob a blob whose payload is exactly the trailer bytes
     * @return the parsed trailer
     * @throws IOException if the payload cannot be read
     */
    public static TinkPartTrailer readFromBlob(Blob blob) throws IOException {
        try (InputStream is = blob.getPayload().openStream()) {
            return parse(is.readAllBytes());
        }
    }

    /**
     * Returns the associated data that binds a part's ciphertext to its part
     * number.  The same value must be supplied at encryption and decryption
     * time, providing domain separation between parts.
     *
     * @param part the part number
     * @return the associated data bytes
     */
    public static byte[] associatedData(int part) {
        return ByteBuffer.allocate(Integer.BYTES).putInt(part).array();
    }

    public boolean hasValidMagic() {
        return validMagic;
    }

    public int getPart() {
        return part;
    }

    public long getPlaintextSize() {
        return plaintextSize;
    }

    public long getCiphertextSize() {
        return ciphertextSize;
    }

    public short getVersion() {
        return version;
    }
}
