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

package org.gaul.s3proxy;

import java.io.IOException;
import java.io.InputStream;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Properties;

import com.google.common.collect.ImmutableSet;
import com.google.common.hash.Hashing;
import com.google.common.io.ByteSource;
import com.google.common.net.HttpHeaders;
import com.google.crypto.tink.StreamingAead;

import org.gaul.s3proxy.crypto.Constants;
import org.gaul.s3proxy.crypto.tink.TinkBlobDecryption;
import org.gaul.s3proxy.crypto.tink.TinkBlobEncryption;
import org.gaul.s3proxy.crypto.tink.TinkConstants;
import org.gaul.s3proxy.crypto.tink.TinkKeysetLoader;
import org.gaul.s3proxy.crypto.tink.TinkSizeCalculator;
import org.jclouds.blobstore.BlobStore;
import org.jclouds.blobstore.domain.Blob;
import org.jclouds.blobstore.domain.BlobAccess;
import org.jclouds.blobstore.domain.BlobBuilder;
import org.jclouds.blobstore.domain.BlobMetadata;
import org.jclouds.blobstore.domain.MultipartPart;
import org.jclouds.blobstore.domain.MultipartUpload;
import org.jclouds.blobstore.domain.MutableBlobMetadata;
import org.jclouds.blobstore.domain.PageSet;
import org.jclouds.blobstore.domain.StorageMetadata;
import org.jclouds.blobstore.domain.internal.MutableBlobMetadataImpl;
import org.jclouds.blobstore.domain.internal.PageSetImpl;
import org.jclouds.blobstore.options.CopyOptions;
import org.jclouds.blobstore.options.GetOptions;
import org.jclouds.blobstore.options.ListContainerOptions;
import org.jclouds.blobstore.options.PutOptions;
import org.jclouds.blobstore.util.ForwardingBlobStore;
import org.jclouds.io.ContentMetadata;
import org.jclouds.io.MutableContentMetadata;
import org.jclouds.io.Payload;
import org.jclouds.io.Payloads;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * A {@link ForwardingBlobStore} that transparently encrypts blobs with Google
 * Tink streaming AEAD.  It is an alternative to {@link EncryptedBlobStore} and
 * is selected with {@code s3proxy.encrypted-blobstore-type=tink}.
 *
 * <p>Each stored part has the layout {@code [Tink ciphertext][trailer]}; a
 * single-shot upload is stored as one part numbered 1, while a multipart upload
 * stores one such part per uploaded part.  Reads walk the trailers from the end
 * of the object to reconstruct the parts, then stream each part through Tink for
 * whole-object reads or use Tink's seekable channel for partial reads.
 */
@SuppressWarnings("UnstableApiUsage")
public final class TinkEncryptedBlobStore extends ForwardingBlobStore {
    /** Conservative ciphertext overhead used when sizing is unavailable. */
    private static final long FALLBACK_PART_OVERHEAD = 1024L * 1024L;

    private final Logger logger =
        LoggerFactory.getLogger(TinkEncryptedBlobStore.class);
    private final StreamingAead streamingAead;
    private final TinkSizeCalculator sizeCalculator;

    private TinkEncryptedBlobStore(BlobStore blobStore, Properties properties) {
        super(blobStore);

        String keysetPath = properties.getProperty(
            S3ProxyConstants.PROPERTY_ENCRYPTED_BLOBSTORE_TINK_KEYSET);
        String kmsKeyUri = properties.getProperty(
            S3ProxyConstants.PROPERTY_ENCRYPTED_BLOBSTORE_TINK_KMS_KEY_URI);
        String kmsCredentials = properties.getProperty(
            S3ProxyConstants.PROPERTY_ENCRYPTED_BLOBSTORE_TINK_KMS_CREDENTIALS);

        TinkKeysetLoader.Loaded loaded =
            TinkKeysetLoader.load(keysetPath, kmsKeyUri, kmsCredentials);
        this.streamingAead = loaded.getStreamingAead();
        this.sizeCalculator = loaded.getSizeCalculator();
    }

    static BlobStore newTinkEncryptedBlobStore(BlobStore blobStore,
        Properties properties) {
        return new TinkEncryptedBlobStore(blobStore, properties);
    }

    // -------------------------------------------------------------------
    // Name and metadata helpers (format-independent, mirrors the built-in
    // EncryptedBlobStore so both encryption types behave consistently).
    // -------------------------------------------------------------------

    private boolean isEncrypted(String blobName) {
        return blobName.endsWith(Constants.S3_ENC_SUFFIX);
    }

    private boolean isEncrypted(BlobMetadata blobMeta) {
        return isEncrypted(blobMeta.getName());
    }

    private boolean isMultipartStub(BlobMetadata blobMeta) {
        return blobMeta.getUserMetadata()
            .containsKey(Constants.METADATA_IS_ENCRYPTED_MULTIPART);
    }

    private String blobNameWithSuffix(String name) {
        return name + Constants.S3_ENC_SUFFIX;
    }

    private String blobNameWithSuffix(String container, String name) {
        String nameWithSuffix = blobNameWithSuffix(name);
        if (delegate().blobExists(container, nameWithSuffix)) {
            name = nameWithSuffix;
        }
        return name;
    }

    private MutableBlobMetadata setEncryptedSuffix(BlobMetadata blobMeta) {
        var bm = new MutableBlobMetadataImpl(blobMeta);
        if (blobMeta.getName() != null && !isEncrypted(blobMeta.getName())) {
            bm.setName(blobNameWithSuffix(blobMeta.getName()));
        }
        return bm;
    }

    private String removeEncryptedSuffix(String blobName) {
        return blobName.substring(0,
            blobName.length() - Constants.S3_ENC_SUFFIX.length());
    }

    private MutableBlobMetadata removeEncryptedSuffix(BlobMetadata blobMeta) {
        var bm = new MutableBlobMetadataImpl(blobMeta);
        if (isEncrypted(bm.getName())) {
            bm.setName(removeEncryptedSuffix(bm.getName()));
        }
        return bm;
    }

    private String getBlobStoreType() {
        return delegate().getContext().unwrap().getProviderMetadata().getId();
    }

    private boolean multipartRequiresStub() {
        return Quirks.MULTIPART_REQUIRES_STUB.contains(getBlobStoreType());
    }

    private String generateUploadId(String container, String blobName) {
        String path = container + "/" + blobName;
        @SuppressWarnings("deprecation")
        var hash = Hashing.md5();
        return hash.hashBytes(path.getBytes(StandardCharsets.UTF_8)).toString();
    }

    // -------------------------------------------------------------------
    // Encryption / decryption
    // -------------------------------------------------------------------

    private TinkBlobEncryption encrypt(InputStream plaintext, int partNumber)
            throws IOException {
        return TinkBlobEncryption.encrypt(streamingAead, plaintext, partNumber);
    }

    // Build the blob that is stored on the backend.
    private Blob encryptedBlob(String container, Blob sourceBlob,
        ByteSource source, long encryptedLength, long plaintextSize,
        int parts) {
        BlobMetadata blobMeta = sourceBlob.getMetadata();
        ContentMetadata contentMeta = blobMeta.getContentMetadata();

        Map<String, String> userMetadata =
            new HashMap<>(blobMeta.getUserMetadata());
        userMetadata.put(TinkConstants.METADATA_TINK_PLAINTEXT_SIZE,
            Long.toString(plaintextSize));
        userMetadata.put(TinkConstants.METADATA_TINK_PARTS,
            Integer.toString(parts));

        String name = isEncrypted(blobMeta.getName()) ? blobMeta.getName() :
            blobNameWithSuffix(blobMeta.getName());

        Blob ciphered = blobBuilder(container)
            .name(name)
            .type(blobMeta.getType())
            .tier(blobMeta.getTier())
            .userMetadata(userMetadata)
            .payload(source)
            .cacheControl(contentMeta.getCacheControl())
            .contentDisposition(contentMeta.getContentDisposition())
            .contentEncoding(contentMeta.getContentEncoding())
            .contentLanguage(contentMeta.getContentLanguage())
            .contentLength(encryptedLength)
            .contentType(contentMeta.getContentType())
            .build();

        ciphered.getMetadata().setUri(blobMeta.getUri());
        ciphered.getMetadata().setETag(blobMeta.getETag());
        ciphered.getMetadata().setLastModified(blobMeta.getLastModified());
        ciphered.getMetadata().setPublicUri(blobMeta.getPublicUri());
        ciphered.getMetadata().setContainer(blobMeta.getContainer());
        return ciphered;
    }

    // Build the decrypted blob that is returned to the client.
    private Blob decryptedBlob(String container, BlobMetadata sourceMeta,
        InputStream plaintext, long plaintextLength) {
        ContentMetadata contentMeta = sourceMeta.getContentMetadata();

        Map<String, String> userMetadata =
            new HashMap<>(sourceMeta.getUserMetadata());
        userMetadata.remove(TinkConstants.METADATA_TINK_PLAINTEXT_SIZE);
        userMetadata.remove(TinkConstants.METADATA_TINK_PARTS);

        String name = isEncrypted(sourceMeta.getName()) ?
            removeEncryptedSuffix(sourceMeta.getName()) : sourceMeta.getName();

        Blob decrypted = blobBuilder(container)
            .name(name)
            .type(sourceMeta.getType())
            .tier(sourceMeta.getTier())
            .userMetadata(userMetadata)
            .payload(plaintext)
            .cacheControl(contentMeta.getCacheControl())
            .contentDisposition(contentMeta.getContentDisposition())
            .contentEncoding(contentMeta.getContentEncoding())
            .contentLanguage(contentMeta.getContentLanguage())
            .contentLength(plaintextLength)
            .contentType(contentMeta.getContentType())
            .build();

        decrypted.getMetadata().setUri(sourceMeta.getUri());
        decrypted.getMetadata().setETag(sourceMeta.getETag());
        decrypted.getMetadata().setLastModified(sourceMeta.getLastModified());
        decrypted.getMetadata().setSize(plaintextLength);
        decrypted.getMetadata().setPublicUri(sourceMeta.getPublicUri());
        decrypted.getMetadata().setContainer(sourceMeta.getContainer());
        return decrypted;
    }

    private MutableBlobMetadata calculateBlobSize(BlobMetadata suffixedMeta) {
        long plaintextSize;
        String sizeMeta = suffixedMeta.getUserMetadata()
            .get(TinkConstants.METADATA_TINK_PLAINTEXT_SIZE);
        if (sizeMeta != null) {
            plaintextSize = Long.parseLong(sizeMeta);
        } else {
            try {
                var decryption = new TinkBlobDecryption(streamingAead,
                    delegate(), suffixedMeta);
                plaintextSize = decryption.isEncrypted() ?
                    decryption.getPlaintextSize() : suffixedMeta.getSize();
            } catch (IOException e) {
                throw new UncheckedIOException(
                    "Failed to determine Tink blob size", e);
            }
        }

        MutableBlobMetadata mbm = removeEncryptedSuffix(suffixedMeta);
        mbm.getUserMetadata()
            .remove(TinkConstants.METADATA_TINK_PLAINTEXT_SIZE);
        mbm.getUserMetadata().remove(TinkConstants.METADATA_TINK_PARTS);
        mbm.setSize(plaintextSize);
        mbm.getContentMetadata().setContentLength(plaintextSize);
        return mbm;
    }

    private PageSet<? extends StorageMetadata> filteredList(String container,
        PageSet<? extends StorageMetadata> pageSet) {
        var builder = ImmutableSet.<StorageMetadata>builder();
        for (StorageMetadata sm : pageSet) {
            if (sm instanceof BlobMetadata && isEncrypted(sm.getName())) {
                var bm = (BlobMetadata) sm;
                if (isMultipartStub(bm)) {
                    builder.add(bm);
                } else if (bm.getUserMetadata()
                        .containsKey(TinkConstants.METADATA_TINK_PLAINTEXT_SIZE)) {
                    builder.add(calculateBlobSize(bm));
                } else if (container != null) {
                    // List response lacks the size hint; HEAD the blob to
                    // recover it (matching the built-in encryption behavior).
                    BlobMetadata head =
                        delegate().blobMetadata(container, bm.getName());
                    builder.add(head != null ? calculateBlobSize(head) :
                        removeEncryptedSuffix(bm));
                } else {
                    builder.add(removeEncryptedSuffix(bm));
                }
            } else {
                builder.add(sm);
            }
        }

        String marker = pageSet.getNextMarker();
        if (marker != null && isEncrypted(marker)) {
            marker = removeEncryptedSuffix(marker);
        }
        return new PageSetImpl<>(builder.build(), marker);
    }

    // -------------------------------------------------------------------
    // BlobStore overrides
    // -------------------------------------------------------------------

    @Override
    public String putBlob(String containerName, Blob blob) {
        return putBlobEncrypted(containerName, blob, null);
    }

    @Override
    public String putBlob(String containerName, Blob blob,
        PutOptions putOptions) {
        return putBlobEncrypted(containerName, blob, putOptions);
    }

    private String putBlobEncrypted(String containerName, Blob blob,
        PutOptions putOptions) {
        try (InputStream plaintext = blob.getPayload().openStream();
             TinkBlobEncryption encryption = encrypt(plaintext, 1)) {
            Blob ciphered = encryptedBlob(containerName, blob,
                encryption.getSource(), encryption.getEncryptedLength(),
                encryption.getPlaintextLength(), 1);
            return putOptions == null ?
                delegate().putBlob(containerName, ciphered) :
                delegate().putBlob(containerName, ciphered, putOptions);
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    @Override
    public Blob getBlob(String containerName, String blobName) {
        return getBlob(containerName, blobName, new GetOptions());
    }

    @Override
    public Blob getBlob(String containerName, String blobName,
        GetOptions getOptions) {
        String suffixedName = blobNameWithSuffix(blobName);
        BlobMetadata meta = delegate().blobMetadata(containerName, suffixedName);

        // No encrypted object exists; serve the plain object if present.
        if (meta == null) {
            return delegate().getBlob(containerName, blobName, getOptions);
        }

        try {
            var decryption =
                new TinkBlobDecryption(streamingAead, delegate(), meta);
            if (!decryption.isEncrypted()) {
                Blob raw =
                    delegate().getBlob(containerName, suffixedName, getOptions);
                if (raw != null) {
                    raw.getMetadata().setName(blobName);
                }
                return raw;
            }

            long total = decryption.getPlaintextSize();
            long offset = 0;
            long length = -1;
            boolean hasRange = !getOptions.getRanges().isEmpty();
            if (hasRange) {
                long[] range = parseRange(getOptions.getRanges().get(0), total);
                offset = range[0];
                length = range[1];
            }

            InputStream plaintext = decryption.openStream(offset, length);
            long outputLength = decryption.outputLength(offset, length);
            Blob decrypted =
                decryptedBlob(containerName, meta, plaintext, outputLength);

            if (hasRange) {
                long from = offset;
                long to = outputLength == 0 ? offset : offset + outputLength - 1;
                decrypted.getAllHeaders().put(HttpHeaders.CONTENT_RANGE,
                    "bytes " + from + "-" + to + "/" + total);
            }
            return decrypted;
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    // Translate an S3 range into a plaintext (offset, length) pair, where a
    // negative length means "read to the end".
    private long[] parseRange(String range, long total) {
        String[] parts = range.split("-", 2);
        if (parts[0].isEmpty()) {
            // suffix (tail) range: the last N bytes
            long n = Long.parseLong(parts[1]);
            if (n > total) {
                n = total;
            }
            return new long[] {total - n, n};
        } else if (parts[1].isEmpty()) {
            // from an offset to the end
            return new long[] {Long.parseLong(parts[0]), -1};
        } else {
            long offset = Long.parseLong(parts[0]);
            long end = Long.parseLong(parts[1]);
            return new long[] {offset, end - offset + 1};
        }
    }

    @Override
    public String copyBlob(String fromContainer, String fromName,
        String toContainer, String toName, CopyOptions options) {
        // Copy the whole encrypted object (ciphertext plus trailers) verbatim;
        // the ciphertext is independent of the blob name.
        String blobName = blobNameWithSuffix(fromName);
        if (delegate().blobExists(fromContainer, blobName)) {
            fromName = blobName;
            toName = blobNameWithSuffix(toName);
        }
        return delegate().copyBlob(fromContainer, fromName, toContainer, toName,
            options);
    }

    @Override
    public void removeBlob(String container, String name) {
        delegate().removeBlob(container, blobNameWithSuffix(container, name));
    }

    @Override
    public void removeBlobs(String container, Iterable<String> names) {
        List<String> filteredNames = new ArrayList<>();
        for (String name : names) {
            filteredNames.add(blobNameWithSuffix(container, name));
        }
        delegate().removeBlobs(container, filteredNames);
    }

    @Override
    public BlobAccess getBlobAccess(String container, String name) {
        return delegate().getBlobAccess(container,
            blobNameWithSuffix(container, name));
    }

    @Override
    public void setBlobAccess(String container, String name,
        BlobAccess access) {
        delegate().setBlobAccess(container, blobNameWithSuffix(container, name),
            access);
    }

    @Override
    public boolean blobExists(String container, String name) {
        return delegate().blobExists(container,
            blobNameWithSuffix(container, name));
    }

    @Override
    public PageSet<? extends StorageMetadata> list() {
        return filteredList(null, delegate().list());
    }

    @Override
    public PageSet<? extends StorageMetadata> list(String container) {
        return filteredList(container, delegate().list(container));
    }

    @Override
    public PageSet<? extends StorageMetadata> list(String container,
        ListContainerOptions options) {
        return filteredList(container, delegate().list(container, options));
    }

    @Override
    public BlobMetadata blobMetadata(String container, String name) {
        name = blobNameWithSuffix(container, name);
        BlobMetadata blobMetadata = delegate().blobMetadata(container, name);
        if (blobMetadata != null && isEncrypted(blobMetadata) &&
            !isMultipartStub(blobMetadata)) {
            blobMetadata = calculateBlobSize(blobMetadata);
        }
        return blobMetadata;
    }

    // -------------------------------------------------------------------
    // Multipart upload
    // -------------------------------------------------------------------

    @Override
    public MultipartUpload initiateMultipartUpload(String container,
        BlobMetadata blobMetadata, PutOptions options) {
        MutableBlobMetadata mbm = setEncryptedSuffix(blobMetadata);

        MultipartUpload mpu =
            delegate().initiateMultipartUpload(container, mbm, options);

        if (multipartRequiresStub()) {
            mbm.getUserMetadata()
                .put(Constants.METADATA_IS_ENCRYPTED_MULTIPART, "true");

            if (getBlobStoreType().equals("azureblob")) {
                delegate().uploadMultipartPart(mpu, 0,
                    Payloads.newStringPayload("dummy"));
                String uploadId = generateUploadId(container, mbm.getName());
                mpu = MultipartUpload.create(mpu.containerName(),
                    mpu.blobName(), uploadId, mpu.blobMetadata(), options);
            } else if (getBlobStoreType().equals("google-cloud-storage")) {
                mbm.getUserMetadata()
                    .put(Constants.METADATA_MULTIPART_KEY, mbm.getName());
                String uploadId = generateUploadId(container, mbm.getName());
                BlobBuilder builder =
                    blobBuilder(Constants.MPU_FOLDER + uploadId)
                        .payload("")
                        .userMetadata(mbm.getUserMetadata());
                delegate().putBlob(container, builder.build(), options);
                mpu = MultipartUpload.create(mpu.containerName(),
                    mpu.blobName(), uploadId, mpu.blobMetadata(), options);
            }
        }

        return mpu;
    }

    @Override
    public List<MultipartUpload> listMultipartUploads(String container) {
        List<MultipartUpload> mpus = new ArrayList<>();

        if (getBlobStoreType().equals("google-cloud-storage")) {
            var options = new ListContainerOptions();
            PageSet<? extends StorageMetadata> mpuList =
                delegate().list(container,
                    options.prefix(Constants.MPU_FOLDER));
            for (StorageMetadata blob : mpuList) {
                Map<String, String> meta = blob.getUserMetadata();
                if (meta.containsKey(Constants.METADATA_MULTIPART_KEY)) {
                    String blobName =
                        meta.get(Constants.METADATA_MULTIPART_KEY);
                    String uploadId = blob.getName()
                        .substring(blob.getName().lastIndexOf("/") + 1);
                    mpus.add(MultipartUpload.create(container, blobName,
                        uploadId, null, null));
                }
            }
        } else {
            mpus = delegate().listMultipartUploads(container);
        }

        List<MultipartUpload> filtered = new ArrayList<>();
        for (MultipartUpload mpu : mpus) {
            String blobName = mpu.blobName();
            if (isEncrypted(blobName)) {
                blobName = removeEncryptedSuffix(mpu.blobName());
                String uploadId = mpu.id();
                if (getBlobStoreType().equals("azureblob")) {
                    uploadId = generateUploadId(container, mpu.blobName());
                }
                filtered.add(MultipartUpload.create(mpu.containerName(),
                    blobName, uploadId, mpu.blobMetadata(), mpu.putOptions()));
            } else {
                filtered.add(mpu);
            }
        }
        return filtered;
    }

    @Override
    public List<MultipartPart> listMultipartUpload(MultipartUpload mpu) {
        mpu = filterMultipartUpload(mpu);
        List<MultipartPart> parts = delegate().listMultipartUpload(mpu);
        List<MultipartPart> filteredParts = new ArrayList<>();
        for (MultipartPart part : parts) {
            if (getBlobStoreType().equals("azureblob") &&
                part.partNumber() == 0) {
                continue;
            }
            filteredParts.add(MultipartPart.create(
                part.partNumber(),
                plaintextPartSize(part.partSize()),
                part.partETag(),
                part.lastModified()));
        }
        return filteredParts;
    }

    // Convert a stored (ciphertext) part size into its plaintext size.  This is
    // advisory; authoritative sizes always come from the trailers.
    private long plaintextPartSize(long encryptedPartSize) {
        long ciphertextOnly =
            encryptedPartSize - TinkConstants.TINK_TRAILER_SIZE;
        if (ciphertextOnly < 0) {
            return encryptedPartSize;
        }
        if (sizeCalculator != null) {
            return sizeCalculator.plaintextLength(ciphertextOnly);
        }
        return ciphertextOnly;
    }

    @Override
    public MultipartPart uploadMultipartPart(MultipartUpload mpu,
        int partNumber, Payload payload) {
        mpu = filterMultipartUpload(mpu);
        try (InputStream plaintext = payload.openStream();
             TinkBlobEncryption encryption = encrypt(plaintext, partNumber)) {
            Payload ciphered =
                Payloads.newByteSourcePayload(encryption.getSource());
            MutableContentMetadata contentMetadata =
                ciphered.getContentMetadata();
            contentMetadata.setContentLength(encryption.getEncryptedLength());
            contentMetadata.setContentMD5((com.google.common.hash.HashCode)
                null);
            ciphered.setSensitive(payload.isSensitive());
            return delegate().uploadMultipartPart(mpu, partNumber, ciphered);
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    private MultipartUpload filterMultipartUpload(MultipartUpload mpu) {
        MutableBlobMetadata mbm = null;
        if (mpu.blobMetadata() != null) {
            mbm = setEncryptedSuffix(mpu.blobMetadata());
        }
        String blobName = mpu.blobName();
        if (!isEncrypted(blobName)) {
            blobName = blobNameWithSuffix(blobName);
        }
        return MultipartUpload.create(mpu.containerName(), blobName, mpu.id(),
            mbm, mpu.putOptions());
    }

    @Override
    public String completeMultipartUpload(MultipartUpload mpu,
        List<MultipartPart> parts) {
        MutableBlobMetadata mbm =
            new MutableBlobMetadataImpl(mpu.blobMetadata());
        String blobName = mpu.blobName();

        if (getBlobStoreType().equals("google-cloud-storage") &&
            mpu.blobName().startsWith(mpu.id())) {
            logger.debug("skip suffix on gcp");
        } else {
            mbm = setEncryptedSuffix(mbm);
            if (!isEncrypted(mpu.blobName())) {
                blobName = blobNameWithSuffix(blobName);
            }
        }

        MultipartUpload mpuWithSuffix =
            MultipartUpload.create(mpu.containerName(), blobName, mpu.id(), mbm,
                mpu.putOptions());

        if (multipartRequiresStub()) {
            // Record the part count for diagnostics only.  The authoritative
            // plaintext size is always recovered by walking the trailers, so
            // we deliberately do not trust the (potentially already-adjusted)
            // sizes carried by the parts list here.
            long partCount = parts.size();
            if (getBlobStoreType().equals("google-cloud-storage")) {
                partCount = 0;
                for (MultipartPart part : parts) {
                    String subName = String.format("%s_%08d", mpu.id(),
                        part.partNumber());
                    BlobMetadata metadata =
                        delegate().blobMetadata(mpu.containerName(), subName);
                    if (metadata != null && metadata.getUserMetadata()
                            .containsKey(TinkConstants.METADATA_TINK_PARTS)) {
                        partCount += Long.parseLong(metadata.getUserMetadata()
                            .get(TinkConstants.METADATA_TINK_PARTS));
                    } else {
                        partCount++;
                    }
                }
            }

            mpuWithSuffix.blobMetadata().getUserMetadata()
                .put(TinkConstants.METADATA_TINK_PARTS,
                    String.valueOf(partCount));
            mpuWithSuffix.blobMetadata().getUserMetadata()
                .remove(Constants.METADATA_IS_ENCRYPTED_MULTIPART);
        }

        String eTag = delegate().completeMultipartUpload(mpuWithSuffix, parts);

        if (getBlobStoreType().equals("google-cloud-storage")) {
            delegate().removeBlob(mpu.containerName(),
                Constants.MPU_FOLDER + mpu.id());
        }

        return eTag;
    }

    @Override
    public long getMaximumMultipartPartSize() {
        long max = delegate().getMaximumMultipartPartSize();
        if (sizeCalculator != null) {
            return sizeCalculator.maxPlaintextForCiphertext(max);
        }
        return max - TinkConstants.TINK_TRAILER_SIZE - FALLBACK_PART_OVERHEAD;
    }
}
