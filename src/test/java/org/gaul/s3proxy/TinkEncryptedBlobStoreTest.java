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

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.catchThrowable;

import java.io.ByteArrayInputStream;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Properties;
import java.util.Random;

import com.google.crypto.tink.InsecureSecretKeyAccess;
import com.google.crypto.tink.KeysetHandle;
import com.google.crypto.tink.TinkJsonProtoKeysetFormat;
import com.google.crypto.tink.streamingaead.PredefinedStreamingAeadParameters;
import com.google.crypto.tink.streamingaead.StreamingAeadConfig;

import org.gaul.s3proxy.crypto.Constants;
import org.jclouds.ContextBuilder;
import org.jclouds.blobstore.BlobStore;
import org.jclouds.blobstore.BlobStoreContext;
import org.jclouds.blobstore.domain.Blob;
import org.jclouds.blobstore.domain.BlobAccess;
import org.jclouds.blobstore.domain.BlobMetadata;
import org.jclouds.blobstore.domain.MultipartPart;
import org.jclouds.blobstore.domain.MultipartUpload;
import org.jclouds.blobstore.domain.PageSet;
import org.jclouds.blobstore.domain.StorageMetadata;
import org.jclouds.blobstore.options.CopyOptions;
import org.jclouds.blobstore.options.GetOptions;
import org.jclouds.blobstore.options.ListContainerOptions;
import org.jclouds.blobstore.options.PutOptions;
import org.jclouds.io.Payloads;
import org.jclouds.logging.slf4j.config.SLF4JLoggingModule;
import org.junit.After;
import org.junit.Before;
import org.junit.Test;

public final class TinkEncryptedBlobStoreTest {
    private BlobStoreContext context;
    private BlobStore blobStore;
    private String containerName;
    private BlobStore encryptedBlobStore;

    private static Blob makeBlob(BlobStore blobStore, String blobName,
        byte[] payload) {
        return blobStore.blobBuilder(blobName)
            .payload(new ByteArrayInputStream(payload))
            .contentLength(payload.length)
            .build();
    }

    private static byte[] readAll(Blob blob) throws Exception {
        try (InputStream is = blob.getPayload().openStream()) {
            return is.readAllBytes();
        }
    }

    @Before
    public void setUp() throws Exception {
        StreamingAeadConfig.register();
        KeysetHandle handle = KeysetHandle.generateNew(
            PredefinedStreamingAeadParameters.AES256_GCM_HKDF_4KB);
        String json = TinkJsonProtoKeysetFormat.serializeKeyset(handle,
            InsecureSecretKeyAccess.get());
        Path keysetFile = Files.createTempFile("tink-keyset", ".json");
        keysetFile.toFile().deleteOnExit();
        Files.writeString(keysetFile, json);

        containerName = TestUtils.createRandomContainerName();

        context = ContextBuilder
            .newBuilder("transient")
            .credentials("identity", "credential")
            .modules(List.of(new SLF4JLoggingModule()))
            .build(BlobStoreContext.class);
        blobStore = context.getBlobStore();
        blobStore.createContainerInLocation(null, containerName);

        var properties = new Properties();
        properties.put(S3ProxyConstants.PROPERTY_ENCRYPTED_BLOBSTORE, "true");
        properties.put(S3ProxyConstants.PROPERTY_ENCRYPTED_BLOBSTORE_TYPE,
            "tink");
        properties.put(
            S3ProxyConstants.PROPERTY_ENCRYPTED_BLOBSTORE_TINK_KEYSET,
            keysetFile.toString());

        encryptedBlobStore = TinkEncryptedBlobStore.newTinkEncryptedBlobStore(
            blobStore, properties);
    }

    @After
    public void tearDown() {
        if (context != null) {
            blobStore.deleteContainer(containerName);
            context.close();
        }
    }

    @Test
    public void testBlobNotExists() {
        String blobName = TestUtils.createRandomBlobName();
        assertThat(encryptedBlobStore.getBlob(containerName, blobName)).isNull();
        assertThat(encryptedBlobStore.getBlob(containerName, blobName,
            new GetOptions())).isNull();
    }

    @Test
    public void testNotEncryptedPassthrough() throws Exception {
        String blobName = TestUtils.createRandomBlobName();
        byte[] content = "plain unencrypted content".getBytes(
            StandardCharsets.UTF_8);
        blobStore.putBlob(containerName, makeBlob(blobStore, blobName, content));

        Blob blob = encryptedBlobStore.getBlob(containerName, blobName);
        assertThat(readAll(blob)).isEqualTo(content);
    }

    @Test
    public void testRoundTrip() throws Exception {
        var contents = new byte[][] {
            new byte[] {1},
            "small".getBytes(StandardCharsets.UTF_8),
            randomBytes(15),
            randomBytes(16),
            randomBytes(17),
            randomBytes(5000),
            randomBytes(20000),
        };

        for (byte[] content : contents) {
            String blobName = TestUtils.createRandomBlobName();
            encryptedBlobStore.putBlob(containerName,
                makeBlob(encryptedBlobStore, blobName, content));

            Blob blob = encryptedBlobStore.getBlob(containerName, blobName);
            assertThat(readAll(blob)).isEqualTo(content);

            // the stored blob must differ from the plaintext
            Blob stored = blobStore.getBlob(containerName,
                blobName + Constants.S3_ENC_SUFFIX);
            assertThat(readAll(stored)).isNotEqualTo(content);

            assertThat(encryptedBlobStore.blobExists(containerName, blobName))
                .isTrue();
            BlobMetadata meta =
                encryptedBlobStore.blobMetadata(containerName, blobName);
            assertThat(meta.getSize()).isEqualTo((long) content.length);
        }
    }

    @Test
    public void testBlobAccess() {
        String blobName = TestUtils.createRandomBlobName();
        encryptedBlobStore.putBlob(containerName,
            makeBlob(encryptedBlobStore, blobName, randomBytes(100)));

        assertThat(encryptedBlobStore.getBlobAccess(containerName, blobName))
            .isEqualTo(BlobAccess.PRIVATE);
        encryptedBlobStore.setBlobAccess(containerName, blobName,
            BlobAccess.PUBLIC_READ);
        assertThat(encryptedBlobStore.getBlobAccess(containerName, blobName))
            .isEqualTo(BlobAccess.PUBLIC_READ);
    }

    @Test
    public void testListEncrypted() {
        Map<String, Long> sizes = new HashMap<>();
        for (int i = 0; i < 5; i++) {
            String blobName = TestUtils.createRandomBlobName();
            byte[] content = randomBytes(100 + i * 3000);
            sizes.put(blobName, (long) content.length);
            encryptedBlobStore.putBlob(containerName,
                makeBlob(encryptedBlobStore, blobName, content));
        }

        PageSet<? extends StorageMetadata> blobs =
            encryptedBlobStore.list(containerName);
        for (StorageMetadata blob : blobs) {
            assertThat(blob.getSize()).isEqualTo(sizes.get(blob.getName()));
        }

        var options = new ListContainerOptions();
        blobs = encryptedBlobStore.list(containerName, options.withDetails());
        for (StorageMetadata blob : blobs) {
            assertThat(blob.getSize()).isEqualTo(sizes.get(blob.getName()));
            encryptedBlobStore.removeBlob(containerName, blob.getName());
        }
        assertThat(encryptedBlobStore.list(containerName).size()).isEqualTo(0);
    }

    @Test
    public void testCopy() throws Exception {
        String blobName = TestUtils.createRandomBlobName();
        String contentType = "application/octet-stream";
        byte[] content = randomBytes(9000);

        Blob blob = encryptedBlobStore.blobBuilder(blobName)
            .payload(new ByteArrayInputStream(content))
            .contentLength(content.length)
            .contentType(contentType)
            .build();
        encryptedBlobStore.putBlob(containerName, blob, new PutOptions());

        BlobMetadata meta =
            encryptedBlobStore.blobMetadata(containerName, blobName);
        assertThat(meta.getContentMetadata().getContentType())
            .isEqualTo(contentType);

        encryptedBlobStore.copyBlob(containerName, blobName, containerName,
            blobName + "-copy", CopyOptions.NONE);

        Blob copy =
            encryptedBlobStore.getBlob(containerName, blobName + "-copy");
        assertThat(readAll(copy)).isEqualTo(content);
    }

    @Test
    public void testReadRangesSinglePart() throws Exception {
        // 20000 bytes spans several 4 KB Tink segments.
        byte[] content = randomBytes(20000);
        String blobName = TestUtils.createRandomBlobName();
        encryptedBlobStore.putBlob(containerName,
            makeBlob(encryptedBlobStore, blobName, content));

        var rand = new Random(42);
        for (int i = 0; i < 200; i++) {
            int offset = rand.nextInt(content.length);
            int end = offset + rand.nextInt(content.length - offset);

            var options = new GetOptions();
            options.range(offset, end);
            Blob blob =
                encryptedBlobStore.getBlob(containerName, blobName, options);
            assertThat(readAll(blob))
                .isEqualTo(Arrays.copyOfRange(content, offset, end + 1));
            assertThat(blob.getAllHeaders().get("Content-Range"))
                .contains("bytes " + offset + "-" + end + "/" + content.length);
        }
    }

    @Test
    public void testReadOffsetAndTail() throws Exception {
        byte[] content = randomBytes(12345);
        String blobName = TestUtils.createRandomBlobName();
        encryptedBlobStore.putBlob(containerName,
            makeBlob(encryptedBlobStore, blobName, content));

        for (int offset = 0; offset < 9000; offset += 257) {
            var options = new GetOptions();
            options.startAt(offset);
            Blob blob =
                encryptedBlobStore.getBlob(containerName, blobName, options);
            assertThat(readAll(blob))
                .isEqualTo(Arrays.copyOfRange(content, offset, content.length));
        }

        for (int tail = 1; tail < 9000; tail += 257) {
            var options = new GetOptions();
            options.tail(tail);
            Blob blob =
                encryptedBlobStore.getBlob(containerName, blobName, options);
            assertThat(readAll(blob)).isEqualTo(Arrays.copyOfRange(content,
                content.length - tail, content.length));
        }
    }

    @Test
    public void testReadDoubleZeroRange() throws Exception {
        String blobName = TestUtils.createRandomBlobName();
        byte[] content = "Hello world.".getBytes(StandardCharsets.UTF_8);
        encryptedBlobStore.putBlob(containerName,
            makeBlob(encryptedBlobStore, blobName, content));

        var options = new GetOptions();
        options.getRanges().add("0-0");
        Blob blob = encryptedBlobStore.getBlob(containerName, blobName, options);
        assertThat(readAll(blob)).hasSize(1);
        assertThat(blob.getAllHeaders().get("Content-Range"))
            .contains("bytes 0-0/" + content.length);
    }

    @Test
    public void testMultipartRoundTrip() throws Exception {
        String blobName = TestUtils.createRandomBlobName();
        byte[] part1 = randomBytes(6000);
        byte[] part2 = randomBytes(7000);
        byte[] part3 = randomBytes(3000);
        byte[] content = concat(part1, part2, part3);

        BlobMetadata blobMetadata = makeBlob(encryptedBlobStore, blobName,
            content).getMetadata();
        MultipartUpload mpu = encryptedBlobStore.initiateMultipartUpload(
            containerName, blobMetadata, new PutOptions());

        encryptedBlobStore.uploadMultipartPart(mpu, 1,
            Payloads.newByteArrayPayload(part1));
        encryptedBlobStore.uploadMultipartPart(mpu, 2,
            Payloads.newByteArrayPayload(part2));
        encryptedBlobStore.uploadMultipartPart(mpu, 3,
            Payloads.newByteArrayPayload(part3));

        List<MultipartPart> parts =
            encryptedBlobStore.listMultipartUpload(mpu);
        assertThat(parts.get(0).partSize()).isEqualTo((long) part1.length);
        assertThat(parts.get(1).partSize()).isEqualTo((long) part2.length);
        assertThat(parts.get(2).partSize()).isEqualTo((long) part3.length);

        encryptedBlobStore.completeMultipartUpload(mpu, parts);

        Blob blob = encryptedBlobStore.getBlob(containerName, blobName);
        assertThat(readAll(blob)).isEqualTo(content);

        BlobMetadata meta =
            encryptedBlobStore.blobMetadata(containerName, blobName);
        assertThat(meta.getSize()).isEqualTo((long) content.length);
    }

    @Test
    public void testMultipartReadRanges() throws Exception {
        String blobName = TestUtils.createRandomBlobName();
        byte[] part1 = randomBytes(6000);
        byte[] part2 = randomBytes(7000);
        byte[] part3 = randomBytes(5000);
        byte[] content = concat(part1, part2, part3);

        BlobMetadata blobMetadata = makeBlob(encryptedBlobStore, blobName,
            content).getMetadata();
        MultipartUpload mpu = encryptedBlobStore.initiateMultipartUpload(
            containerName, blobMetadata, new PutOptions());
        encryptedBlobStore.uploadMultipartPart(mpu, 1,
            Payloads.newByteArrayPayload(part1));
        encryptedBlobStore.uploadMultipartPart(mpu, 2,
            Payloads.newByteArrayPayload(part2));
        encryptedBlobStore.uploadMultipartPart(mpu, 3,
            Payloads.newByteArrayPayload(part3));
        encryptedBlobStore.completeMultipartUpload(mpu,
            encryptedBlobStore.listMultipartUpload(mpu));

        var rand = new Random(7);
        for (int i = 0; i < 200; i++) {
            int offset = rand.nextInt(content.length);
            int end = offset + rand.nextInt(content.length - offset);
            var options = new GetOptions();
            options.range(offset, end);
            Blob blob =
                encryptedBlobStore.getBlob(containerName, blobName, options);
            assertThat(readAll(blob))
                .isEqualTo(Arrays.copyOfRange(content, offset, end + 1));
        }

        // tail spanning the last part boundary
        var options = new GetOptions();
        options.tail(8000);
        Blob blob = encryptedBlobStore.getBlob(containerName, blobName, options);
        assertThat(readAll(blob)).isEqualTo(
            Arrays.copyOfRange(content, content.length - 8000, content.length));
    }

    @Test
    public void testTamperDetection() throws Exception {
        String blobName = TestUtils.createRandomBlobName();
        byte[] content = randomBytes(2000);
        encryptedBlobStore.putBlob(containerName,
            makeBlob(encryptedBlobStore, blobName, content));

        // Corrupt one ciphertext byte directly on the backend.
        String storedName = blobName + Constants.S3_ENC_SUFFIX;
        Blob stored = blobStore.getBlob(containerName, storedName);
        byte[] ciphertext = readAll(stored);
        ciphertext[40] ^= 0x01;
        blobStore.putBlob(containerName,
            makeBlob(blobStore, storedName, ciphertext));

        Blob blob = encryptedBlobStore.getBlob(containerName, blobName);
        Throwable thrown = catchThrowable(() -> readAll(blob));
        assertThat(thrown).isNotNull();
    }

    private static byte[] randomBytes(int length) {
        byte[] bytes = new byte[length];
        new Random(length).nextBytes(bytes);
        return bytes;
    }

    private static byte[] concat(byte[]... arrays) {
        int total = 0;
        for (byte[] array : arrays) {
            total += array.length;
        }
        byte[] result = new byte[total];
        int offset = 0;
        for (byte[] array : arrays) {
            System.arraycopy(array, 0, result, offset, array.length);
            offset += array.length;
        }
        return result;
    }
}
