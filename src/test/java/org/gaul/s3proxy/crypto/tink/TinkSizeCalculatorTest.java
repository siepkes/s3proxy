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

import static org.assertj.core.api.Assertions.assertThat;

import java.io.ByteArrayOutputStream;
import java.io.OutputStream;

import com.google.crypto.tink.KeysetHandle;
import com.google.crypto.tink.RegistryConfiguration;
import com.google.crypto.tink.StreamingAead;
import com.google.crypto.tink.streamingaead.PredefinedStreamingAeadParameters;
import com.google.crypto.tink.streamingaead.StreamingAeadConfig;
import com.google.crypto.tink.streamingaead.StreamingAeadParameters;

import org.junit.BeforeClass;
import org.junit.Test;

public final class TinkSizeCalculatorTest {

    @BeforeClass
    public static void registerTink() throws Exception {
        StreamingAeadConfig.register();
    }

    @Test
    public void testAesGcmHkdf4kb() throws Exception {
        verifyAgainstTink(
            PredefinedStreamingAeadParameters.AES128_GCM_HKDF_4KB);
        verifyAgainstTink(
            PredefinedStreamingAeadParameters.AES256_GCM_HKDF_4KB);
    }

    @Test
    public void testAesCtrHmac4kb() throws Exception {
        verifyAgainstTink(
            PredefinedStreamingAeadParameters.AES128_CTR_HMAC_SHA256_4KB);
        verifyAgainstTink(
            PredefinedStreamingAeadParameters.AES256_CTR_HMAC_SHA256_4KB);
    }

    @Test
    public void testAesGcmHkdf1mb() throws Exception {
        // Exercise a value that crosses the first 1 MB segment boundary.
        verifyAgainstTink(
            PredefinedStreamingAeadParameters.AES256_GCM_HKDF_1MB,
            0, 1, 1024, 1048000, 1048576, 1100000, 2_200_000);
    }

    private void verifyAgainstTink(StreamingAeadParameters parameters)
            throws Exception {
        // Sweep small sizes densely and larger sizes with a stride to cross
        // several 4 KB segment boundaries.
        var sizes = new java.util.ArrayList<Integer>();
        for (int i = 0; i <= 300; i++) {
            sizes.add(i);
        }
        for (int i = 300; i <= 13000; i += 13) {
            sizes.add(i);
        }
        int[] array = sizes.stream().mapToInt(Integer::intValue).toArray();
        verifyAgainstTink(parameters, array);
    }

    private void verifyAgainstTink(StreamingAeadParameters parameters,
        int... plaintextSizes) throws Exception {
        KeysetHandle handle = KeysetHandle.generateNew(parameters);
        StreamingAead streamingAead = handle.getPrimitive(
            RegistryConfiguration.get(), StreamingAead.class);
        TinkSizeCalculator calculator =
            TinkSizeCalculator.fromParameters(parameters);

        for (int plaintextSize : plaintextSizes) {
            long actual = actualCiphertextLength(streamingAead, plaintextSize);
            assertThat(calculator.ciphertextLength(plaintextSize))
                .as("ciphertext length for plaintext %d", plaintextSize)
                .isEqualTo(actual);
            assertThat(calculator.plaintextLength(actual))
                .as("inverted plaintext length for plaintext %d", plaintextSize)
                .isEqualTo((long) plaintextSize);
        }
    }

    private static long actualCiphertextLength(StreamingAead streamingAead,
        int plaintextSize) throws Exception {
        var output = new ByteArrayOutputStream();
        try (OutputStream cipher =
                 streamingAead.newEncryptingStream(output, new byte[0])) {
            cipher.write(new byte[plaintextSize]);
        }
        return output.size();
    }
}
