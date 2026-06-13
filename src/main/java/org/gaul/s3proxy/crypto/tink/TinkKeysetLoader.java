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

import static com.google.common.base.Preconditions.checkArgument;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;

import com.google.common.base.Strings;
import com.google.crypto.tink.Aead;
import com.google.crypto.tink.InsecureSecretKeyAccess;
import com.google.crypto.tink.KeysetHandle;
import com.google.crypto.tink.KmsClient;
import com.google.crypto.tink.KmsClients;
import com.google.crypto.tink.RegistryConfiguration;
import com.google.crypto.tink.StreamingAead;
import com.google.crypto.tink.TinkJsonProtoKeysetFormat;
import com.google.crypto.tink.aead.AeadConfig;
import com.google.crypto.tink.streamingaead.StreamingAeadConfig;
import com.google.crypto.tink.streamingaead.StreamingAeadParameters;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Loads a Tink streaming AEAD keyset from configuration.
 *
 * <p>The keyset is read from a JSON file.  When a KMS key URI is configured the
 * file is treated as a KMS-encrypted (envelope) keyset and is decrypted with a
 * key-encryption key resolved from the configured KMS; otherwise the file is a
 * cleartext keyset and a warning is logged because cleartext key material on
 * disk is discouraged in production.
 */
public final class TinkKeysetLoader {
    private static final Logger logger =
        LoggerFactory.getLogger(TinkKeysetLoader.class);

    static {
        try {
            StreamingAeadConfig.register();
            AeadConfig.register();
        } catch (GeneralSecurityException e) {
            throw new ExceptionInInitializerError(e);
        }
    }

    private TinkKeysetLoader() {
        throw new AssertionError("Cannot instantiate utility constructor");
    }

    /**
     * Loads and validates the keyset.
     *
     * @param keysetPath path to the JSON keyset file
     * @param kmsKeyUri optional KMS key URI used to envelope-decrypt the keyset
     * @param kmsCredentials optional path to KMS credentials
     * @return the loaded streaming AEAD primitive and its size calculator
     * @throws IllegalArgumentException if the configuration is invalid or the
     *     keyset cannot be loaded
     */
    public static Loaded load(String keysetPath, String kmsKeyUri,
        String kmsCredentials) {
        checkArgument(!Strings.isNullOrEmpty(keysetPath),
            "Tink keyset path is not set (%s)",
            "s3proxy.encrypted-blobstore-tink-keyset");

        String json;
        try {
            json = Files.readString(Path.of(keysetPath));
        } catch (IOException e) {
            throw new UncheckedIOException(
                "Unable to read Tink keyset file: " + keysetPath, e);
        }

        KeysetHandle handle;
        try {
            if (Strings.isNullOrEmpty(kmsKeyUri)) {
                logger.warn("Loading a cleartext Tink keyset from {}. " +
                    "Configure a KMS key URI to protect the keyset at rest.",
                    keysetPath);
                handle = TinkJsonProtoKeysetFormat.parseKeyset(json,
                    InsecureSecretKeyAccess.get());
            } else {
                Aead kek = resolveKek(kmsKeyUri, kmsCredentials);
                handle = TinkJsonProtoKeysetFormat.parseEncryptedKeyset(json,
                    kek, new byte[0]);
            }
        } catch (GeneralSecurityException e) {
            throw new IllegalArgumentException(
                "Unable to load Tink keyset from " + keysetPath, e);
        }

        StreamingAead streamingAead;
        try {
            streamingAead = handle.getPrimitive(RegistryConfiguration.get(),
                StreamingAead.class);
        } catch (GeneralSecurityException e) {
            throw new IllegalArgumentException(
                "Tink keyset does not contain a streaming AEAD primary key", e);
        }

        TinkSizeCalculator sizeCalculator = buildSizeCalculator(handle);
        return new Loaded(streamingAead, sizeCalculator);
    }

    private static Aead resolveKek(String kmsKeyUri, String kmsCredentials)
            throws GeneralSecurityException {
        KmsClient client;
        try {
            client = KmsClients.getAutoLoaded(kmsKeyUri);
        } catch (GeneralSecurityException e) {
            throw new GeneralSecurityException(
                "No Tink KMS client is registered for " + kmsKeyUri +
                    "; add the matching Tink KMS integration to the classpath",
                e);
        }
        if (!Strings.isNullOrEmpty(kmsCredentials)) {
            client = client.withCredentials(kmsCredentials);
        }
        return client.getAead(kmsKeyUri);
    }

    private static TinkSizeCalculator buildSizeCalculator(KeysetHandle handle) {
        try {
            var parameters = handle.getPrimary().getKey().getParameters();
            if (parameters instanceof StreamingAeadParameters) {
                return TinkSizeCalculator.fromParameters(
                    (StreamingAeadParameters) parameters);
            }
        } catch (GeneralSecurityException | RuntimeException e) {
            // Size calculation is advisory only; fall back to reading trailers.
            logger.debug("Unable to derive Tink size calculator", e);
        }
        return null;
    }

    /** The loaded primitive together with its advisory size calculator. */
    public static final class Loaded {
        private final StreamingAead streamingAead;
        private final TinkSizeCalculator sizeCalculator;

        Loaded(StreamingAead streamingAead, TinkSizeCalculator sizeCalculator) {
            this.streamingAead = streamingAead;
            this.sizeCalculator = sizeCalculator;
        }

        public StreamingAead getStreamingAead() {
            return streamingAead;
        }

        /** May be null when the key type does not support size calculation. */
        public TinkSizeCalculator getSizeCalculator() {
            return sizeCalculator;
        }
    }
}
