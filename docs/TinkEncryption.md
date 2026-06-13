S3Proxy

# Tink Encryption

S3Proxy supports multiple, transparent blob encryption implementations. This (tink) encryption implementation uses [Google Tink](https://developers.google.com/tink) for the actual cryptography. There is also an alternative [encryption implementation](Encryption.md) based on Java primitives which are built-in to the JDK. Under water Google Tink also uses these Java primitives, but offers a more high level (well audited) API for doing encryption with less foot guns.

## Motivation

Advantages of using Tink are;

* Misuse-resistant, tink makes it hard(er) to incorrectly implement encryption. 
* Well-audited and maintained encryption implementation by Google.
* Integration with key management services (KMS).

## Configuration

In order to use transparant encryption based on this tink implementation you need the following configuration at a minimum:

```
s3proxy.encrypted-blobstore=true
s3proxy.encrypted-blobstore-type=tink
s3proxy.encrypted-blobstore-tink-keyset=/path/to/keyset.json
```

| Property | Required | Description                                                                                                                                             |
|----------|----------|---------------------------------------------------------------------------------------------------------------------------------------------------------|
| `s3proxy.encrypted-blobstore` | yes | Must be `true` to enable encryption.                                                                                                                    |
| `s3proxy.encrypted-blobstore-type` | yes | Set to `tink`.                                                                                                                                          |
| `s3proxy.encrypted-blobstore-tink-keyset` | yes | Path to the Tink keyset JSON file.  Its primary key must be a streaming AEAD key.                                                                       |
| `s3proxy.encrypted-blobstore-tink-kms-key-uri` | no | KMS key URI used to envelope-decrypt the keyset. For example `aws-kms://...`, `gcp-kms://...`, etc.  When omitted the keyset file is read as cleartext. |
| `s3proxy.encrypted-blobstore-tink-kms-credentials` | no | Path to a credentials file passed to the KMS client.  When omitted the KMS client's default credentials are used.                                       |

### Using a JSON keyset

To generate a keyset use Google's [`tinkey`](https://developers.google.com/tink/tinkey-overview) tool. `AES-256-GCM-HKDF` with 1 MiB segments is a good general-purpose choice. 4 KiB segments lower the read amplification for small ranged reads at the cost of slightly more ciphertext overhead.

Cleartext keyset:

```shell
$ tinkey create-keyset \
  --key-template AES256_GCM_HKDF_1MB \
  --out-format JSON --out keyset.json
```

### Using KMS

Generate a KMS-protected (envelope encrypted) keyset:

```shell
$ tinkey create-keyset \
  --key-template AES256_GCM_HKDF_1MB \
  --master-key-uri aws-kms://arn:aws:kms:... \
  --out-format JSON --out keyset.json
```

and then point S3Proxy at the same KMS key:

```
s3proxy.encrypted-blobstore-tink-keyset=keyset.json
s3proxy.encrypted-blobstore-tink-kms-key-uri=aws-kms://arn:aws:kms:...
```

Both `AES*_GCM_HKDF_*` and `AES*_CTR_HMAC_SHA256_*` streaming templates are supported.

> [!NOTE]
> The KMS client for your provider must be on the classpath. The bundled distribution ships Tink core only. You need to add the relevant Tink KMS integration (for example `tink-awskms` or `tink-gcpkms`) to use a KMS key URI. If no client is registered for the configured URI, S3Proxy fails fast at start-up an error.

## Object format

Each stored object is a sequence of parts, where every part is the Tink streaming ciphertext of the corresponding plaintext part followed by a fixed-size 64-byte trailer:

```
-------------------------------------------------------------
| TINK CIPHERTEXT | TRAILER | TINK CIPHERTEXT | TRAILER | ...
-------------------------------------------------------------
```

A single-shot `PUT` is stored as one part numbered 1; a multipart upload stores one such part per uploaded part.  The trailer records the part number and the exact plaintext and ciphertext sizes of its part, which lets a reader walk the parts from the end of the object to the beginning and reconstruct the part boundaries without any out-of-band state. The trailer begins with a magic
value distinct from the built-in scheme so the two formats, and unencrypted objects, can never be confused.

Encrypted objects are stored under a name with a `.s3enc` suffix that is hidden from S3 clients; `HEAD`, `GET` and `list` always report the unencrypted size.

## Security properties

* Confidentiality and integrity of object *contents* are provided by Tink's authenticated encryption.  Any truncation or modification of the ciphertext is detected and surfaced as a read error rather than returning corrupted or partial plaintext.
* Each part is bound to its part number via the AEAD associated data, providing domain separation between parts.
* The trailer metadata itself (sizes, part numbers) is not authenticated, the same trust model as the built-in scheme.  A backend that can rewrite object bytes could therefore reorder or drop whole parts; it cannot, however, forge or alter the decrypted contents of any part.  Use a trusted backend and transport (TLS) for the strongest guarantees.

## Implementation notes

* Blobs are encrypted with Tink's [streaming AEAD](https://developers.google.com/tink/streaming-aead) primitive, which is designed for large objects and random access reads.
* Because Tink's encryption API is push-based while the backend needs an exact content length up front, each part's _ciphertext_ is buffered while being written in memory up to 1 MiB, then in a temporary file under `java.io.tmpdir`.  Plaintext is never written to the temporary file. Ensure  the temporary directory has space for the largest single part.
* The encryption type cannot be changed for data that already exists; objects written with one type must be read back with the same type. 
* As with the built-in scheme, ETags do not correspond to the plaintext, so clients should not verify them.
* Whole-object reads stream each part through Tink sequentially.
* Partial reads (offset, tail and byte-range requests) use Tink's seekable decrypting channel backed by ranged `GET`s against the backend, so only the ciphertext segments that overlap the requested range are fetched.

## Limitations

* All blobs are encrypted with the keyset's primary key; there is no per-blob key selection and no re-encryption of existing blobs.
* Switching the encryption type or keyset primary key does not re-encrypt existing data.
