# Cryptography

Cryptography is a .NET library that provides consistent interfaces for cryptographic algorithms, an algorithm factory, and serializable models for certificates, keys, signatures, and revocation records.

The library provides primitives for key wrapping, signing, and certificate-chain validation. Applications manage identities, certificate issuance, chain discovery, trust anchors, authorization, and production key storage.

## Getting started

The library targets `net10.0`. The repository uses the .NET 10.0 SDK with the roll-forward policy in [global.json](global.json).

Add a project reference from the directory containing your application's project file. Adjust the path to point to the library project in your checkout.

```shell
dotnet add reference ../Cryptography/Cryptography.csproj
```

## Supported algorithms

| Category | Algorithms |
| --- | --- |
| Message authentication | HMAC-SHA-2, HMAC-SHA-3, KMAC128, KMAC256, AES-CMAC, AES-GMAC, Poly1305 |
| Key derivation | HKDF-SHA-2, HKDF-SHA-3, KMAC-KDF |
| Password-based key derivation | PBKDF2, scrypt, Argon2id |
| Password hashing | bcrypt |
| Hashing and extendable output | SHA-2, SHA-3, SHAKE, cSHAKE, BLAKE2b, BLAKE2s, BLAKE3 |
| Symmetric encryption | AES-GCM, AES-CBC, AES-CCM, AES-CTR, AES-XTS, AES-GCM-SIV, Twofish-GCM, Twofish-CBC, Threefish-CBC, ChaCha20-Poly1305, XChaCha20-Poly1305 |
| Asymmetric encryption | RSA-OAEP with SHA-256 and 2048-, 3072-, or 4096-bit keys |
| Digital signatures | Ed25519, Ed448, ECDSA, RSA PKCS #1 v1.5, RSA-PSS, ML-DSA, FN-DSA, SLH-DSA, HashSLH-DSA |
| Key exchange | ECDH over NIST and Brainpool curves and secp256k1, X25519, X448, FFDHE-2048/3072/4096/6144/8192 |
| Key encapsulation | ML-KEM-512, ML-KEM-768, ML-KEM-1024, X25519MLKEM768 |
| Encoding | Base64 |

Every algorithm implements `IAlgorithm` and exposes its category and string identifier.

```csharp
AlgorithmType Type { get; }
string Identifier { get; }
```

### Algorithm parameters

The factory uses the defaults shown below. Use the concrete APIs for custom parameters.

| Algorithm | Factory configurations and configurable parameters |
| --- | --- |
| BLAKE2 | `BLAKE2B-256`, `BLAKE2B-512`, and `BLAKE2S-256`. Sequential hashing supports 1–64 output bytes for BLAKE2b and 1–32 for BLAKE2s, optional keys up to the same limits, and optional salt and personalization of 16 bytes for BLAKE2b or 8 bytes for BLAKE2s. |
| BLAKE3 | `BLAKE3` defaults to an unkeyed 32-byte digest. It also supports caller-selected positive output lengths, a keyed mode with a 32-byte key, and a derivation context. |
| AES-CMAC and AES-GMAC | Registered with 128-, 192-, and 256-bit AES keys and 16-byte default tags. CMAC accepts 8–16 tag bytes. GMAC requires a unique 12-byte nonce for each key and accepts 12–16 tag bytes. |
| Poly1305 | `POLY1305` requires a 32-byte one-time key and returns a 16-byte tag. Use each key for only one message. |
| bcrypt | `BCRYPT` emits a `$2b$` hash with a 16-byte salt. The factory defaults to cost 12 and caps verification at 16. `Bcrypt` accepts a configurable cap from 4 to 31, optional caller-supplied salt, and verifies `$2a$`, `$2b$`, and `$2y$`. The password must fit in 72 UTF-8 bytes. |
| AES-CCM | Registered with 128-, 192-, and 256-bit keys, a 12-byte nonce, and a 16-byte tag. `AES-128-CCM-8` has an 8-byte tag. The concrete AES-CCM classes accept 7–13 nonce bytes and even tag lengths of 4–16 bytes. A 13-byte nonce limits each message to 65,535 bytes. |
| AES-CTR | Registered with 128-, 192-, and 256-bit keys. Each operation takes a 16-byte initial counter block and increments it as a big-endian integer. Counter blocks must never repeat under the same key. |
| AES-XTS | `AES-128-XTS` and `AES-256-XTS` take distinct AES keys concatenated in data-key then tweak-key order, for combined lengths of 32 and 64 bytes. Each call takes a 16-byte tweak and handles a single 16-byte to 16 MiB storage data unit, including a partial final block. |
| AES-GCM-SIV and XChaCha20-Poly1305 | AES-GCM-SIV takes a 128- or 256-bit key and a 12-byte nonce. XChaCha20-Poly1305 takes a 256-bit key and a 24-byte nonce. Both use a 16-byte tag. |
| FFDHE | All five RFC 7919 groups accept DER-encoded keys and return the shared secret as a fixed-width big-endian integer with the width of the group modulus. |
| X25519MLKEM768 | The TLS 1.3 primitive uses RFC 10024 ordering for its 1,216-byte client share, 1,120-byte server share, and 64-byte shared secret. The library stores the private key as a 64-byte ML-KEM seed followed by a 32-byte X25519 private key. |

The AES-CCM, AES-GCM-SIV, and XChaCha20-Poly1305 stream overloads buffer one message. Decryption writes plaintext only after authentication succeeds. Preserve the selected nonce and tag sizes when storing ciphertext produced with a custom CCM configuration.

## Quick start

### Authenticated encryption

`IAuthenticatedEncryptionAlgorithm` provides authenticated encryption with associated data (AEAD). Encryption returns the ciphertext, nonce, and authentication tag. Decryption requires the same associated data supplied during encryption.

```csharp
using System.Security.Cryptography;

using Cryptography.Algorithms.Encryption;
using Cryptography.Interfaces;

namespace Example;

public static class AeadExample
{
    public static byte[] RoundTrip(byte[] plaintext, byte[] associatedData)
    {
        IAuthenticatedEncryptionAlgorithm algorithm = new Aes256Gcm();
        var key = algorithm.GenerateKey();

        try
        {
            var encrypted = algorithm.Encrypt(
                plaintext,
                key,
                associatedData: associatedData);

            return algorithm.Decrypt(
                encrypted.CipherText,
                key,
                encrypted.Nonce,
                encrypted.Tag,
                associatedData);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
        }
    }
}
```

Use a unique nonce for every encryption with the same key. Streaming AEAD decryption writes plaintext to the destination only after authentication succeeds.

### RSA-OAEP encryption

`IAsymmetricEncryptionAlgorithm` exposes key-pair generation and the maximum plaintext size. RSA-OAEP is suitable for short inputs such as symmetric keys. For large payloads, encrypt the payload with a symmetric cipher.

```csharp
using System.Security.Cryptography;

using Cryptography.Algorithms.Encryption;
using Cryptography.Interfaces;

namespace Example;

public static class RsaExample
{
    public static byte[] RoundTrip(byte[] plaintext)
    {
        IAsymmetricEncryptionAlgorithm algorithm = new Rsa2048OaepSha256();
        if (plaintext.Length > algorithm.MaxPlaintextSizeBytes)
        {
            throw new ArgumentException("Plaintext is too large for this RSA suite.", nameof(plaintext));
        }

        var keyPair = algorithm.GenerateKeyPair();

        try
        {
            var cipherText = algorithm.Encrypt(plaintext, keyPair.PublicKey);
            return algorithm.Decrypt(cipherText, keyPair.PrivateKey);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(keyPair.PrivateKey);
        }
    }
}
```

### Creating algorithms with the factory

Instantiate an algorithm directly, as shown above, or use `AlgorithmFactory` with an algorithm enum value or a string identifier.

```csharp
using Cryptography.Enums;
using Cryptography.Factory;
using Cryptography.Interfaces;
using Cryptography.Models;

namespace Example;

public static class FactoryExample
{
    public static IAuthenticatedEncryptionAlgorithm CreateAead()
    {
        return (IAuthenticatedEncryptionAlgorithm)AlgorithmFactory.GetAlgorithm(
            AlgorithmType.Encryption,
            EncryptionAlgorithms.Aes256Gcm);
    }

    public static IAsymmetricEncryptionAlgorithm CreateByIdentifier()
    {
        return AlgorithmFactory.GetAlgorithm<IAsymmetricEncryptionAlgorithm>(
            AlgorithmType.AsymmetricEncryption,
            "RSA-2048-OAEP/SHA-256");
    }

    public static SignatureAlgorithms ResolveSignature()
    {
        return AlgorithmFactory.GetAlgorithmEnum<SignatureAlgorithms>("ED25519");
    }
}
```

The generic enum lookup selects the category from the enum type. Identifiers are case-sensitive.

### Browsing registered algorithms

`AlgorithmCatalog.List()` lists all built-in algorithms. Pass a category to limit the results, or use `TryGetDescriptor` to look up an exact identifier. The catalog exposes the algorithm category, enum value, identifier, and implementation type without creating algorithm instances. An explicit `AlgorithmPolicy` can filter the results.

```csharp
using Cryptography.Enums;
using Cryptography.Factory;
using Cryptography.Interfaces;
using Cryptography.Models;
using Cryptography.Utilities;

namespace Example;

public static class CatalogExample
{
    public static IEnumerable<AlgorithmDescriptor> ListAllowedAead()
    {
        var policy = new AlgorithmPolicy();
        policy.SetFilter(AlgorithmFilter<EncryptionAlgorithms>.CreateAllowList(
            EncryptionAlgorithms.Aes256Gcm));

        return AlgorithmCatalog.List(AlgorithmType.Encryption)
            .Where(descriptor => descriptor.Supports<IAuthenticatedEncryptionAlgorithm>())
            .Where(policy.IsAllowed);
    }
}
```

## Private key wrapping

`KeyWrapper` uses a password-based KDF and AEAD to protect private keys in `PrivateKeyStorage`. An encrypted record carries its algorithm identifiers, KDF parameters, salt, nonce, and authentication tag in `PrivateKeyEncryption`. AEAD authenticates the key ID, algorithm identifiers, KDF parameters, salt, and nonce alongside the ciphertext.

```csharp
using Cryptography.Entities;
using Cryptography.Tools;

namespace Example;

public static class KeyWrapperExample
{
    public static byte[] WrapAndRead(byte[] privateKey, byte[] password)
    {
        var storage = new PrivateKeyStorage
        {
            KeyId = Guid.NewGuid()
        };

        KeyWrapper.Encrypt(storage, privateKey, password);
        return KeyWrapper.Decrypt(storage, password);
    }

    public static byte[] ReadSubKey(
        PrivateCertificate privateCertificate,
        Guid keyId,
        byte[] password)
    {
        var storage = privateCertificate.FindKey(keyId)
            ?? throw new KeyNotFoundException("Private key was not found.");

        return storage.IsEncrypted
            ? KeyWrapper.Decrypt(storage, password)
            : storage.KeyData.ToArray();
    }
}
```

Use `PrivateCertificate.FindKey` to retrieve a single key by ID. `KeyWrapper.DecryptAll` decrypts every encrypted key before updating the certificate. If any decryption fails, the stored keys remain in their original state.

`KeyWrapper.Decrypt` requires an encrypted record and verifies its authentication tag. Plaintext records carry their private key in `KeyData` and have no `Encryption` metadata. The decryptor bounds KDF cost parameters in imported records.

`KeyWrapper` accepts password KDFs that implement `IPasswordDerivationAlgorithm`, including Argon2id, scrypt, and PBKDF2 with SHA-2 or SHA-3. HKDF and KMAC-KDF derive keys from input key material and are outside the password-wrapping API.

## Certificates and keys

The certificate model includes `Certificate`, `CertificateSignature`, `CertificateRevocation`, `CertificateChain`, and `PrivateCertificate`. The example creates a certificate data object with an Ed25519 public key.

```csharp
using Cryptography.Entities;
using Cryptography.Models;

namespace Example;

public static class CertificateExample
{
    public static Certificate CreateDataStructure(byte[] publicKey)
    {
        return new Certificate
        {
            Subject = "example-subject",
            Level = -1,
            MasterKey = new KeyMaterial
            {
                Type = AlgorithmType.Signature,
                AlgorithmIdentifier = "ED25519",
                Usage = KeyUsage.Signature | KeyUsage.Certification,
                PublicKey = publicKey
            }
        };
    }
}
```

### Signing and chain validation

The example assumes you already have a leaf certificate, its issuer certificate, the issuer's private key, and any revocation records. Order the chain from the target certificate to the root and supply the trusted root explicitly. The final certificate must match the trust anchor's canonical fingerprint. The validator accepts a matching trust anchor without a self-signature.

```csharp
var signature = CertificateSignatureTools.Create(
    leafCertificate,
    issuerCertificate,
    issuerCertificate.MasterKey.KeyId,
    issuerPrivateKey);
leafCertificate.Signatures.Add(signature);

var chain = new CertificateChain
{
    Certificates = [leafCertificate, issuerCertificate]
};

var result = CertificateChainValidator.Validate(
    chain,
    trustedRoot: issuerCertificate,
    revocations);
if (!result.IsValid)
{
    throw new InvalidOperationException(
        string.Join(Environment.NewLine, result.Errors));
}
```

`CertificateChainValidator.Validate` checks certificate fields, validity periods, key usage, fingerprints, signatures between adjacent certificates, and applicable revocation records. A revocation must be signed by the revoked certificate itself or by its direct issuer.

`Level` is a `long` that limits the number of certificates below a certificate in the chain. A value of `-1` disables the depth limit. For nonnegative values, a certificate at zero-based index `i` must satisfy `i <= Level`.

### Serialization, fingerprints, and key formats

| API | Purpose |
| --- | --- |
| `CertificateSerializer`, `CertificateChainSerializer`, `CertificateRevocationSerializer`, `PrivateCertificateSerializer` | Read and write deterministic, versioned binary data. Readers reject trailing bytes. |
| `KeyMaterialTools`, `CertificateFingerprint` | Compute and update fingerprints and compare them in fixed time. |
| `CertificateSignatureTools`, `CertificateRevocationTools` | Create and verify signatures over canonical payloads. |
| `CertificateValidator`, `PrivateCertificateValidator`, `CertificateChainValidator` | Return a `ValidationResult` with stable error codes. |
| `KeyPairValidator` | Check that public and private keys match through signing, key exchange, key encapsulation, or asymmetric encryption. |

A certificate fingerprint covers the canonical certificate payload, excluding the signature collection. Certification signatures cover the same payload plus signature metadata. Changing the subject, validity period, `Level`, public keys, key usage, or extensions invalidates the original fingerprint and certification signatures.

`CertificateSignatureTools.CreateSubkeyBinding` creates a statement signed by the certificate's master key about one subkey. Its separate payload covers the certificate serial, the full master-key and target-subkey records, and the binding signature metadata. Use `VerifySubkeyBinding` to verify that statement and apply application policy before using the subkey.

The certificate, certificate-chain, and private-certificate binary encodings use revision 2. A complete certificate may occupy up to 16 MiB, both on its own and as a chain entry. A complete chain may occupy up to 64 MiB. The same 16 MiB limit applies to an individual byte-string field, and UTF-8 strings may occupy up to 1 MiB each. Dictionary names are compared lexicographically by unsigned UTF-16 code units, including case, and encoded in strictly increasing order. Encoders and decoders reject duplicate names.

The standard key wrappers generally use ASN.1 DER `SubjectPublicKeyInfo` for public keys and `PrivateKeyInfo` for private keys. X25519MLKEM768 uses the raw TLS client share and private-key format described above. `KeyId` links stored private keys to their public `KeyMaterial`. The experimental FN-DSA implementation uses raw Falcon public keys and a versioned, parameter-tagged private key format specific to this library. The FN-DSA encodings may change as the standard or underlying implementation evolves.

## Algorithm interfaces

| Interface | Contract |
| --- | --- |
| `IEncryptionAlgorithm` | Marker interface for encryption algorithms. |
| `ISymmetricEncryptionAlgorithm` | Fixed key size and key generation. |
| `ICbcEncryptionAlgorithm` | CBC encryption with an IV. |
| `ICtrEncryptionAlgorithm` | CTR encryption with a caller-supplied initial counter block. |
| `IXtsEncryptionAlgorithm` | XTS encryption of one storage data unit with a caller-supplied tweak. |
| `IAuthenticatedEncryptionAlgorithm` | AEAD with a nonce, authentication tag, and optional associated data. |
| `IAsymmetricEncryptionAlgorithm` | Key-pair generation, maximum plaintext size, encryption, and decryption. |
| `IKeyDerivationAlgorithm` | Derivation from input key material with optional salt and context. |
| `IPasswordDerivationAlgorithm` | Password-based derivation with a required salt and a default salt length. |
| `IPasswordHashAlgorithm` | Password hashing and verification using the encoded hash. |
| `INonceAuthenticationAlgorithm` | Message authentication with a caller-supplied nonce. |
| `IDigestAlgorithm` | Fixed-length digests. |
| `IExtendableOutputAlgorithm` | SHAKE and cSHAKE with a caller-specified output length. |

## Security considerations

- Prefer AEAD, such as AES-GCM or ChaCha20-Poly1305. CBC and CTR require a separate authentication mechanism for integrity. XTS provides confidentiality for storage data units.
- Use a unique nonce for every GCM or ChaCha20-Poly1305 encryption with the same key.
- Keep RSA-OAEP input within `MaxPlaintextSizeBytes`. Use RSA keys of at least 2048 bits for new applications. RSA-1024 signature suites are available for legacy compatibility. [RFC 8017](https://www.rfc-editor.org/info/rfc8017/), [NIST SP 800-131A Rev. 2](https://csrc.nist.gov/pubs/sp/800/131/a/r2/final)
- Treat the current experimental FN-DSA key encodings as library-specific. [NIST FIPS 206 project update](https://csrc.nist.gov/presentations/2025/fips-206-fn-dsa-falcon)
- Clear private keys, passwords, derived keys, and shared secrets with `CryptographicOperations.ZeroMemory` when finished. Use a vetted key store or hardware security module for production key management.
- A valid `ValidationResult` confirms the library checks passed. The application chooses trust anchors and enforces name constraints, usage policies, and authorization.
- The library has no independent cryptographic audit or FIPS certification.

The NIST specification for SLH-DSA is available in [FIPS 205](https://csrc.nist.gov/pubs/fips/205/final).

## Build and test

Run these commands from the repository root.

```shell
dotnet build Cryptography.sln
dotnet test Cryptography.sln
```

The default run skips computationally intensive tests, including RSA signature tests for 3072-, 4096-, and 8192-bit keys and round-trip tests across the full SLH-DSA parameter set. To include them, set `CRYPTOGRAPHY_TESTS_INCLUDE_HEAVY` to `1`.

```shell
CRYPTOGRAPHY_TESTS_INCLUDE_HEAVY=1 dotnet test Cryptography.sln
```

## License

[MIT License](LICENSE)
