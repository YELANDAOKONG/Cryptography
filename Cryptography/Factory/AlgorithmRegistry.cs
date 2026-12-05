using System.Collections.Frozen;

using Cryptography.Algorithms.Authentication;
using Cryptography.Algorithms.Derivation;
using Cryptography.Algorithms.Digest;
using Cryptography.Algorithms.Encapsulation;
using Cryptography.Algorithms.Encoding;
using Cryptography.Algorithms.Encryption;
using Cryptography.Algorithms.Exchange;
using Cryptography.Algorithms.Signature;
using Cryptography.Enums;
using Cryptography.Interfaces;
using Cryptography.Models;

namespace Cryptography.Factory;

internal static class AlgorithmRegistry
{
    private static readonly FrozenDictionary<Type, (AlgorithmType Type, Type Contract)> Categories =
        new Dictionary<Type, (AlgorithmType, Type)>
        {
            [typeof(AuthenticationAlgorithms)] = (AlgorithmType.Authentication, typeof(IAuthenticationAlgorithm)),
            [typeof(DerivationAlgorithms)] = (AlgorithmType.Derivation, typeof(IDerivationAlgorithm)),
            [typeof(DigestAlgorithms)] = (AlgorithmType.Digest, typeof(IDigestAlgorithm)),
            [typeof(EncapsulationAlgorithms)] = (AlgorithmType.Encapsulation, typeof(IEncapsulationAlgorithm)),
            [typeof(EncodingAlgorithms)] = (AlgorithmType.Encoding, typeof(IEncodingAlgorithm)),
            [typeof(EncryptionAlgorithms)] = (AlgorithmType.Encryption, typeof(ISymmetricEncryptionAlgorithm)),
            [typeof(ExchangeAlgorithms)] = (AlgorithmType.Exchange, typeof(IExchangeAlgorithm)),
            [typeof(SignatureAlgorithms)] = (AlgorithmType.Signature, typeof(ISignatureAlgorithm)),
            [typeof(AsymmetricEncryptionAlgorithms)] = (
                AlgorithmType.AsymmetricEncryption, typeof(IAsymmetricEncryptionAlgorithm)),
        }.ToFrozenDictionary();

    internal static FrozenDictionary<Enum, Registration> ByValue { get; }
    internal static FrozenDictionary<(AlgorithmType Type, string Identifier), Registration> ByIdentifier { get; }
    internal static IReadOnlyList<AlgorithmDescriptor> Descriptors { get; }
    internal static FrozenDictionary<AlgorithmType, IReadOnlyList<AlgorithmDescriptor>> DescriptorsByType { get; }

    static AlgorithmRegistry()
    {
        var registrations = CreateRegistrations();
        var byValue = new Dictionary<Enum, Registration>();
        var byIdentifier = new Dictionary<(AlgorithmType, string), Registration>();
        foreach (var registration in registrations)
        {
            var descriptor = registration.Descriptor;
            if (!byValue.TryAdd(descriptor.Value, registration))
            {
                throw new InvalidOperationException(
                    $"Duplicate algorithm value '{descriptor.Value}' for {descriptor.Type}.");
            }

            if (!byIdentifier.TryAdd((descriptor.Type, descriptor.Identifier), registration))
            {
                throw new InvalidOperationException(
                    $"Duplicate algorithm identifier '{descriptor.Identifier}' for {descriptor.Type}.");
            }
        }

        foreach (var enumType in Categories.Keys)
        {
            foreach (Enum value in Enum.GetValues(enumType))
            {
                if (!byValue.ContainsKey(value))
                {
                    throw new InvalidOperationException($"Missing algorithm registration for {enumType.Name}.{value}.");
                }
            }
        }

        var descriptors = registrations.Select(registration => registration.Descriptor)
            .OrderBy(descriptor => descriptor.Type)
            .ThenBy(descriptor => descriptor.Identifier, StringComparer.Ordinal)
            .ToArray();

        ByValue = byValue.ToFrozenDictionary();
        ByIdentifier = byIdentifier.ToFrozenDictionary();
        Descriptors = Array.AsReadOnly(descriptors);
        DescriptorsByType = descriptors.GroupBy(descriptor => descriptor.Type)
            .ToFrozenDictionary(
                group => group.Key,
                group => (IReadOnlyList<AlgorithmDescriptor>)Array.AsReadOnly(group.ToArray()));
    }

    internal static bool TryGetCategory(Type enumType, out AlgorithmType type)
    {
        if (Categories.TryGetValue(enumType, out var category))
        {
            type = category.Type;
            return true;
        }

        type = AlgorithmType.Unknown;
        return false;
    }

    internal static bool IsKnownCategory(AlgorithmType type) => DescriptorsByType.ContainsKey(type);

    private static Registration Register<TAlgorithm>(Enum value, string identifier)
        where TAlgorithm : class, IAlgorithm, new()
    {
        var implementation = typeof(TAlgorithm);
        if (!Categories.TryGetValue(value.GetType(), out var category)
            || !(category.Contract.IsAssignableFrom(implementation)
                || (category.Type == AlgorithmType.Digest
                    && typeof(IExtendableOutputAlgorithm).IsAssignableFrom(implementation))
                || (category.Type == AlgorithmType.Authentication
                    && typeof(INonceAuthenticationAlgorithm).IsAssignableFrom(implementation)))
            || !Enum.IsDefined(value.GetType(), value)
            || string.IsNullOrWhiteSpace(identifier))
        {
            throw new InvalidOperationException($"Invalid algorithm registration for {implementation.Name}.");
        }

        var descriptor = new AlgorithmDescriptor(category.Type, value, identifier, implementation);
        return new Registration(descriptor, static () => new TAlgorithm());
    }

    private static Registration[] CreateRegistrations() =>
    [
        Register<Kmac128>(AuthenticationAlgorithms.Kmac128, "KMAC-128"),
        Register<Kmac256>(AuthenticationAlgorithms.Kmac256, "KMAC-256"),

        // HMAC SHA-2
        Register<HmacSha256>(AuthenticationAlgorithms.HmacSha256, "HMAC/SHA-256"),
        Register<HmacSha384>(AuthenticationAlgorithms.HmacSha384, "HMAC/SHA-384"),
        Register<HmacSha512>(AuthenticationAlgorithms.HmacSha512, "HMAC/SHA-512"),

        // HMAC SHA-3
        Register<HmacSha3256>(AuthenticationAlgorithms.HmacSha3256, "HMAC/SHA3-256"),
        Register<HmacSha3384>(AuthenticationAlgorithms.HmacSha3384, "HMAC/SHA3-384"),
        Register<HmacSha3512>(AuthenticationAlgorithms.HmacSha3512, "HMAC/SHA3-512"),
        Register<Aes128Cmac>(AuthenticationAlgorithms.Aes128Cmac, "AES-128-CMAC"),
        Register<Aes192Cmac>(AuthenticationAlgorithms.Aes192Cmac, "AES-192-CMAC"),
        Register<Aes256Cmac>(AuthenticationAlgorithms.Aes256Cmac, "AES-256-CMAC"),
        Register<Aes128Gmac>(AuthenticationAlgorithms.Aes128Gmac, "AES-128-GMAC"),
        Register<Aes192Gmac>(AuthenticationAlgorithms.Aes192Gmac, "AES-192-GMAC"),
        Register<Aes256Gmac>(AuthenticationAlgorithms.Aes256Gmac, "AES-256-GMAC"),
        Register<Poly1305>(AuthenticationAlgorithms.Poly1305, "POLY1305"),

        // HKDF SHA-2
        Register<HkdfSha256>(DerivationAlgorithms.HkdfSha256, "HKDF/SHA-256"),
        Register<HkdfSha384>(DerivationAlgorithms.HkdfSha384, "HKDF/SHA-384"),
        Register<HkdfSha512>(DerivationAlgorithms.HkdfSha512, "HKDF/SHA-512"),
        // HKDF SHA-3
        Register<HkdfSha3256>(DerivationAlgorithms.HkdfSha3256, "HKDF/SHA3-256"),
        Register<HkdfSha3384>(DerivationAlgorithms.HkdfSha3384, "HKDF/SHA3-384"),
        Register<HkdfSha3512>(DerivationAlgorithms.HkdfSha3512, "HKDF/SHA3-512"),
        // KMAC
        Register<Kmac128Kdf>(DerivationAlgorithms.Kmac128Kdf, "KMAC-128-KDF"),
        Register<Kmac256Kdf>(DerivationAlgorithms.Kmac256Kdf, "KMAC-256-KDF"),
        // PBKDF2 SHA-2
        Register<Pbkdf2Sha256>(DerivationAlgorithms.Pbkdf2Sha256, "PBKDF2-HMAC/SHA-256"),
        Register<Pbkdf2Sha384>(DerivationAlgorithms.Pbkdf2Sha384, "PBKDF2-HMAC/SHA-384"),
        Register<Pbkdf2Sha512>(DerivationAlgorithms.Pbkdf2Sha512, "PBKDF2-HMAC/SHA-512"),
        // PBKDF2 SHA-3
        Register<Pbkdf2Sha3256>(DerivationAlgorithms.Pbkdf2Sha3256, "PBKDF2-HMAC/SHA3-256"),
        Register<Pbkdf2Sha3384>(DerivationAlgorithms.Pbkdf2Sha3384, "PBKDF2-HMAC/SHA3-384"),
        Register<Pbkdf2Sha3512>(DerivationAlgorithms.Pbkdf2Sha3512, "PBKDF2-HMAC/SHA3-512"),
        // Memory-Hard
        Register<Scrypt>(DerivationAlgorithms.Scrypt, "SCRYPT"),
        Register<Argon2Id>(DerivationAlgorithms.Argon2Id, "ARGON2ID"),
        Register<Bcrypt>(DerivationAlgorithms.Bcrypt, "BCRYPT"),

        Register<Sha256>(DigestAlgorithms.Sha256, "SHA-256"),
        Register<Sha384>(DigestAlgorithms.Sha384, "SHA-384"),
        Register<Sha512>(DigestAlgorithms.Sha512, "SHA-512"),
        Register<Sha3256>(DigestAlgorithms.Sha3256, "SHA3-256"),
        Register<Sha3384>(DigestAlgorithms.Sha3384, "SHA3-384"),
        Register<Sha3512>(DigestAlgorithms.Sha3512, "SHA3-512"),
        Register<Shake128>(DigestAlgorithms.Shake128, "SHAKE-128"),
        Register<Shake256>(DigestAlgorithms.Shake256, "SHAKE-256"),
        Register<CShake128>(DigestAlgorithms.CShake128, "CSHAKE-128"),
        Register<CShake256>(DigestAlgorithms.CShake256, "CSHAKE-256"),
        Register<Blake2b256>(DigestAlgorithms.Blake2b256, "BLAKE2B-256"),
        Register<Blake2b512>(DigestAlgorithms.Blake2b512, "BLAKE2B-512"),
        Register<Blake2s256>(DigestAlgorithms.Blake2s256, "BLAKE2S-256"),
        Register<Blake3>(DigestAlgorithms.Blake3, "BLAKE3"),

        Register<MlKem512>(EncapsulationAlgorithms.MlKem512, "ML-KEM-512"),
        Register<MlKem768>(EncapsulationAlgorithms.MlKem768, "ML-KEM-768"),
        Register<MlKem1024>(EncapsulationAlgorithms.MlKem1024, "ML-KEM-1024"),
        Register<X25519MlKem768>(EncapsulationAlgorithms.X25519MlKem768, "X25519MLKEM768"),

        Register<Base64>(EncodingAlgorithms.Base64, "BASE64"),

        Register<Aes128Cbc>(EncryptionAlgorithms.Aes128Cbc, "AES-128-CBC"),
        Register<Aes192Cbc>(EncryptionAlgorithms.Aes192Cbc, "AES-192-CBC"),
        Register<Aes256Cbc>(EncryptionAlgorithms.Aes256Cbc, "AES-256-CBC"),
        Register<Aes128Gcm>(EncryptionAlgorithms.Aes128Gcm, "AES-128-GCM"),
        Register<Aes192Gcm>(EncryptionAlgorithms.Aes192Gcm, "AES-192-GCM"),
        Register<Aes256Gcm>(EncryptionAlgorithms.Aes256Gcm, "AES-256-GCM"),
        Register<Twofish128Cbc>(EncryptionAlgorithms.Twofish128Cbc, "TWOFISH-128-CBC"),
        Register<Twofish192Cbc>(EncryptionAlgorithms.Twofish192Cbc, "TWOFISH-192-CBC"),
        Register<Twofish256Cbc>(EncryptionAlgorithms.Twofish256Cbc, "TWOFISH-256-CBC"),
        Register<Twofish128Gcm>(EncryptionAlgorithms.Twofish128Gcm, "TWOFISH-128-GCM"),
        Register<Twofish192Gcm>(EncryptionAlgorithms.Twofish192Gcm, "TWOFISH-192-GCM"),
        Register<Twofish256Gcm>(EncryptionAlgorithms.Twofish256Gcm, "TWOFISH-256-GCM"),
        Register<Threefish256Cbc>(EncryptionAlgorithms.Threefish256Cbc, "THREEFISH-256-CBC"),
        Register<Threefish512Cbc>(EncryptionAlgorithms.Threefish512Cbc, "THREEFISH-512-CBC"),
        Register<Threefish1024Cbc>(EncryptionAlgorithms.Threefish1024Cbc, "THREEFISH-1024-CBC"),
        Register<ChaCha20Poly1305>(EncryptionAlgorithms.ChaCha20Poly1305, "CHACHA20-POLY1305"),
        Register<Aes128Ccm>(EncryptionAlgorithms.Aes128Ccm, "AES-128-CCM"),
        Register<Aes192Ccm>(EncryptionAlgorithms.Aes192Ccm, "AES-192-CCM"),
        Register<Aes256Ccm>(EncryptionAlgorithms.Aes256Ccm, "AES-256-CCM"),
        Register<Aes128Ccm8>(EncryptionAlgorithms.Aes128Ccm8, "AES-128-CCM-8"),
        Register<Aes128Ctr>(EncryptionAlgorithms.Aes128Ctr, "AES-128-CTR"),
        Register<Aes192Ctr>(EncryptionAlgorithms.Aes192Ctr, "AES-192-CTR"),
        Register<Aes256Ctr>(EncryptionAlgorithms.Aes256Ctr, "AES-256-CTR"),
        Register<Aes128Xts>(EncryptionAlgorithms.Aes128Xts, "AES-128-XTS"),
        Register<Aes256Xts>(EncryptionAlgorithms.Aes256Xts, "AES-256-XTS"),
        Register<Aes128GcmSiv>(EncryptionAlgorithms.Aes128GcmSiv, "AES-128-GCM-SIV"),
        Register<Aes256GcmSiv>(EncryptionAlgorithms.Aes256GcmSiv, "AES-256-GCM-SIV"),
        Register<XChaCha20Poly1305>(EncryptionAlgorithms.XChaCha20Poly1305, "XCHACHA20-POLY1305"),

        Register<Rsa2048OaepSha256>(AsymmetricEncryptionAlgorithms.Rsa2048OaepSha256, "RSA-2048-OAEP/SHA-256"),
        Register<Rsa3072OaepSha256>(AsymmetricEncryptionAlgorithms.Rsa3072OaepSha256, "RSA-3072-OAEP/SHA-256"),
        Register<Rsa4096OaepSha256>(AsymmetricEncryptionAlgorithms.Rsa4096OaepSha256, "RSA-4096-OAEP/SHA-256"),

        Register<EcdhNistP256>(ExchangeAlgorithms.EcdhNistP256, "ECDH-NIST-P256"),
        Register<EcdhNistP384>(ExchangeAlgorithms.EcdhNistP384, "ECDH-NIST-P384"),
        Register<EcdhNistP521>(ExchangeAlgorithms.EcdhNistP521, "ECDH-NIST-P521"),
        Register<EcdhBrainpoolP256>(ExchangeAlgorithms.EcdhBrainpoolP256, "ECDH-BRAINPOOL-P256"),
        Register<EcdhBrainpoolP384>(ExchangeAlgorithms.EcdhBrainpoolP384, "ECDH-BRAINPOOL-P384"),
        Register<EcdhBrainpoolP512>(ExchangeAlgorithms.EcdhBrainpoolP512, "ECDH-BRAINPOOL-P512"),
        Register<EcdhSecp256K1>(ExchangeAlgorithms.EcdhSecp256K1, "ECDH-SECP256K1"),
        Register<X25519>(ExchangeAlgorithms.X25519, "X25519"),
        Register<X448>(ExchangeAlgorithms.X448, "X448"),
        Register<Ffdhe2048>(ExchangeAlgorithms.Ffdhe2048, "FFDHE-2048"),
        Register<Ffdhe3072>(ExchangeAlgorithms.Ffdhe3072, "FFDHE-3072"),
        Register<Ffdhe4096>(ExchangeAlgorithms.Ffdhe4096, "FFDHE-4096"),
        Register<Ffdhe6144>(ExchangeAlgorithms.Ffdhe6144, "FFDHE-6144"),
        Register<Ffdhe8192>(ExchangeAlgorithms.Ffdhe8192, "FFDHE-8192"),

        Register<Ed25519>(SignatureAlgorithms.Ed25519, "ED25519"),
        Register<Ed448>(SignatureAlgorithms.Ed448, "ED448"),
        Register<MlDsa44>(SignatureAlgorithms.MlDsa44, "ML-DSA-44"),
        Register<HashMlDsa44>(SignatureAlgorithms.HashMlDsa44, "HASHML-DSA-44"),
        Register<MlDsa65>(SignatureAlgorithms.MlDsa65, "ML-DSA-65"),
        Register<HashMlDsa65>(SignatureAlgorithms.HashMlDsa65, "HASHML-DSA-65"),
        Register<MlDsa87>(SignatureAlgorithms.MlDsa87, "ML-DSA-87"),
        Register<HashMlDsa87>(SignatureAlgorithms.HashMlDsa87, "HASHML-DSA-87"),
        // FN-DSA
        Register<FnDsa512>(SignatureAlgorithms.FnDsa512, "FN-DSA-512"),
        Register<FnDsa1024>(SignatureAlgorithms.FnDsa1024, "FN-DSA-1024"),
        // SLH-DSA
        Register<SlhDsaSha2128S>(SignatureAlgorithms.SlhDsaSha2128S, "SLH-DSA-SHA2-128S"),
        Register<SlhDsaShake128S>(SignatureAlgorithms.SlhDsaShake128S, "SLH-DSA-SHAKE-128S"),
        Register<SlhDsaSha2128F>(SignatureAlgorithms.SlhDsaSha2128F, "SLH-DSA-SHA2-128F"),
        Register<SlhDsaShake128F>(SignatureAlgorithms.SlhDsaShake128F, "SLH-DSA-SHAKE-128F"),
        Register<SlhDsaSha2192S>(SignatureAlgorithms.SlhDsaSha2192S, "SLH-DSA-SHA2-192S"),
        Register<SlhDsaShake192S>(SignatureAlgorithms.SlhDsaShake192S, "SLH-DSA-SHAKE-192S"),
        Register<SlhDsaSha2192F>(SignatureAlgorithms.SlhDsaSha2192F, "SLH-DSA-SHA2-192F"),
        Register<SlhDsaShake192F>(SignatureAlgorithms.SlhDsaShake192F, "SLH-DSA-SHAKE-192F"),
        Register<SlhDsaSha2256S>(SignatureAlgorithms.SlhDsaSha2256S, "SLH-DSA-SHA2-256S"),
        Register<SlhDsaShake256S>(SignatureAlgorithms.SlhDsaShake256S, "SLH-DSA-SHAKE-256S"),
        Register<SlhDsaSha2256F>(SignatureAlgorithms.SlhDsaSha2256F, "SLH-DSA-SHA2-256F"),
        Register<SlhDsaShake256F>(SignatureAlgorithms.SlhDsaShake256F, "SLH-DSA-SHAKE-256F"),
        Register<HashSlhDsaSha2128S>(SignatureAlgorithms.HashSlhDsaSha2128S, "HASHSLH-DSA-SHA2-128S-WITH-SHA256"),
        Register<HashSlhDsaShake128S>(SignatureAlgorithms.HashSlhDsaShake128S, "HASHSLH-DSA-SHAKE-128S-WITH-SHAKE128"),
        Register<HashSlhDsaSha2128F>(SignatureAlgorithms.HashSlhDsaSha2128F, "HASHSLH-DSA-SHA2-128F-WITH-SHA256"),
        Register<HashSlhDsaShake128F>(SignatureAlgorithms.HashSlhDsaShake128F, "HASHSLH-DSA-SHAKE-128F-WITH-SHAKE128"),
        Register<HashSlhDsaSha2192S>(SignatureAlgorithms.HashSlhDsaSha2192S, "HASHSLH-DSA-SHA2-192S-WITH-SHA512"),
        Register<HashSlhDsaShake192S>(SignatureAlgorithms.HashSlhDsaShake192S, "HASHSLH-DSA-SHAKE-192S-WITH-SHAKE256"),
        Register<HashSlhDsaSha2192F>(SignatureAlgorithms.HashSlhDsaSha2192F, "HASHSLH-DSA-SHA2-192F-WITH-SHA512"),
        Register<HashSlhDsaShake192F>(SignatureAlgorithms.HashSlhDsaShake192F, "HASHSLH-DSA-SHAKE-192F-WITH-SHAKE256"),
        Register<HashSlhDsaSha2256S>(SignatureAlgorithms.HashSlhDsaSha2256S, "HASHSLH-DSA-SHA2-256S-WITH-SHA512"),
        Register<HashSlhDsaShake256S>(SignatureAlgorithms.HashSlhDsaShake256S, "HASHSLH-DSA-SHAKE-256S-WITH-SHAKE256"),
        Register<HashSlhDsaSha2256F>(SignatureAlgorithms.HashSlhDsaSha2256F, "HASHSLH-DSA-SHA2-256F-WITH-SHA512"),
        Register<HashSlhDsaShake256F>(SignatureAlgorithms.HashSlhDsaShake256F, "HASHSLH-DSA-SHAKE-256F-WITH-SHAKE256"),
        // ECDSA NIST P256
        Register<EcdsaNistP256Sha256>(SignatureAlgorithms.EcdsaNistP256Sha256, "ECDSA-NIST-P256/SHA-256"),
        Register<EcdsaNistP256Sha384>(SignatureAlgorithms.EcdsaNistP256Sha384, "ECDSA-NIST-P256/SHA-384"),
        Register<EcdsaNistP256Sha512>(SignatureAlgorithms.EcdsaNistP256Sha512, "ECDSA-NIST-P256/SHA-512"),
        Register<EcdsaNistP256Sha3256>(SignatureAlgorithms.EcdsaNistP256Sha3256, "ECDSA-NIST-P256/SHA3-256"),
        Register<EcdsaNistP256Sha3384>(SignatureAlgorithms.EcdsaNistP256Sha3384, "ECDSA-NIST-P256/SHA3-384"),
        Register<EcdsaNistP256Sha3512>(SignatureAlgorithms.EcdsaNistP256Sha3512, "ECDSA-NIST-P256/SHA3-512"),
        // ECDSA NIST P384
        Register<EcdsaNistP384Sha256>(SignatureAlgorithms.EcdsaNistP384Sha256, "ECDSA-NIST-P384/SHA-256"),
        Register<EcdsaNistP384Sha384>(SignatureAlgorithms.EcdsaNistP384Sha384, "ECDSA-NIST-P384/SHA-384"),
        Register<EcdsaNistP384Sha512>(SignatureAlgorithms.EcdsaNistP384Sha512, "ECDSA-NIST-P384/SHA-512"),
        Register<EcdsaNistP384Sha3256>(SignatureAlgorithms.EcdsaNistP384Sha3256, "ECDSA-NIST-P384/SHA3-256"),
        Register<EcdsaNistP384Sha3384>(SignatureAlgorithms.EcdsaNistP384Sha3384, "ECDSA-NIST-P384/SHA3-384"),
        Register<EcdsaNistP384Sha3512>(SignatureAlgorithms.EcdsaNistP384Sha3512, "ECDSA-NIST-P384/SHA3-512"),
        // ECDSA NIST P521
        Register<EcdsaNistP521Sha256>(SignatureAlgorithms.EcdsaNistP521Sha256, "ECDSA-NIST-P521/SHA-256"),
        Register<EcdsaNistP521Sha384>(SignatureAlgorithms.EcdsaNistP521Sha384, "ECDSA-NIST-P521/SHA-384"),
        Register<EcdsaNistP521Sha512>(SignatureAlgorithms.EcdsaNistP521Sha512, "ECDSA-NIST-P521/SHA-512"),
        Register<EcdsaNistP521Sha3256>(SignatureAlgorithms.EcdsaNistP521Sha3256, "ECDSA-NIST-P521/SHA3-256"),
        Register<EcdsaNistP521Sha3384>(SignatureAlgorithms.EcdsaNistP521Sha3384, "ECDSA-NIST-P521/SHA3-384"),
        Register<EcdsaNistP521Sha3512>(SignatureAlgorithms.EcdsaNistP521Sha3512, "ECDSA-NIST-P521/SHA3-512"),
        // ECDSA Brainpool P256
        Register<EcdsaBrainpoolP256Sha256>(SignatureAlgorithms.EcdsaBrainpoolP256Sha256, "ECDSA-BRAINPOOL-P256/SHA-256"),
        Register<EcdsaBrainpoolP256Sha384>(SignatureAlgorithms.EcdsaBrainpoolP256Sha384, "ECDSA-BRAINPOOL-P256/SHA-384"),
        Register<EcdsaBrainpoolP256Sha512>(SignatureAlgorithms.EcdsaBrainpoolP256Sha512, "ECDSA-BRAINPOOL-P256/SHA-512"),
        Register<EcdsaBrainpoolP256Sha3256>(SignatureAlgorithms.EcdsaBrainpoolP256Sha3256, "ECDSA-BRAINPOOL-P256/SHA3-256"),
        Register<EcdsaBrainpoolP256Sha3384>(SignatureAlgorithms.EcdsaBrainpoolP256Sha3384, "ECDSA-BRAINPOOL-P256/SHA3-384"),
        Register<EcdsaBrainpoolP256Sha3512>(SignatureAlgorithms.EcdsaBrainpoolP256Sha3512, "ECDSA-BRAINPOOL-P256/SHA3-512"),
        // ECDSA Brainpool P384
        Register<EcdsaBrainpoolP384Sha256>(SignatureAlgorithms.EcdsaBrainpoolP384Sha256, "ECDSA-BRAINPOOL-P384/SHA-256"),
        Register<EcdsaBrainpoolP384Sha384>(SignatureAlgorithms.EcdsaBrainpoolP384Sha384, "ECDSA-BRAINPOOL-P384/SHA-384"),
        Register<EcdsaBrainpoolP384Sha512>(SignatureAlgorithms.EcdsaBrainpoolP384Sha512, "ECDSA-BRAINPOOL-P384/SHA-512"),
        Register<EcdsaBrainpoolP384Sha3256>(SignatureAlgorithms.EcdsaBrainpoolP384Sha3256, "ECDSA-BRAINPOOL-P384/SHA3-256"),
        Register<EcdsaBrainpoolP384Sha3384>(SignatureAlgorithms.EcdsaBrainpoolP384Sha3384, "ECDSA-BRAINPOOL-P384/SHA3-384"),
        Register<EcdsaBrainpoolP384Sha3512>(SignatureAlgorithms.EcdsaBrainpoolP384Sha3512, "ECDSA-BRAINPOOL-P384/SHA3-512"),
        // ECDSA Brainpool P512
        Register<EcdsaBrainpoolP512Sha256>(SignatureAlgorithms.EcdsaBrainpoolP512Sha256, "ECDSA-BRAINPOOL-P512/SHA-256"),
        Register<EcdsaBrainpoolP512Sha384>(SignatureAlgorithms.EcdsaBrainpoolP512Sha384, "ECDSA-BRAINPOOL-P512/SHA-384"),
        Register<EcdsaBrainpoolP512Sha512>(SignatureAlgorithms.EcdsaBrainpoolP512Sha512, "ECDSA-BRAINPOOL-P512/SHA-512"),
        Register<EcdsaBrainpoolP512Sha3256>(SignatureAlgorithms.EcdsaBrainpoolP512Sha3256, "ECDSA-BRAINPOOL-P512/SHA3-256"),
        Register<EcdsaBrainpoolP512Sha3384>(SignatureAlgorithms.EcdsaBrainpoolP512Sha3384, "ECDSA-BRAINPOOL-P512/SHA3-384"),
        Register<EcdsaBrainpoolP512Sha3512>(SignatureAlgorithms.EcdsaBrainpoolP512Sha3512, "ECDSA-BRAINPOOL-P512/SHA3-512"),
        // ECDSA Secp256k1
        Register<EcdsaSecp256K1Sha256>(SignatureAlgorithms.EcdsaSecp256K1Sha256, "ECDSA-SECP256K1/SHA-256"),
        Register<EcdsaSecp256K1Sha384>(SignatureAlgorithms.EcdsaSecp256K1Sha384, "ECDSA-SECP256K1/SHA-384"),
        Register<EcdsaSecp256K1Sha512>(SignatureAlgorithms.EcdsaSecp256K1Sha512, "ECDSA-SECP256K1/SHA-512"),
        Register<EcdsaSecp256K1Sha3256>(SignatureAlgorithms.EcdsaSecp256K1Sha3256, "ECDSA-SECP256K1/SHA3-256"),
        Register<EcdsaSecp256K1Sha3384>(SignatureAlgorithms.EcdsaSecp256K1Sha3384, "ECDSA-SECP256K1/SHA3-384"),
        Register<EcdsaSecp256K1Sha3512>(SignatureAlgorithms.EcdsaSecp256K1Sha3512, "ECDSA-SECP256K1/SHA3-512"),
        // RSA 1024
        Register<Rsa1024Pkcs1Sha256>(SignatureAlgorithms.Rsa1024Pkcs1Sha256, "RSA-1024-PKCS1/SHA-256"),
        Register<Rsa1024Pkcs1Sha384>(SignatureAlgorithms.Rsa1024Pkcs1Sha384, "RSA-1024-PKCS1/SHA-384"),
        Register<Rsa1024Pkcs1Sha512>(SignatureAlgorithms.Rsa1024Pkcs1Sha512, "RSA-1024-PKCS1/SHA-512"),
        Register<Rsa1024Pkcs1Sha3256>(SignatureAlgorithms.Rsa1024Pkcs1Sha3256, "RSA-1024-PKCS1/SHA3-256"),
        Register<Rsa1024Pkcs1Sha3384>(SignatureAlgorithms.Rsa1024Pkcs1Sha3384, "RSA-1024-PKCS1/SHA3-384"),
        Register<Rsa1024Pkcs1Sha3512>(SignatureAlgorithms.Rsa1024Pkcs1Sha3512, "RSA-1024-PKCS1/SHA3-512"),
        Register<Rsa1024PssSha256>(SignatureAlgorithms.Rsa1024PssSha256, "RSA-1024-PSS/SHA-256"),
        Register<Rsa1024PssSha384>(SignatureAlgorithms.Rsa1024PssSha384, "RSA-1024-PSS/SHA-384"),
        Register<Rsa1024PssSha512>(SignatureAlgorithms.Rsa1024PssSha512, "RSA-1024-PSS/SHA-512"),
        Register<Rsa1024PssSha3256>(SignatureAlgorithms.Rsa1024PssSha3256, "RSA-1024-PSS/SHA3-256"),
        Register<Rsa1024PssSha3384>(SignatureAlgorithms.Rsa1024PssSha3384, "RSA-1024-PSS/SHA3-384"),
        Register<Rsa1024PssSha3512>(SignatureAlgorithms.Rsa1024PssSha3512, "RSA-1024-PSS/SHA3-512"),
        // RSA 2048
        Register<Rsa2048Pkcs1Sha256>(SignatureAlgorithms.Rsa2048Pkcs1Sha256, "RSA-2048-PKCS1/SHA-256"),
        Register<Rsa2048Pkcs1Sha384>(SignatureAlgorithms.Rsa2048Pkcs1Sha384, "RSA-2048-PKCS1/SHA-384"),
        Register<Rsa2048Pkcs1Sha512>(SignatureAlgorithms.Rsa2048Pkcs1Sha512, "RSA-2048-PKCS1/SHA-512"),
        Register<Rsa2048Pkcs1Sha3256>(SignatureAlgorithms.Rsa2048Pkcs1Sha3256, "RSA-2048-PKCS1/SHA3-256"),
        Register<Rsa2048Pkcs1Sha3384>(SignatureAlgorithms.Rsa2048Pkcs1Sha3384, "RSA-2048-PKCS1/SHA3-384"),
        Register<Rsa2048Pkcs1Sha3512>(SignatureAlgorithms.Rsa2048Pkcs1Sha3512, "RSA-2048-PKCS1/SHA3-512"),
        Register<Rsa2048PssSha256>(SignatureAlgorithms.Rsa2048PssSha256, "RSA-2048-PSS/SHA-256"),
        Register<Rsa2048PssSha384>(SignatureAlgorithms.Rsa2048PssSha384, "RSA-2048-PSS/SHA-384"),
        Register<Rsa2048PssSha512>(SignatureAlgorithms.Rsa2048PssSha512, "RSA-2048-PSS/SHA-512"),
        Register<Rsa2048PssSha3256>(SignatureAlgorithms.Rsa2048PssSha3256, "RSA-2048-PSS/SHA3-256"),
        Register<Rsa2048PssSha3384>(SignatureAlgorithms.Rsa2048PssSha3384, "RSA-2048-PSS/SHA3-384"),
        Register<Rsa2048PssSha3512>(SignatureAlgorithms.Rsa2048PssSha3512, "RSA-2048-PSS/SHA3-512"),
        // RSA 3072
        Register<Rsa3072Pkcs1Sha256>(SignatureAlgorithms.Rsa3072Pkcs1Sha256, "RSA-3072-PKCS1/SHA-256"),
        Register<Rsa3072Pkcs1Sha384>(SignatureAlgorithms.Rsa3072Pkcs1Sha384, "RSA-3072-PKCS1/SHA-384"),
        Register<Rsa3072Pkcs1Sha512>(SignatureAlgorithms.Rsa3072Pkcs1Sha512, "RSA-3072-PKCS1/SHA-512"),
        Register<Rsa3072Pkcs1Sha3256>(SignatureAlgorithms.Rsa3072Pkcs1Sha3256, "RSA-3072-PKCS1/SHA3-256"),
        Register<Rsa3072Pkcs1Sha3384>(SignatureAlgorithms.Rsa3072Pkcs1Sha3384, "RSA-3072-PKCS1/SHA3-384"),
        Register<Rsa3072Pkcs1Sha3512>(SignatureAlgorithms.Rsa3072Pkcs1Sha3512, "RSA-3072-PKCS1/SHA3-512"),
        Register<Rsa3072PssSha256>(SignatureAlgorithms.Rsa3072PssSha256, "RSA-3072-PSS/SHA-256"),
        Register<Rsa3072PssSha384>(SignatureAlgorithms.Rsa3072PssSha384, "RSA-3072-PSS/SHA-384"),
        Register<Rsa3072PssSha512>(SignatureAlgorithms.Rsa3072PssSha512, "RSA-3072-PSS/SHA-512"),
        Register<Rsa3072PssSha3256>(SignatureAlgorithms.Rsa3072PssSha3256, "RSA-3072-PSS/SHA3-256"),
        Register<Rsa3072PssSha3384>(SignatureAlgorithms.Rsa3072PssSha3384, "RSA-3072-PSS/SHA3-384"),
        Register<Rsa3072PssSha3512>(SignatureAlgorithms.Rsa3072PssSha3512, "RSA-3072-PSS/SHA3-512"),
        // RSA 4096
        Register<Rsa4096Pkcs1Sha256>(SignatureAlgorithms.Rsa4096Pkcs1Sha256, "RSA-4096-PKCS1/SHA-256"),
        Register<Rsa4096Pkcs1Sha384>(SignatureAlgorithms.Rsa4096Pkcs1Sha384, "RSA-4096-PKCS1/SHA-384"),
        Register<Rsa4096Pkcs1Sha512>(SignatureAlgorithms.Rsa4096Pkcs1Sha512, "RSA-4096-PKCS1/SHA-512"),
        Register<Rsa4096Pkcs1Sha3256>(SignatureAlgorithms.Rsa4096Pkcs1Sha3256, "RSA-4096-PKCS1/SHA3-256"),
        Register<Rsa4096Pkcs1Sha3384>(SignatureAlgorithms.Rsa4096Pkcs1Sha3384, "RSA-4096-PKCS1/SHA3-384"),
        Register<Rsa4096Pkcs1Sha3512>(SignatureAlgorithms.Rsa4096Pkcs1Sha3512, "RSA-4096-PKCS1/SHA3-512"),
        Register<Rsa4096PssSha256>(SignatureAlgorithms.Rsa4096PssSha256, "RSA-4096-PSS/SHA-256"),
        Register<Rsa4096PssSha384>(SignatureAlgorithms.Rsa4096PssSha384, "RSA-4096-PSS/SHA-384"),
        Register<Rsa4096PssSha512>(SignatureAlgorithms.Rsa4096PssSha512, "RSA-4096-PSS/SHA-512"),
        Register<Rsa4096PssSha3256>(SignatureAlgorithms.Rsa4096PssSha3256, "RSA-4096-PSS/SHA3-256"),
        Register<Rsa4096PssSha3384>(SignatureAlgorithms.Rsa4096PssSha3384, "RSA-4096-PSS/SHA3-384"),
        Register<Rsa4096PssSha3512>(SignatureAlgorithms.Rsa4096PssSha3512, "RSA-4096-PSS/SHA3-512"),
        // RSA 8192
        Register<Rsa8192Pkcs1Sha256>(SignatureAlgorithms.Rsa8192Pkcs1Sha256, "RSA-8192-PKCS1/SHA-256"),
        Register<Rsa8192Pkcs1Sha384>(SignatureAlgorithms.Rsa8192Pkcs1Sha384, "RSA-8192-PKCS1/SHA-384"),
        Register<Rsa8192Pkcs1Sha512>(SignatureAlgorithms.Rsa8192Pkcs1Sha512, "RSA-8192-PKCS1/SHA-512"),
        Register<Rsa8192Pkcs1Sha3256>(SignatureAlgorithms.Rsa8192Pkcs1Sha3256, "RSA-8192-PKCS1/SHA3-256"),
        Register<Rsa8192Pkcs1Sha3384>(SignatureAlgorithms.Rsa8192Pkcs1Sha3384, "RSA-8192-PKCS1/SHA3-384"),
        Register<Rsa8192Pkcs1Sha3512>(SignatureAlgorithms.Rsa8192Pkcs1Sha3512, "RSA-8192-PKCS1/SHA3-512"),
        Register<Rsa8192PssSha256>(SignatureAlgorithms.Rsa8192PssSha256, "RSA-8192-PSS/SHA-256"),
        Register<Rsa8192PssSha384>(SignatureAlgorithms.Rsa8192PssSha384, "RSA-8192-PSS/SHA-384"),
        Register<Rsa8192PssSha512>(SignatureAlgorithms.Rsa8192PssSha512, "RSA-8192-PSS/SHA-512"),
        Register<Rsa8192PssSha3256>(SignatureAlgorithms.Rsa8192PssSha3256, "RSA-8192-PSS/SHA3-256"),
        Register<Rsa8192PssSha3384>(SignatureAlgorithms.Rsa8192PssSha3384, "RSA-8192-PSS/SHA3-384"),
        Register<Rsa8192PssSha3512>(SignatureAlgorithms.Rsa8192PssSha3512, "RSA-8192-PSS/SHA3-512"),
    ];

    internal sealed record Registration(AlgorithmDescriptor Descriptor, Func<IAlgorithm> Create);
}
