using System.Collections.Concurrent;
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

public static class AlgorithmFactory
{
    private static readonly ConcurrentDictionary<(AlgorithmType, string), Enum> IdentifierToEnumMap = new();
    private static readonly HashSet<AlgorithmType> InitializedTypes = [];
    private static readonly object CacheLock = new();

    /// <summary>
    /// Gets a new instance of an algorithm by its Type and Enum.
    /// </summary>
    public static IAlgorithm GetAlgorithm(AlgorithmType type, Enum algorithmEnum)
    {
        return (type, algorithmEnum) switch
        {
            (AlgorithmType.Authentication, AuthenticationAlgorithms alg) => CreateAuthentication(alg),
            (AlgorithmType.Derivation, DerivationAlgorithms alg) => CreateDerivation(alg),
            (AlgorithmType.Digest, DigestAlgorithms alg) => CreateDigest(alg),
            (AlgorithmType.Encapsulation, EncapsulationAlgorithms alg) => CreateEncapsulation(alg),
            (AlgorithmType.Encoding, EncodingAlgorithms alg) => CreateEncoding(alg),
            (AlgorithmType.Encryption, EncryptionAlgorithms alg) => CreateEncryption(alg),
            (AlgorithmType.Exchange, ExchangeAlgorithms alg) => CreateExchange(alg),
            (AlgorithmType.Signature, SignatureAlgorithms alg) => CreateSignature(alg),
            (AlgorithmType.AsymmetricEncryption, AsymmetricEncryptionAlgorithms alg) =>
                CreateAsymmetricEncryption(alg),
            _ => throw new ArgumentException(
                $"Undefined combination of type {type} and algorithm {algorithmEnum}.",
                nameof(algorithmEnum))
        };
    }

    /// <summary>
    /// Gets a new instance of an algorithm by its Type and String Identifier.
    /// </summary>
    public static IAlgorithm GetAlgorithm(AlgorithmType type, string identifier)
    {
        if (string.IsNullOrWhiteSpace(identifier))
        {
            throw new ArgumentException("Identifier cannot be null or empty.", nameof(identifier));
        }

        if (IdentifierToEnumMap.TryGetValue((type, identifier), out var enumValue))
        {
            return GetAlgorithm(type, enumValue);
        }

        InitializeCacheForType(type);

        if (IdentifierToEnumMap.TryGetValue((type, identifier), out enumValue))
        {
            return GetAlgorithm(type, enumValue);
        }

        throw new NotSupportedException($"Algorithm with identifier '{identifier}' is not supported for type {type}.");
    }

    /// <summary>
    /// Generic helper to get a typed algorithm instance.
    /// </summary>
    public static T GetAlgorithm<T>(AlgorithmType type, string identifier) where T : class, IAlgorithm
    {
        var instance = GetAlgorithm(type, identifier);
        
        if (instance is T typedInstance)
        {
            return typedInstance;
        }

        throw new InvalidCastException($"Algorithm '{identifier}' (Type: {type}) is not assignable to {typeof(T).Name}.");
    }

    /// <summary>
    /// Resolves the enum value for a given algorithm type and string identifier.
    /// </summary>
    public static Enum GetAlgorithmEnum(AlgorithmType type, string identifier)
    {
        if (string.IsNullOrWhiteSpace(identifier))
        {
            throw new ArgumentException("Identifier cannot be null or empty.", nameof(identifier));
        }

        if (IdentifierToEnumMap.TryGetValue((type, identifier), out var enumValue))
        {
            return enumValue;
        }

        InitializeCacheForType(type);

        if (IdentifierToEnumMap.TryGetValue((type, identifier), out enumValue))
        {
            return enumValue;
        }

        throw new NotSupportedException($"Algorithm with identifier '{identifier}' is not supported for type {type}.");
    }

    /// <summary>
    /// Resolves the typed enum value for a given algorithm type and string identifier.
    /// </summary>
    public static TEnum GetAlgorithmEnum<TEnum>(AlgorithmType type, string identifier) where TEnum : struct, Enum
    {
        var enumValue = GetAlgorithmEnum(type, identifier);
        return (TEnum)enumValue;
    }

    private static void InitializeCacheForType(AlgorithmType type)
    {
        lock (CacheLock)
        {
            if (InitializedTypes.Contains(type))
            {
                return;
            }

            switch (type)
            {
                case AlgorithmType.Authentication:
                    RegisterAll<AuthenticationAlgorithms>(type, CreateAuthentication);
                    break;
                case AlgorithmType.Derivation:
                    RegisterAll<DerivationAlgorithms>(type, CreateDerivation);
                    break;
                case AlgorithmType.Digest:
                    RegisterAll<DigestAlgorithms>(type, CreateDigest);
                    break;
                case AlgorithmType.Encapsulation:
                    RegisterAll<EncapsulationAlgorithms>(type, CreateEncapsulation);
                    break;
                case AlgorithmType.Encoding:
                    RegisterAll<EncodingAlgorithms>(type, CreateEncoding);
                    break;
                case AlgorithmType.Encryption:
                    RegisterAll<EncryptionAlgorithms>(type, CreateEncryption);
                    break;
                case AlgorithmType.Exchange:
                    RegisterAll<ExchangeAlgorithms>(type, CreateExchange);
                    break;
                case AlgorithmType.Signature:
                    RegisterAll<SignatureAlgorithms>(type, CreateSignature);
                    break;
                case AlgorithmType.AsymmetricEncryption:
                    RegisterAll<AsymmetricEncryptionAlgorithms>(type, CreateAsymmetricEncryption);
                    break;
                case AlgorithmType.Unknown:
                default:
                    throw new ArgumentOutOfRangeException(nameof(type), type, "Unknown algorithm type.");
            }

            InitializedTypes.Add(type);
        }
    }

    private static void RegisterAll<TEnum>(AlgorithmType type, Func<TEnum, IAlgorithm> factory) where TEnum : struct, Enum
    {
        foreach (var value in Enum.GetValues<TEnum>())
        {
            var instance = factory(value);
            IdentifierToEnumMap.TryAdd((type, instance.Identifier), value);
        }
    }

    // --- Creation Methods (Keep switch expressions for readability) ---

    private static IAuthenticationAlgorithm CreateAuthentication(AuthenticationAlgorithms alg) => alg switch
    {
        AuthenticationAlgorithms.Kmac128 => new Kmac128(),
        AuthenticationAlgorithms.Kmac256 => new Kmac256(),
        AuthenticationAlgorithms.KmacXof128 => new KmacXof128(),
        AuthenticationAlgorithms.KmacXof256 => new KmacXof256(),
        
        // HMAC SHA-2
        AuthenticationAlgorithms.HmacSha256 => new HmacSha256(),
        AuthenticationAlgorithms.HmacSha384 => new HmacSha384(),
        AuthenticationAlgorithms.HmacSha512 => new HmacSha512(),
        
        // HMAC SHA-3
        AuthenticationAlgorithms.HmacSha3256 => new HmacSha3256(),
        AuthenticationAlgorithms.HmacSha3384 => new HmacSha3384(),
        AuthenticationAlgorithms.HmacSha3512 => new HmacSha3512(),
        
        _ => throw new ArgumentOutOfRangeException(nameof(alg), alg, "Unsupported authentication algorithm.")
    };

    private static IDerivationAlgorithm CreateDerivation(DerivationAlgorithms alg) => alg switch
    {
        // HKDF SHA-2
        DerivationAlgorithms.HkdfSha256 => new HkdfSha256(),
        DerivationAlgorithms.HkdfSha384 => new HkdfSha384(),
        DerivationAlgorithms.HkdfSha512 => new HkdfSha512(),

        // HKDF SHA-3
        DerivationAlgorithms.HkdfSha3256 => new HkdfSha3256(),
        DerivationAlgorithms.HkdfSha3384 => new HkdfSha3384(),
        DerivationAlgorithms.HkdfSha3512 => new HkdfSha3512(),

        // KMAC
        DerivationAlgorithms.Kmac128Kdf => new Kmac128Kdf(),
        DerivationAlgorithms.Kmac256Kdf => new Kmac256Kdf(),
        
        // PBKDF2 SHA-2
        DerivationAlgorithms.Pbkdf2Sha256 => new Pbkdf2Sha256(), // Uses default iterations
        DerivationAlgorithms.Pbkdf2Sha384 => new Pbkdf2Sha384(),
        DerivationAlgorithms.Pbkdf2Sha512 => new Pbkdf2Sha512(),

        // PBKDF2 SHA-3
        DerivationAlgorithms.Pbkdf2Sha3256 => new Pbkdf2Sha3256(),
        DerivationAlgorithms.Pbkdf2Sha3384 => new Pbkdf2Sha3384(),
        DerivationAlgorithms.Pbkdf2Sha3512 => new Pbkdf2Sha3512(),

        // Memory-Hard
        DerivationAlgorithms.Scrypt => new Scrypt(), // Uses default cost
        DerivationAlgorithms.Argon2Id => new Argon2Id(), // Uses default cost

        _ => throw new ArgumentOutOfRangeException(nameof(alg), alg, "Unsupported derivation algorithm.")
    };


    private static IAlgorithm CreateDigest(DigestAlgorithms alg) => alg switch
    {
        DigestAlgorithms.Sha256 => new Sha256(),
        DigestAlgorithms.Sha384 => new Sha384(),
        DigestAlgorithms.Sha512 => new Sha512(),
        DigestAlgorithms.Sha3256 => new Sha3256(),
        DigestAlgorithms.Sha3384 => new Sha3384(),
        DigestAlgorithms.Sha3512 => new Sha3512(),
        DigestAlgorithms.Shake128 => new Shake128(),
        DigestAlgorithms.Shake256 => new Shake256(),
        DigestAlgorithms.CShake128 => new CShake128(),
        DigestAlgorithms.CShake256 => new CShake256(),
        _ => throw new ArgumentOutOfRangeException(nameof(alg), alg, "Unsupported digest algorithm.")
    };

    private static IEncapsulationAlgorithm CreateEncapsulation(EncapsulationAlgorithms alg) => alg switch
    {
        EncapsulationAlgorithms.MlKem512 => new MlKem512(),
        EncapsulationAlgorithms.MlKem768 => new MlKem768(),
        EncapsulationAlgorithms.MlKem1024 => new MlKem1024(),
        _ => throw new ArgumentOutOfRangeException(nameof(alg), alg, "Unsupported encapsulation algorithm.")
    };

    private static IEncodingAlgorithm CreateEncoding(EncodingAlgorithms alg) => alg switch
    {
        EncodingAlgorithms.Base64 => new Base64(),
        _ => throw new ArgumentOutOfRangeException(nameof(alg), alg, "Unsupported encoding algorithm.")
    };

    private static IEncryptionAlgorithm CreateEncryption(EncryptionAlgorithms alg) => alg switch
    {
        EncryptionAlgorithms.Aes128Cbc => new Aes128Cbc(),
        EncryptionAlgorithms.Aes192Cbc => new Aes192Cbc(),
        EncryptionAlgorithms.Aes256Cbc => new Aes256Cbc(),
        EncryptionAlgorithms.Aes128Gcm => new Aes128Gcm(),
        EncryptionAlgorithms.Aes192Gcm => new Aes192Gcm(),
        EncryptionAlgorithms.Aes256Gcm => new Aes256Gcm(),
        EncryptionAlgorithms.Twofish128Cbc => new Twofish128Cbc(),
        EncryptionAlgorithms.Twofish192Cbc => new Twofish192Cbc(),
        EncryptionAlgorithms.Twofish256Cbc => new Twofish256Cbc(),
        EncryptionAlgorithms.Twofish128Gcm => new Twofish128Gcm(),
        EncryptionAlgorithms.Twofish192Gcm => new Twofish192Gcm(),
        EncryptionAlgorithms.Twofish256Gcm => new Twofish256Gcm(),
        EncryptionAlgorithms.Threefish256Cbc => new Threefish256Cbc(),
        EncryptionAlgorithms.Threefish512Cbc => new Threefish512Cbc(),
        EncryptionAlgorithms.Threefish1024Cbc => new Threefish1024Cbc(),
        EncryptionAlgorithms.ChaCha20Poly1305 => new ChaCha20Poly1305(),
        _ => throw new ArgumentOutOfRangeException(nameof(alg), alg, "Unsupported symmetric encryption algorithm.")
    };

    private static IAsymmetricEncryptionAlgorithm CreateAsymmetricEncryption(
        AsymmetricEncryptionAlgorithms algorithm) => algorithm switch
    {
        AsymmetricEncryptionAlgorithms.Rsa2048OaepSha256 => new Rsa2048OaepSha256(),
        AsymmetricEncryptionAlgorithms.Rsa3072OaepSha256 => new Rsa3072OaepSha256(),
        AsymmetricEncryptionAlgorithms.Rsa4096OaepSha256 => new Rsa4096OaepSha256(),
        _ => throw new ArgumentOutOfRangeException(
            nameof(algorithm),
            algorithm,
            "Unsupported asymmetric encryption algorithm.")
    };


    private static IExchangeAlgorithm CreateExchange(ExchangeAlgorithms alg) => alg switch
    {
        ExchangeAlgorithms.EcdhNistP256 => new EcdhNistP256(),
        ExchangeAlgorithms.EcdhNistP384 => new EcdhNistP384(),
        ExchangeAlgorithms.EcdhNistP521 => new EcdhNistP521(),
        ExchangeAlgorithms.EcdhBrainpoolP256 => new EcdhBrainpoolP256(),
        ExchangeAlgorithms.EcdhBrainpoolP384 => new EcdhBrainpoolP384(),
        ExchangeAlgorithms.EcdhBrainpoolP512 => new EcdhBrainpoolP512(),
        ExchangeAlgorithms.EcdhSecp256K1 => new EcdhSecp256K1(),
        ExchangeAlgorithms.X25519 => new X25519(),
        ExchangeAlgorithms.X448 => new X448(),
        _ => throw new ArgumentOutOfRangeException(nameof(alg), alg, "Unsupported exchange algorithm.")
    };

    private static ISignatureAlgorithm CreateSignature(SignatureAlgorithms alg) => alg switch
    {
        SignatureAlgorithms.Ed25519 => new Ed25519(),
        SignatureAlgorithms.Ed448 => new Ed448(),
        SignatureAlgorithms.MlDsa44 => new MlDsa44(),
        SignatureAlgorithms.HashMlDsa44 => new HashMlDsa44(),
        SignatureAlgorithms.MlDsa65 => new MlDsa65(),
        SignatureAlgorithms.HashMlDsa65 => new HashMlDsa65(),
        SignatureAlgorithms.MlDsa87 => new MlDsa87(),
        SignatureAlgorithms.HashMlDsa87 => new HashMlDsa87(),

        // FN-DSA
        SignatureAlgorithms.FnDsa512 => new FnDsa512(),
        SignatureAlgorithms.FnDsa1024 => new FnDsa1024(),

        // SLH-DSA
        SignatureAlgorithms.SlhDsaSha2128S => new SlhDsaSha2128S(),
        SignatureAlgorithms.SlhDsaShake128S => new SlhDsaShake128S(),
        SignatureAlgorithms.SlhDsaSha2128F => new SlhDsaSha2128F(),
        SignatureAlgorithms.SlhDsaShake128F => new SlhDsaShake128F(),
        SignatureAlgorithms.SlhDsaSha2192S => new SlhDsaSha2192S(),
        SignatureAlgorithms.SlhDsaShake192S => new SlhDsaShake192S(),
        SignatureAlgorithms.SlhDsaSha2192F => new SlhDsaSha2192F(),
        SignatureAlgorithms.SlhDsaShake192F => new SlhDsaShake192F(),
        SignatureAlgorithms.SlhDsaSha2256S => new SlhDsaSha2256S(),
        SignatureAlgorithms.SlhDsaShake256S => new SlhDsaShake256S(),
        SignatureAlgorithms.SlhDsaSha2256F => new SlhDsaSha2256F(),
        SignatureAlgorithms.SlhDsaShake256F => new SlhDsaShake256F(),
        SignatureAlgorithms.HashSlhDsaSha2128S => new HashSlhDsaSha2128S(),
        SignatureAlgorithms.HashSlhDsaShake128S => new HashSlhDsaShake128S(),
        SignatureAlgorithms.HashSlhDsaSha2128F => new HashSlhDsaSha2128F(),
        SignatureAlgorithms.HashSlhDsaShake128F => new HashSlhDsaShake128F(),
        SignatureAlgorithms.HashSlhDsaSha2192S => new HashSlhDsaSha2192S(),
        SignatureAlgorithms.HashSlhDsaShake192S => new HashSlhDsaShake192S(),
        SignatureAlgorithms.HashSlhDsaSha2192F => new HashSlhDsaSha2192F(),
        SignatureAlgorithms.HashSlhDsaShake192F => new HashSlhDsaShake192F(),
        SignatureAlgorithms.HashSlhDsaSha2256S => new HashSlhDsaSha2256S(),
        SignatureAlgorithms.HashSlhDsaShake256S => new HashSlhDsaShake256S(),
        SignatureAlgorithms.HashSlhDsaSha2256F => new HashSlhDsaSha2256F(),
        SignatureAlgorithms.HashSlhDsaShake256F => new HashSlhDsaShake256F(),
        
        // ECDSA NIST P256
        SignatureAlgorithms.EcdsaNistP256Sha256 => new EcdsaNistP256Sha256(),
        SignatureAlgorithms.EcdsaNistP256Sha384 => new EcdsaNistP256Sha384(),
        SignatureAlgorithms.EcdsaNistP256Sha512 => new EcdsaNistP256Sha512(),
        SignatureAlgorithms.EcdsaNistP256Sha3256 => new EcdsaNistP256Sha3256(),
        SignatureAlgorithms.EcdsaNistP256Sha3384 => new EcdsaNistP256Sha3384(),
        SignatureAlgorithms.EcdsaNistP256Sha3512 => new EcdsaNistP256Sha3512(),

        // ECDSA NIST P384
        SignatureAlgorithms.EcdsaNistP384Sha256 => new EcdsaNistP384Sha256(),
        SignatureAlgorithms.EcdsaNistP384Sha384 => new EcdsaNistP384Sha384(),
        SignatureAlgorithms.EcdsaNistP384Sha512 => new EcdsaNistP384Sha512(),
        SignatureAlgorithms.EcdsaNistP384Sha3256 => new EcdsaNistP384Sha3256(),
        SignatureAlgorithms.EcdsaNistP384Sha3384 => new EcdsaNistP384Sha3384(),
        SignatureAlgorithms.EcdsaNistP384Sha3512 => new EcdsaNistP384Sha3512(),

        // ECDSA NIST P521
        SignatureAlgorithms.EcdsaNistP521Sha256 => new EcdsaNistP521Sha256(),
        SignatureAlgorithms.EcdsaNistP521Sha384 => new EcdsaNistP521Sha384(),
        SignatureAlgorithms.EcdsaNistP521Sha512 => new EcdsaNistP521Sha512(),
        SignatureAlgorithms.EcdsaNistP521Sha3256 => new EcdsaNistP521Sha3256(),
        SignatureAlgorithms.EcdsaNistP521Sha3384 => new EcdsaNistP521Sha3384(),
        SignatureAlgorithms.EcdsaNistP521Sha3512 => new EcdsaNistP521Sha3512(),

        // ECDSA Brainpool P256
        SignatureAlgorithms.EcdsaBrainpoolP256Sha256 => new EcdsaBrainpoolP256Sha256(),
        SignatureAlgorithms.EcdsaBrainpoolP256Sha384 => new EcdsaBrainpoolP256Sha384(),
        SignatureAlgorithms.EcdsaBrainpoolP256Sha512 => new EcdsaBrainpoolP256Sha512(),
        SignatureAlgorithms.EcdsaBrainpoolP256Sha3256 => new EcdsaBrainpoolP256Sha3256(),
        SignatureAlgorithms.EcdsaBrainpoolP256Sha3384 => new EcdsaBrainpoolP256Sha3384(),
        SignatureAlgorithms.EcdsaBrainpoolP256Sha3512 => new EcdsaBrainpoolP256Sha3512(),

        // ECDSA Brainpool P384
        SignatureAlgorithms.EcdsaBrainpoolP384Sha256 => new EcdsaBrainpoolP384Sha256(),
        SignatureAlgorithms.EcdsaBrainpoolP384Sha384 => new EcdsaBrainpoolP384Sha384(),
        SignatureAlgorithms.EcdsaBrainpoolP384Sha512 => new EcdsaBrainpoolP384Sha512(),
        SignatureAlgorithms.EcdsaBrainpoolP384Sha3256 => new EcdsaBrainpoolP384Sha3256(),
        SignatureAlgorithms.EcdsaBrainpoolP384Sha3384 => new EcdsaBrainpoolP384Sha3384(),
        SignatureAlgorithms.EcdsaBrainpoolP384Sha3512 => new EcdsaBrainpoolP384Sha3512(),

        // ECDSA Brainpool P512
        SignatureAlgorithms.EcdsaBrainpoolP512Sha256 => new EcdsaBrainpoolP512Sha256(),
        SignatureAlgorithms.EcdsaBrainpoolP512Sha384 => new EcdsaBrainpoolP512Sha384(),
        SignatureAlgorithms.EcdsaBrainpoolP512Sha512 => new EcdsaBrainpoolP512Sha512(),
        SignatureAlgorithms.EcdsaBrainpoolP512Sha3256 => new EcdsaBrainpoolP512Sha3256(),
        SignatureAlgorithms.EcdsaBrainpoolP512Sha3384 => new EcdsaBrainpoolP512Sha3384(),
        SignatureAlgorithms.EcdsaBrainpoolP512Sha3512 => new EcdsaBrainpoolP512Sha3512(),
        
        // ECDSA Secp256k1
        SignatureAlgorithms.EcdsaSecp256K1Sha256 => new EcdsaSecp256K1Sha256(),
        SignatureAlgorithms.EcdsaSecp256K1Sha384 => new EcdsaSecp256K1Sha384(),
        SignatureAlgorithms.EcdsaSecp256K1Sha512 => new EcdsaSecp256K1Sha512(),
        SignatureAlgorithms.EcdsaSecp256K1Sha3256 => new EcdsaSecp256K1Sha3256(),
        SignatureAlgorithms.EcdsaSecp256K1Sha3384 => new EcdsaSecp256K1Sha3384(),
        SignatureAlgorithms.EcdsaSecp256K1Sha3512 => new EcdsaSecp256K1Sha3512(),

        // RSA 1024
        SignatureAlgorithms.Rsa1024Pkcs1Sha256 => new Rsa1024Pkcs1Sha256(),
        SignatureAlgorithms.Rsa1024Pkcs1Sha384 => new Rsa1024Pkcs1Sha384(),
        SignatureAlgorithms.Rsa1024Pkcs1Sha512 => new Rsa1024Pkcs1Sha512(),
        SignatureAlgorithms.Rsa1024Pkcs1Sha3256 => new Rsa1024Pkcs1Sha3256(),
        SignatureAlgorithms.Rsa1024Pkcs1Sha3384 => new Rsa1024Pkcs1Sha3384(),
        SignatureAlgorithms.Rsa1024Pkcs1Sha3512 => new Rsa1024Pkcs1Sha3512(),
        SignatureAlgorithms.Rsa1024PssSha256 => new Rsa1024PssSha256(),
        SignatureAlgorithms.Rsa1024PssSha384 => new Rsa1024PssSha384(),
        SignatureAlgorithms.Rsa1024PssSha512 => new Rsa1024PssSha512(),
        SignatureAlgorithms.Rsa1024PssSha3256 => new Rsa1024PssSha3256(),
        SignatureAlgorithms.Rsa1024PssSha3384 => new Rsa1024PssSha3384(),
        SignatureAlgorithms.Rsa1024PssSha3512 => new Rsa1024PssSha3512(),

        // RSA 2048
        SignatureAlgorithms.Rsa2048Pkcs1Sha256 => new Rsa2048Pkcs1Sha256(),
        SignatureAlgorithms.Rsa2048Pkcs1Sha384 => new Rsa2048Pkcs1Sha384(),
        SignatureAlgorithms.Rsa2048Pkcs1Sha512 => new Rsa2048Pkcs1Sha512(),
        SignatureAlgorithms.Rsa2048Pkcs1Sha3256 => new Rsa2048Pkcs1Sha3256(),
        SignatureAlgorithms.Rsa2048Pkcs1Sha3384 => new Rsa2048Pkcs1Sha3384(),
        SignatureAlgorithms.Rsa2048Pkcs1Sha3512 => new Rsa2048Pkcs1Sha3512(),
        SignatureAlgorithms.Rsa2048PssSha256 => new Rsa2048PssSha256(),
        SignatureAlgorithms.Rsa2048PssSha384 => new Rsa2048PssSha384(),
        SignatureAlgorithms.Rsa2048PssSha512 => new Rsa2048PssSha512(),
        SignatureAlgorithms.Rsa2048PssSha3256 => new Rsa2048PssSha3256(),
        SignatureAlgorithms.Rsa2048PssSha3384 => new Rsa2048PssSha3384(),
        SignatureAlgorithms.Rsa2048PssSha3512 => new Rsa2048PssSha3512(),

        // RSA 3072
        SignatureAlgorithms.Rsa3072Pkcs1Sha256 => new Rsa3072Pkcs1Sha256(),
        SignatureAlgorithms.Rsa3072Pkcs1Sha384 => new Rsa3072Pkcs1Sha384(),
        SignatureAlgorithms.Rsa3072Pkcs1Sha512 => new Rsa3072Pkcs1Sha512(),
        SignatureAlgorithms.Rsa3072Pkcs1Sha3256 => new Rsa3072Pkcs1Sha3256(),
        SignatureAlgorithms.Rsa3072Pkcs1Sha3384 => new Rsa3072Pkcs1Sha3384(),
        SignatureAlgorithms.Rsa3072Pkcs1Sha3512 => new Rsa3072Pkcs1Sha3512(),
        SignatureAlgorithms.Rsa3072PssSha256 => new Rsa3072PssSha256(),
        SignatureAlgorithms.Rsa3072PssSha384 => new Rsa3072PssSha384(),
        SignatureAlgorithms.Rsa3072PssSha512 => new Rsa3072PssSha512(),
        SignatureAlgorithms.Rsa3072PssSha3256 => new Rsa3072PssSha3256(),
        SignatureAlgorithms.Rsa3072PssSha3384 => new Rsa3072PssSha3384(),
        SignatureAlgorithms.Rsa3072PssSha3512 => new Rsa3072PssSha3512(),

        // RSA 4096
        SignatureAlgorithms.Rsa4096Pkcs1Sha256 => new Rsa4096Pkcs1Sha256(),
        SignatureAlgorithms.Rsa4096Pkcs1Sha384 => new Rsa4096Pkcs1Sha384(),
        SignatureAlgorithms.Rsa4096Pkcs1Sha512 => new Rsa4096Pkcs1Sha512(),
        SignatureAlgorithms.Rsa4096Pkcs1Sha3256 => new Rsa4096Pkcs1Sha3256(),
        SignatureAlgorithms.Rsa4096Pkcs1Sha3384 => new Rsa4096Pkcs1Sha3384(),
        SignatureAlgorithms.Rsa4096Pkcs1Sha3512 => new Rsa4096Pkcs1Sha3512(),
        SignatureAlgorithms.Rsa4096PssSha256 => new Rsa4096PssSha256(),
        SignatureAlgorithms.Rsa4096PssSha384 => new Rsa4096PssSha384(),
        SignatureAlgorithms.Rsa4096PssSha512 => new Rsa4096PssSha512(),
        SignatureAlgorithms.Rsa4096PssSha3256 => new Rsa4096PssSha3256(),
        SignatureAlgorithms.Rsa4096PssSha3384 => new Rsa4096PssSha3384(),
        SignatureAlgorithms.Rsa4096PssSha3512 => new Rsa4096PssSha3512(),

        // RSA 8192
        SignatureAlgorithms.Rsa8192Pkcs1Sha256 => new Rsa8192Pkcs1Sha256(),
        SignatureAlgorithms.Rsa8192Pkcs1Sha384 => new Rsa8192Pkcs1Sha384(),
        SignatureAlgorithms.Rsa8192Pkcs1Sha512 => new Rsa8192Pkcs1Sha512(),
        SignatureAlgorithms.Rsa8192Pkcs1Sha3256 => new Rsa8192Pkcs1Sha3256(),
        SignatureAlgorithms.Rsa8192Pkcs1Sha3384 => new Rsa8192Pkcs1Sha3384(),
        SignatureAlgorithms.Rsa8192Pkcs1Sha3512 => new Rsa8192Pkcs1Sha3512(),
        SignatureAlgorithms.Rsa8192PssSha256 => new Rsa8192PssSha256(),
        SignatureAlgorithms.Rsa8192PssSha384 => new Rsa8192PssSha384(),
        SignatureAlgorithms.Rsa8192PssSha512 => new Rsa8192PssSha512(),
        SignatureAlgorithms.Rsa8192PssSha3256 => new Rsa8192PssSha3256(),
        SignatureAlgorithms.Rsa8192PssSha3384 => new Rsa8192PssSha3384(),
        SignatureAlgorithms.Rsa8192PssSha3512 => new Rsa8192PssSha3512(),
        
        _ => throw new ArgumentOutOfRangeException(nameof(alg), alg, "Unsupported signature algorithm.")
    };
}
