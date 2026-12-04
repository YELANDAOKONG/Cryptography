using Cryptography.Enums;
using Cryptography.Factory;
using Cryptography.Interfaces;
using Cryptography.Models;

namespace Cryptography.Tests.Factory;

public class AlgorithmFactoryTests
{
    [Fact]
    public void GetAlgorithmEnum_WithValidIdentifier_ShouldReturnEnum()
    {
        var result = AlgorithmFactory.GetAlgorithmEnum(AlgorithmType.Signature, "ED25519");

        Assert.IsType<SignatureAlgorithms>(result);
        Assert.Equal(SignatureAlgorithms.Ed25519, (SignatureAlgorithms)result);
    }

    [Fact]
    public void GetAlgorithmEnum_Generic_WithValidIdentifier_ShouldReturnTypedEnum()
    {
        var result = AlgorithmFactory.GetAlgorithmEnum<SignatureAlgorithms>(
            "ED25519");

        Assert.Equal(SignatureAlgorithms.Ed25519, result);
    }

    [Fact]
    public void GetAlgorithmEnum_Generic_WithIdentifierFromAnotherCategory_ShouldThrow()
    {
        Assert.Throws<NotSupportedException>(() =>
            AlgorithmFactory.GetAlgorithmEnum<EncryptionAlgorithms>("ED25519"));
    }

    [Fact]
    public void GetAlgorithmEnum_Generic_WithUnregisteredEnumType_ShouldThrow()
    {
        Assert.Throws<ArgumentException>(() => AlgorithmFactory.GetAlgorithmEnum<DayOfWeek>("ED25519"));
    }

    [Fact]
    public void GetAlgorithm_WithEnumFromAnotherCategory_ShouldThrow()
    {
        Assert.Throws<ArgumentException>("algorithmEnum", () =>
            AlgorithmFactory.GetAlgorithm(AlgorithmType.Encryption, SignatureAlgorithms.Ed25519));
    }

    [Fact]
    public void GetAlgorithm_WithUndefinedEnumValue_ShouldThrow()
    {
        Assert.Throws<ArgumentOutOfRangeException>("algorithmEnum", () =>
            AlgorithmFactory.GetAlgorithm(AlgorithmType.Signature, (SignatureAlgorithms)(-1)));
    }

    [Fact]
    public void GetAlgorithm_Generic_RequiresRequestedInterface()
    {
        var algorithm = AlgorithmFactory.GetAlgorithm<IAuthenticatedEncryptionAlgorithm>(
            AlgorithmType.Encryption, "AES-256-GCM");

        Assert.Equal("AES-256-GCM", algorithm.Identifier);
        Assert.Throws<InvalidCastException>(() =>
            AlgorithmFactory.GetAlgorithm<IAuthenticatedEncryptionAlgorithm>(AlgorithmType.Encryption, "AES-128-CBC"));
    }

    [Fact]
    public void GetAlgorithmEnum_WithInvalidIdentifier_ShouldThrow()
    {
        Assert.Throws<NotSupportedException>(() =>
            AlgorithmFactory.GetAlgorithmEnum(AlgorithmType.Signature, "NONEXISTENT"));
    }

    [Fact]
    public void GetAlgorithmEnum_Generic_WithInvalidIdentifier_ShouldThrow()
    {
        Assert.Throws<NotSupportedException>(() =>
            AlgorithmFactory.GetAlgorithmEnum<SignatureAlgorithms>(
                "NONEXISTENT"));
    }

    [Fact]
    public void GetAlgorithmEnum_WithEmptyIdentifier_ShouldThrow()
    {
        Assert.Throws<ArgumentException>(() =>
            AlgorithmFactory.GetAlgorithmEnum(AlgorithmType.Signature, ""));
    }

    [Fact]
    public void GetAlgorithmEnum_ShouldSupportAllAlgorithmTypes()
    {
        // Signature
        var sig = AlgorithmFactory.GetAlgorithmEnum(AlgorithmType.Signature, "ED448");
        Assert.Equal(SignatureAlgorithms.Ed448, (SignatureAlgorithms)sig);

        // Encryption
        var enc = AlgorithmFactory.GetAlgorithmEnum(AlgorithmType.Encryption, "AES-256-GCM");
        Assert.Equal(EncryptionAlgorithms.Aes256Gcm, (EncryptionAlgorithms)enc);

        // Digest
        var digest = AlgorithmFactory.GetAlgorithmEnum(AlgorithmType.Digest, "SHA-256");
        Assert.Equal(DigestAlgorithms.Sha256, (DigestAlgorithms)digest);

        // Derivation
        var kdf = AlgorithmFactory.GetAlgorithmEnum(AlgorithmType.Derivation, "ARGON2ID");
        Assert.Equal(DerivationAlgorithms.Argon2Id, (DerivationAlgorithms)kdf);

        // Exchange
        var exch = AlgorithmFactory.GetAlgorithmEnum(AlgorithmType.Exchange, "X25519");
        Assert.Equal(ExchangeAlgorithms.X25519, (ExchangeAlgorithms)exch);

        // Encapsulation
        var kem = AlgorithmFactory.GetAlgorithmEnum(AlgorithmType.Encapsulation, "ML-KEM-768");
        Assert.Equal(EncapsulationAlgorithms.MlKem768, (EncapsulationAlgorithms)kem);

        // Authentication
        var auth = AlgorithmFactory.GetAlgorithmEnum(AlgorithmType.Authentication, "HMAC/SHA-256");
        Assert.Equal(AuthenticationAlgorithms.HmacSha256, (AuthenticationAlgorithms)auth);

        // Encoding
        var encd = AlgorithmFactory.GetAlgorithmEnum(AlgorithmType.Encoding, "BASE64");
        Assert.Equal(EncodingAlgorithms.Base64, (EncodingAlgorithms)encd);

        // Asymmetric encryption
        var asymmetric = AlgorithmFactory.GetAlgorithmEnum(
            AlgorithmType.AsymmetricEncryption,
            "RSA-2048-OAEP/SHA-256");
        Assert.Equal(
            AsymmetricEncryptionAlgorithms.Rsa2048OaepSha256,
            (AsymmetricEncryptionAlgorithms)asymmetric);
    }

    [Fact]
    public void GetAlgorithmEnum_ShouldResolveEncryptionIdentifier()
    {
        var result = AlgorithmFactory.GetAlgorithmEnum<EncryptionAlgorithms>(
            "AES-256-GCM");

        Assert.Equal(EncryptionAlgorithms.Aes256Gcm, result);
    }

    [Theory]
    [InlineData(SignatureAlgorithms.FnDsa512, "FN-DSA-512")]
    [InlineData(SignatureAlgorithms.FnDsa1024, "FN-DSA-1024")]
    public void GetAlgorithmEnum_ShouldResolveFnDsaIdentifiers(
        SignatureAlgorithms algorithm,
        string identifier)
    {
        var result = AlgorithmFactory.GetAlgorithmEnum<SignatureAlgorithms>(
            identifier);

        Assert.Equal(algorithm, result);
    }
}
