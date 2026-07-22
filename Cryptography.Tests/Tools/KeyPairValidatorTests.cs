using System.Security.Cryptography;

using Cryptography.Algorithms.Encapsulation;
using Cryptography.Algorithms.Encryption;
using Cryptography.Algorithms.Exchange;
using Cryptography.Algorithms.Signature;
using Cryptography.Entities;
using Cryptography.Interfaces;
using Cryptography.Models;
using Cryptography.Tools;

namespace Cryptography.Tests.Tools;

public sealed class KeyPairValidatorTests
{
    [Fact]
    public void Matches_WithSignatureKeyPair_ShouldDistinguishWrongPrivateKey()
    {
        var algorithm = new Ed25519();
        AssertMatchesAndRejectsWrongKey(
            algorithm,
            algorithm.GenerateKeyPair(),
            algorithm.GenerateKeyPair(),
            AlgorithmType.Signature,
            KeyUsage.Signature);
    }

    [Fact]
    public void Matches_WithExchangeKeyPair_ShouldDistinguishWrongPrivateKey()
    {
        var algorithm = new X25519();
        AssertMatchesAndRejectsWrongKey(
            algorithm,
            algorithm.GenerateKeyPair(),
            algorithm.GenerateKeyPair(),
            AlgorithmType.Exchange,
            KeyUsage.Exchange);
    }

    [Fact]
    public void Matches_WithEncapsulationKeyPair_ShouldDistinguishWrongPrivateKey()
    {
        var algorithm = new MlKem512();
        AssertMatchesAndRejectsWrongKey(
            algorithm,
            algorithm.GenerateKeyPair(),
            algorithm.GenerateKeyPair(),
            AlgorithmType.Encapsulation,
            KeyUsage.Encapsulation);
    }

    [Fact]
    public void Matches_WithAsymmetricEncryptionKeyPair_ShouldDistinguishWrongPrivateKey()
    {
        var algorithm = new Rsa2048OaepSha256();
        AssertMatchesAndRejectsWrongKey(
            algorithm,
            algorithm.GenerateKeyPair(),
            algorithm.GenerateKeyPair(),
            AlgorithmType.AsymmetricEncryption,
            KeyUsage.Encryption);
    }

    private static void AssertMatchesAndRejectsWrongKey(
        IAlgorithm algorithm,
        (byte[] PublicKey, byte[] PrivateKey) keyPair,
        (byte[] PublicKey, byte[] PrivateKey) wrongKeyPair,
        AlgorithmType type,
        KeyUsage usage)
    {
        var material = new KeyMaterial
        {
            Type = type,
            AlgorithmIdentifier = algorithm.Identifier,
            Usage = usage,
            PublicKey = keyPair.PublicKey
        };

        try
        {
            Assert.True(KeyPairValidator.Matches(material, keyPair.PrivateKey));
            Assert.False(KeyPairValidator.Matches(material, wrongKeyPair.PrivateKey));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(keyPair.PrivateKey);
            CryptographicOperations.ZeroMemory(wrongKeyPair.PrivateKey);
        }
    }
}
