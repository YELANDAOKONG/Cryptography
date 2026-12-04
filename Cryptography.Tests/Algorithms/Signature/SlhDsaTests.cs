using System.Security.Cryptography;

using Cryptography.Enums;
using Cryptography.Factory;
using Cryptography.Interfaces;
using Cryptography.Models;
using Cryptography.Tests.Algorithms.Signature.Base;

namespace Cryptography.Tests.Algorithms.Signature;

public sealed class SlhDsaTests
{
    public static TheoryData<SignatureAlgorithms, string> AlgorithmCases => new()
    {
        { SignatureAlgorithms.SlhDsaSha2128S, "SLH-DSA-SHA2-128S" },
        { SignatureAlgorithms.SlhDsaShake128S, "SLH-DSA-SHAKE-128S" },
        { SignatureAlgorithms.SlhDsaSha2128F, "SLH-DSA-SHA2-128F" },
        { SignatureAlgorithms.SlhDsaShake128F, "SLH-DSA-SHAKE-128F" },
        { SignatureAlgorithms.SlhDsaSha2192S, "SLH-DSA-SHA2-192S" },
        { SignatureAlgorithms.SlhDsaShake192S, "SLH-DSA-SHAKE-192S" },
        { SignatureAlgorithms.SlhDsaSha2192F, "SLH-DSA-SHA2-192F" },
        { SignatureAlgorithms.SlhDsaShake192F, "SLH-DSA-SHAKE-192F" },
        { SignatureAlgorithms.SlhDsaSha2256S, "SLH-DSA-SHA2-256S" },
        { SignatureAlgorithms.SlhDsaShake256S, "SLH-DSA-SHAKE-256S" },
        { SignatureAlgorithms.SlhDsaSha2256F, "SLH-DSA-SHA2-256F" },
        { SignatureAlgorithms.SlhDsaShake256F, "SLH-DSA-SHAKE-256F" },
        { SignatureAlgorithms.HashSlhDsaSha2128S, "HASHSLH-DSA-SHA2-128S-WITH-SHA256" },
        { SignatureAlgorithms.HashSlhDsaShake128S, "HASHSLH-DSA-SHAKE-128S-WITH-SHAKE128" },
        { SignatureAlgorithms.HashSlhDsaSha2128F, "HASHSLH-DSA-SHA2-128F-WITH-SHA256" },
        { SignatureAlgorithms.HashSlhDsaShake128F, "HASHSLH-DSA-SHAKE-128F-WITH-SHAKE128" },
        { SignatureAlgorithms.HashSlhDsaSha2192S, "HASHSLH-DSA-SHA2-192S-WITH-SHA512" },
        { SignatureAlgorithms.HashSlhDsaShake192S, "HASHSLH-DSA-SHAKE-192S-WITH-SHAKE256" },
        { SignatureAlgorithms.HashSlhDsaSha2192F, "HASHSLH-DSA-SHA2-192F-WITH-SHA512" },
        { SignatureAlgorithms.HashSlhDsaShake192F, "HASHSLH-DSA-SHAKE-192F-WITH-SHAKE256" },
        { SignatureAlgorithms.HashSlhDsaSha2256S, "HASHSLH-DSA-SHA2-256S-WITH-SHA512" },
        { SignatureAlgorithms.HashSlhDsaShake256S, "HASHSLH-DSA-SHAKE-256S-WITH-SHAKE256" },
        { SignatureAlgorithms.HashSlhDsaSha2256F, "HASHSLH-DSA-SHA2-256F-WITH-SHA512" },
        { SignatureAlgorithms.HashSlhDsaShake256F, "HASHSLH-DSA-SHAKE-256F-WITH-SHAKE256" }
    };

    [Theory]
    [MemberData(nameof(AlgorithmCases))]
    public void Factory_ShouldResolveIdentifier(SignatureAlgorithms algorithm, string identifier)
    {
        var instance = Assert.IsAssignableFrom<ISignatureAlgorithm>(
            AlgorithmFactory.GetAlgorithm(AlgorithmType.Signature, algorithm));

        Assert.Equal(identifier, instance.Identifier);
        Assert.Equal(
            algorithm,
            AlgorithmFactory.GetAlgorithmEnum<SignatureAlgorithms>(AlgorithmType.Signature, identifier));
    }

    [Theory]
    [InlineData(SignatureAlgorithms.SlhDsaSha2128F, "SLH-DSA-SHA2-128F")]
    [InlineData(SignatureAlgorithms.HashSlhDsaSha2128F, "HASHSLH-DSA-SHA2-128F-WITH-SHA256")]
    public void SignAndVerify_FastParameterSets_ShouldRoundTripAndRejectTampering(
        SignatureAlgorithms algorithm,
        string identifier)
    {
        AssertRoundTripAndRejectTampering(algorithm, identifier);
    }

    [HeavyTheory]
    [MemberData(nameof(AlgorithmCases))]
    public void SignAndVerify_ShouldRoundTripAndRejectTampering(
        SignatureAlgorithms algorithm,
        string identifier)
    {
        AssertRoundTripAndRejectTampering(algorithm, identifier);
    }

    private static void AssertRoundTripAndRejectTampering(SignatureAlgorithms algorithm, string identifier)
    {
        var instance = Assert.IsAssignableFrom<ISignatureAlgorithm>(
            AlgorithmFactory.GetAlgorithm(AlgorithmType.Signature, algorithm));
        var data = RandomNumberGenerator.GetBytes(32);
        var (publicKey, privateKey) = instance.GenerateKeyPair();
        var signature = instance.Sign(data, privateKey);

        Assert.Equal(identifier, instance.Identifier);
        Assert.True(instance.Verify(data, signature, publicKey));

        data[0] ^= byte.MaxValue;
        Assert.False(instance.Verify(data, signature, publicKey));
        Assert.False(instance.Verify(data, signature, []));
    }
}
