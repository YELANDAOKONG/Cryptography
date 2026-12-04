using Cryptography.Enums;
using Cryptography.Factory;
using Cryptography.Interfaces;
using Cryptography.Models;
using Cryptography.Utilities;

namespace Cryptography.Tests.Factory;

public sealed class AlgorithmCatalogTests
{
    [Theory]
    [InlineData(AlgorithmType.Authentication, typeof(AuthenticationAlgorithms))]
    [InlineData(AlgorithmType.Derivation, typeof(DerivationAlgorithms))]
    [InlineData(AlgorithmType.Digest, typeof(DigestAlgorithms))]
    [InlineData(AlgorithmType.Encapsulation, typeof(EncapsulationAlgorithms))]
    [InlineData(AlgorithmType.Encoding, typeof(EncodingAlgorithms))]
    [InlineData(AlgorithmType.Encryption, typeof(EncryptionAlgorithms))]
    [InlineData(AlgorithmType.Exchange, typeof(ExchangeAlgorithms))]
    [InlineData(AlgorithmType.Signature, typeof(SignatureAlgorithms))]
    [InlineData(AlgorithmType.AsymmetricEncryption, typeof(AsymmetricEncryptionAlgorithms))]
    public void List_ContainsEveryEnumValueAndRoundTripsThroughFactory(AlgorithmType type, Type enumType)
    {
        var descriptors = AlgorithmCatalog.List(type);
        var expectedValues = Enum.GetValues(enumType).Cast<Enum>().ToHashSet();

        Assert.Equal(expectedValues.Count, descriptors.Count);
        Assert.True(expectedValues.SetEquals(descriptors.Select(descriptor => descriptor.Value)));
        Assert.Equal(descriptors.Count, descriptors.Select(descriptor => descriptor.Identifier)
            .Distinct(StringComparer.Ordinal).Count());

        foreach (var descriptor in descriptors)
        {
            Assert.Equal(type, descriptor.Type);
            Assert.Equal(descriptor.Value, AlgorithmFactory.GetAlgorithmEnum(type, descriptor.Identifier));
            Assert.True(AlgorithmCatalog.TryGetDescriptor(type, descriptor.Identifier, out var found));
            Assert.Same(descriptor, found);

            var fromValue = AlgorithmFactory.GetAlgorithm(type, descriptor.Value);
            var fromIdentifier = AlgorithmFactory.GetAlgorithm(type, descriptor.Identifier);
            Assert.NotSame(fromValue, fromIdentifier);
            Assert.IsType(descriptor.ImplementationType, fromValue);
            Assert.IsType(descriptor.ImplementationType, fromIdentifier);
            Assert.Equal(type, fromValue.Type);
            Assert.Equal(descriptor.Identifier, fromValue.Identifier);
        }
    }

    [Fact]
    public void List_ContainsEveryConcreteBuiltInAlgorithm()
    {
        var implementations = typeof(AlgorithmFactory).Assembly.GetTypes()
            .Where(type => type is { IsClass: true, IsAbstract: false }
                && type.Namespace?.StartsWith("Cryptography.Algorithms.", StringComparison.Ordinal) == true
                && typeof(IAlgorithm).IsAssignableFrom(type))
            .ToHashSet();
        var descriptors = AlgorithmCatalog.List();

        Assert.Equal(implementations.Count, descriptors.Count);
        Assert.True(implementations.SetEquals(descriptors.Select(descriptor => descriptor.ImplementationType)));
    }

    [Fact]
    public void List_IsReadOnlyAndOrderedByCategoryThenIdentifier()
    {
        var algorithms = AlgorithmCatalog.List();
        var sorted = algorithms.OrderBy(item => item.Type).ThenBy(item => item.Identifier, StringComparer.Ordinal);

        Assert.Equal(sorted, algorithms);
        Assert.Throws<NotSupportedException>(() => ((IList<AlgorithmDescriptor>)algorithms).Clear());
        Assert.Empty(AlgorithmCatalog.List(AlgorithmType.Unknown));
    }

    [Theory]
    [InlineData(AlgorithmType.Signature, null)]
    [InlineData(AlgorithmType.Signature, "")]
    [InlineData(AlgorithmType.Signature, "ed25519")]
    [InlineData(AlgorithmType.Signature, "ED25519 ")]
    [InlineData(AlgorithmType.Encryption, "ED25519")]
    [InlineData(AlgorithmType.Unknown, "ED25519")]
    public void TryGetDescriptor_RejectsMissingOrInexactIdentifiers(AlgorithmType type, string? identifier)
    {
        Assert.False(AlgorithmCatalog.TryGetDescriptor(type, identifier, out var descriptor));
        Assert.Null(descriptor);
    }

    [Fact]
    public void List_CanFilterByCapabilityAndExplicitPolicy()
    {
        var policy = new AlgorithmPolicy();
        policy.SetFilter(AlgorithmFilter<EncryptionAlgorithms>.CreateAllowList(EncryptionAlgorithms.Aes256Gcm));
        policy.SetFilter(AlgorithmFilter<DigestAlgorithms>.CreateBlockList(DigestAlgorithms.Sha256));

        var allowed = AlgorithmCatalog.List(AlgorithmType.Encryption)
            .Where(descriptor => descriptor.Supports<IAuthenticatedEncryptionAlgorithm>())
            .Where(policy.IsAllowed);

        Assert.Equal(EncryptionAlgorithms.Aes256Gcm, Assert.Single(allowed).Value);
        Assert.False(policy.IsAllowed(DigestAlgorithms.Sha256));
        Assert.True(AlgorithmCatalog.TryGetDescriptor(AlgorithmType.Digest, "SHA-256", out var digest));
        Assert.False(policy.IsAllowed(digest));
        Assert.True(AlgorithmCatalog.TryGetDescriptor(AlgorithmType.Signature, "ED25519", out var signature));
        Assert.True(policy.IsAllowed(signature));
    }
}
