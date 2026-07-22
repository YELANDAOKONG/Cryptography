using Cryptography.Algorithms.Derivation;
using CryptographyTests.Algorithms.Derivation.Base;

namespace CryptographyTests.Algorithms.Derivation;

public class Kmac128KdfTests : DerivationAlgorithmTests<Kmac128Kdf>
{
    protected override string ExpectedIdentifier => "KMAC-128-KDF";
}