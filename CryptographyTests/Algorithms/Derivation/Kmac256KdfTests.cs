using Cryptography.Algorithms.Derivation;
using CryptographyTests.Algorithms.Derivation.Base;

namespace CryptographyTests.Algorithms.Derivation;

public class Kmac256KdfTests : DerivationAlgorithmTests<Kmac256Kdf>
{
    protected override string ExpectedIdentifier => "KMAC-256-KDF";
}