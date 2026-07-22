using Cryptography.Algorithms.Derivation;
using Cryptography.Tests.Algorithms.Derivation.Base;

namespace Cryptography.Tests.Algorithms.Derivation;

public class Kmac128KdfTests : DerivationAlgorithmTests<Kmac128Kdf>
{
    protected override string ExpectedIdentifier => "KMAC-128-KDF";
}