using Cryptography.Algorithms.Derivation;
using Cryptography.Tests.Algorithms.Derivation.Base;

namespace Cryptography.Tests.Algorithms.Derivation;

public class Kmac256KdfTests : DerivationAlgorithmTests<Kmac256Kdf>
{
    protected override string ExpectedIdentifier => "KMAC-256-KDF";
}