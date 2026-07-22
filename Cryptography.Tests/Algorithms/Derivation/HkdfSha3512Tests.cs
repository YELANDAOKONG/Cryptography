using Cryptography.Algorithms.Derivation;
using Cryptography.Tests.Algorithms.Derivation.Base;

namespace Cryptography.Tests.Algorithms.Derivation;

public class HkdfSha3512Tests : DerivationAlgorithmTests<HkdfSha3512>
{
    protected override string ExpectedIdentifier => "HKDF/SHA3-512";
}