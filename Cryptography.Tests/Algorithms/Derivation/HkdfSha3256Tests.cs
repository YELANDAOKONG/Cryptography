using Cryptography.Algorithms.Derivation;
using Cryptography.Tests.Algorithms.Derivation.Base;

namespace Cryptography.Tests.Algorithms.Derivation;

public class HkdfSha3256Tests : DerivationAlgorithmTests<HkdfSha3256>
{
    protected override string ExpectedIdentifier => "HKDF/SHA3-256";
}