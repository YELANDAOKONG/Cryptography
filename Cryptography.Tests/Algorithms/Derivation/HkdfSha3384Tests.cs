using Cryptography.Algorithms.Derivation;
using Cryptography.Tests.Algorithms.Derivation.Base;

namespace Cryptography.Tests.Algorithms.Derivation;

public class HkdfSha3384Tests : DerivationAlgorithmTests<HkdfSha3384>
{
    protected override string ExpectedIdentifier => "HKDF/SHA3-384";
}