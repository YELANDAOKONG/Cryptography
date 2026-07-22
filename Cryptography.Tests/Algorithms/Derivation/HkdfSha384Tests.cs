using Cryptography.Algorithms.Derivation;
using Cryptography.Tests.Algorithms.Derivation.Base;

namespace Cryptography.Tests.Algorithms.Derivation;

public class HkdfSha384Tests : DerivationAlgorithmTests<HkdfSha384>
{
    protected override string ExpectedIdentifier => "HKDF/SHA-384";
}