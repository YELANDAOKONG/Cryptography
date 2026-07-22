using Cryptography.Algorithms.Derivation;
using Cryptography.Tests.Algorithms.Derivation.Base;

namespace Cryptography.Tests.Algorithms.Derivation;

public class HkdfSha256Tests : DerivationAlgorithmTests<HkdfSha256>
{
    protected override string ExpectedIdentifier => "HKDF/SHA-256";
}