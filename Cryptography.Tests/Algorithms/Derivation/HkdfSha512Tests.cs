using Cryptography.Algorithms.Derivation;
using Cryptography.Tests.Algorithms.Derivation.Base;

namespace Cryptography.Tests.Algorithms.Derivation;

public class HkdfSha512Tests : DerivationAlgorithmTests<HkdfSha512>
{
    protected override string ExpectedIdentifier => "HKDF/SHA-512";
}