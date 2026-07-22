using Cryptography.Algorithms.Derivation;
using CryptographyTests.Algorithms.Derivation.Base;

namespace CryptographyTests.Algorithms.Derivation;

public class HkdfSha3512Tests : DerivationAlgorithmTests<HkdfSha3512>
{
    protected override string ExpectedIdentifier => "HKDF/SHA3-512";
}