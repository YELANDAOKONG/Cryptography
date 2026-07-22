using Cryptography.Algorithms.Derivation;
using CryptographyTests.Algorithms.Derivation.Base;

namespace CryptographyTests.Algorithms.Derivation;

public class HkdfSha3384Tests : DerivationAlgorithmTests<HkdfSha3384>
{
    protected override string ExpectedIdentifier => "HKDF/SHA3-384";
}