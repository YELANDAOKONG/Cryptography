using Cryptography.Algorithms.Derivation;
using CryptographyTests.Algorithms.Derivation.Base;

namespace CryptographyTests.Algorithms.Derivation;

public class HkdfSha3256Tests : DerivationAlgorithmTests<HkdfSha3256>
{
    protected override string ExpectedIdentifier => "HKDF/SHA3-256";
}