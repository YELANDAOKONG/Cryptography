using Cryptography.Algorithms.Derivation;
using CryptographyTests.Algorithms.Derivation.Base;

namespace CryptographyTests.Algorithms.Derivation;

public class HkdfSha256Tests : DerivationAlgorithmTests<HkdfSha256>
{
    protected override string ExpectedIdentifier => "HKDF/SHA-256";
}