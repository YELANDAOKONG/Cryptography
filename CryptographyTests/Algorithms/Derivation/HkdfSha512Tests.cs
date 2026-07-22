using Cryptography.Algorithms.Derivation;
using CryptographyTests.Algorithms.Derivation.Base;

namespace CryptographyTests.Algorithms.Derivation;

public class HkdfSha512Tests : DerivationAlgorithmTests<HkdfSha512>
{
    protected override string ExpectedIdentifier => "HKDF/SHA-512";
}