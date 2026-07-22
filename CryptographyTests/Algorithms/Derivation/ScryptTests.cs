using Cryptography.Algorithms.Derivation;
using CryptographyTests.Algorithms.Derivation.Base;

namespace CryptographyTests.Algorithms.Derivation;

public class ScryptTests : SaltedDerivationAlgorithmTests<Scrypt>
{
    protected override string ExpectedIdentifier => "SCRYPT";
}