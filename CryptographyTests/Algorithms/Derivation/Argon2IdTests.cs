using Cryptography.Algorithms.Derivation;
using CryptographyTests.Algorithms.Derivation.Base;

namespace CryptographyTests.Algorithms.Derivation;

public class Argon2IdTests : SaltedDerivationAlgorithmTests<Argon2Id>
{
    protected override string ExpectedIdentifier => "ARGON2ID";
}