using Cryptography.Algorithms.Derivation;
using Cryptography.Tests.Algorithms.Derivation.Base;

namespace Cryptography.Tests.Algorithms.Derivation;

public class Argon2IdTests : SaltedDerivationAlgorithmTests<Argon2Id>
{
    protected override string ExpectedIdentifier => "ARGON2ID";
}