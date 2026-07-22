using Cryptography.Algorithms.Derivation;
using Cryptography.Tests.Algorithms.Derivation.Base;

namespace Cryptography.Tests.Algorithms.Derivation;

public class ScryptTests : SaltedDerivationAlgorithmTests<Scrypt>
{
    protected override string ExpectedIdentifier => "SCRYPT";
}