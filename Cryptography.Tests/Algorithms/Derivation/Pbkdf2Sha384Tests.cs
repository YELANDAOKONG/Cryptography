using Cryptography.Algorithms.Derivation;
using Cryptography.Tests.Algorithms.Derivation.Base;

namespace Cryptography.Tests.Algorithms.Derivation;

public class Pbkdf2Sha384Tests : SaltedDerivationAlgorithmTests<Pbkdf2Sha384>
{
    protected override string ExpectedIdentifier => "PBKDF2-HMAC/SHA-384";
}