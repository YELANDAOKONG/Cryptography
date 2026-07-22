using Cryptography.Algorithms.Derivation;
using Cryptography.Tests.Algorithms.Derivation.Base;

namespace Cryptography.Tests.Algorithms.Derivation;

public class Pbkdf2Sha3384Tests : SaltedDerivationAlgorithmTests<Pbkdf2Sha3384>
{
    protected override string ExpectedIdentifier => "PBKDF2-HMAC/SHA3-384";
}