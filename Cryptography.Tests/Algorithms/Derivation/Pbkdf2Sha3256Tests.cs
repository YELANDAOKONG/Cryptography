using Cryptography.Algorithms.Derivation;
using Cryptography.Tests.Algorithms.Derivation.Base;

namespace Cryptography.Tests.Algorithms.Derivation;

public class Pbkdf2Sha3256Tests : SaltedDerivationAlgorithmTests<Pbkdf2Sha3256>
{
    protected override string ExpectedIdentifier => "PBKDF2-HMAC/SHA3-256";
}