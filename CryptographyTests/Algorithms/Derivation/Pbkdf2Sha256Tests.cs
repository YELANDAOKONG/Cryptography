using Cryptography.Algorithms.Derivation;
using CryptographyTests.Algorithms.Derivation.Base;

namespace CryptographyTests.Algorithms.Derivation;

public class Pbkdf2Sha256Tests : SaltedDerivationAlgorithmTests<Pbkdf2Sha256>
{
    protected override string ExpectedIdentifier => "PBKDF2-HMAC/SHA-256";
}