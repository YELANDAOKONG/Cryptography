using Cryptography.Algorithms.Derivation;
using CryptographyTests.Algorithms.Derivation.Base;

namespace CryptographyTests.Algorithms.Derivation;

public class Pbkdf2Sha512Tests : SaltedDerivationAlgorithmTests<Pbkdf2Sha512>
{
    protected override string ExpectedIdentifier => "PBKDF2-HMAC/SHA-512";
}