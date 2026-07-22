using Cryptography.Algorithms.Derivation;
using CryptographyTests.Algorithms.Derivation.Base;

namespace CryptographyTests.Algorithms.Derivation;

public class Pbkdf2Sha384Tests : SaltedDerivationAlgorithmTests<Pbkdf2Sha384>
{
    protected override string ExpectedIdentifier => "PBKDF2-HMAC/SHA-384";
}