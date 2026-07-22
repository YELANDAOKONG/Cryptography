using System.Security.Cryptography;
using Cryptography.Algorithms.Derivation.Base;

namespace Cryptography.Algorithms.Derivation;

public class HkdfSha3512 : HkdfBase
{
    public override string Identifier() => "HKDF/SHA3-512";
    protected override HashAlgorithmName HashAlgorithmName => HashAlgorithmName.SHA3_512;
}