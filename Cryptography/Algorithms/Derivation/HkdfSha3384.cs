using System.Security.Cryptography;
using Cryptography.Algorithms.Derivation.Base;

namespace Cryptography.Algorithms.Derivation;

public class HkdfSha3384 : HkdfBase
{
    public override string Identifier() => "HKDF/SHA3-384";
    protected override HashAlgorithmName HashAlgorithmName => HashAlgorithmName.SHA3_384;
}