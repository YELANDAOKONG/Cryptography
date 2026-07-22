using System.Security.Cryptography;
using Cryptography.Algorithms.Derivation.Base;

namespace Cryptography.Algorithms.Derivation;

public class HkdfSha384 : HkdfBase
{
    public override string Identifier() => "HKDF/SHA-384";
    
    protected override HashAlgorithmName HashAlgorithmName => HashAlgorithmName.SHA384;
}