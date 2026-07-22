using System.Security.Cryptography;
using Cryptography.Algorithms.Derivation.Base;

namespace Cryptography.Algorithms.Derivation;

public class HkdfSha256 : HkdfBase
{
    public override string Identifier() => "HKDF/SHA-256";
    
    protected override HashAlgorithmName HashAlgorithmName => HashAlgorithmName.SHA256;
}