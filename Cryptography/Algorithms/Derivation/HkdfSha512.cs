using System.Security.Cryptography;
using Cryptography.Algorithms.Derivation.Base;

namespace Cryptography.Algorithms.Derivation;

public class HkdfSha512 : HkdfBase
{
    public override string Identifier() => "HKDF/SHA-512";
    
    protected override HashAlgorithmName HashAlgorithmName => HashAlgorithmName.SHA512;
}