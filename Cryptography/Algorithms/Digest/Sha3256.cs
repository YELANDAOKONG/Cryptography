using System.Security.Cryptography;
using Cryptography.Algorithms.Digest.Base;

namespace Cryptography.Algorithms.Digest;

public class Sha3256 : DigestAlgorithmBase
{
    public override string Identifier() => "SHA3-256";

    protected override HashAlgorithm CreateHashAlgorithm() => SHA3_256.Create();
}