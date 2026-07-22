using System.Security.Cryptography;
using Cryptography.Algorithms.Digest.Base;

namespace Cryptography.Algorithms.Digest;

public class Sha3384 : DigestAlgorithmBase
{
    public override string Identifier() => "SHA3-384";

    protected override HashAlgorithm CreateHashAlgorithm() => SHA3_384.Create();
}