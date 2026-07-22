using System.Security.Cryptography;
using Cryptography.Algorithms.Digest.Base;

namespace Cryptography.Algorithms.Digest;

public class Sha3512 : DigestAlgorithmBase
{
    public override string Identifier() => "SHA3-512";

    protected override HashAlgorithm CreateHashAlgorithm() => SHA3_512.Create();
}