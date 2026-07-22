using System.Security.Cryptography;
using Cryptography.Algorithms.Digest.Base;

namespace Cryptography.Algorithms.Digest;

public class Sha384 : DigestAlgorithmBase
{
    public override string Identifier() => "SHA-384";

    protected override HashAlgorithm CreateHashAlgorithm() => SHA384.Create();
}