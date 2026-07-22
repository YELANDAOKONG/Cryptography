using Cryptography.Algorithms.Encapsulation.Base;
using Org.BouncyCastle.Crypto.Parameters;

namespace Cryptography.Algorithms.Encapsulation;

public class MlKem512 : MlKemBase
{
    public MlKem512() : base(MLKemParameters.ml_kem_512) { }
    public override string Identifier() => "ML-KEM-512";
}