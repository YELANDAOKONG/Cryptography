using Cryptography.Algorithms.Encapsulation.Base;
using Org.BouncyCastle.Crypto.Parameters;

namespace Cryptography.Algorithms.Encapsulation;

public class MlKem1024 : MlKemBase
{
    public MlKem1024() : base(MLKemParameters.ml_kem_1024) { }
    public override string Identifier() => "ML-KEM-1024";
}