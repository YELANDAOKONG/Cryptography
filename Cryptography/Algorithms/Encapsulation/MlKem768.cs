using Cryptography.Algorithms.Encapsulation.Base;
using Org.BouncyCastle.Crypto.Parameters;

namespace Cryptography.Algorithms.Encapsulation;

public class MlKem768 : MlKemBase
{
    public MlKem768() : base(MLKemParameters.ml_kem_768) { }
    public override string Identifier() => "ML-KEM-768";
}