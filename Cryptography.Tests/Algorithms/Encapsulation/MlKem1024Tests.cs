using Cryptography.Algorithms.Encapsulation;
using Cryptography.Interfaces;
using Cryptography.Tests.Algorithms.Encapsulation.Base;

namespace Cryptography.Tests.Algorithms.Encapsulation;

public class MlKem1024Tests : MlKemTestsBase
{
    protected override IEncapsulationAlgorithm CreateAlgorithm() => new MlKem1024();
    protected override string ExpectedIdentifier => "ML-KEM-1024";
    
    // ML-KEM-1024 parameters: Shared Secret 32, CipherText 1568 bytes
    protected override int ExpectedSharedSecretLength => 32;
    protected override int ExpectedCipherTextLength => 1568;
}