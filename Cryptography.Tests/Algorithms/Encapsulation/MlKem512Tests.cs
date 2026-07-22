using Cryptography.Algorithms.Encapsulation;
using Cryptography.Interfaces;
using Cryptography.Tests.Algorithms.Encapsulation.Base;

namespace Cryptography.Tests.Algorithms.Encapsulation;

public class MlKem512Tests : MlKemTestsBase
{
    protected override IEncapsulationAlgorithm CreateAlgorithm() => new MlKem512();
    protected override string ExpectedIdentifier => "ML-KEM-512";
    
    // ML-KEM-512 parameters: Shared Secret 32, CipherText 768 bytes
    protected override int ExpectedSharedSecretLength => 32;
    protected override int ExpectedCipherTextLength => 768;
}