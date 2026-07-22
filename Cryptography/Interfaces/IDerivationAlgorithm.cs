using Cryptography.Models;

namespace Cryptography.Interfaces;

public interface IDerivationAlgorithm : IAlgorithm
{
    AlgorithmType IAlgorithm.Type => AlgorithmType.Derivation;
}
