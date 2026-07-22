using Cryptography.Models;

namespace Cryptography.Interfaces;

public interface IAlgorithm
{
    AlgorithmType Type { get; }

    string Identifier { get; }
}
