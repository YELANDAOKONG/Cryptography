using Cryptography.Models;

namespace Cryptography.Interfaces;

public interface IEncodingAlgorithm : IAlgorithm
{
    AlgorithmType IAlgorithm.Type() => AlgorithmType.Encoding;
    
    byte[] Encode(byte[] data);
    byte[] Decode(byte[] data);

    void Encode(Stream inputStream, Stream outputStream);
    void Decode(Stream inputStream, Stream outputStream);
}