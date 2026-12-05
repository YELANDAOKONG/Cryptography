namespace Cryptography.Interfaces;

public interface IPasswordHashAlgorithm : IDerivationAlgorithm
{
    int DefaultCost { get; }

    string Hash(ReadOnlySpan<char> password);

    bool Verify(ReadOnlySpan<char> password, string encodedHash);
}
