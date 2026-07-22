using Cryptography.Interfaces;

using Org.BouncyCastle.Crypto;

namespace Cryptography.Algorithms.Digest.Base;

public abstract class BouncyDigestAlgorithmBase : IDigestAlgorithm
{
    public abstract string Identifier { get; }

    protected abstract IDigest CreateDigest();

    public int DigestSizeBytes => CreateDigest().GetDigestSize();

    public byte[] Compute(byte[] data)
    {
        ArgumentNullException.ThrowIfNull(data);

        var digest = CreateDigest();
        digest.BlockUpdate(data, 0, data.Length);
        return Complete(digest);
    }

    public byte[] Compute(Stream inputStream)
    {
        ArgumentNullException.ThrowIfNull(inputStream);

        var digest = CreateDigest();
        var buffer = new byte[4096];
        int bytesRead;
        while ((bytesRead = inputStream.Read(buffer, 0, buffer.Length)) > 0)
        {
            digest.BlockUpdate(buffer, 0, bytesRead);
        }

        return Complete(digest);
    }

    private static byte[] Complete(IDigest digest)
    {
        var output = new byte[digest.GetDigestSize()];
        digest.DoFinal(output, 0);
        return output;
    }
}
