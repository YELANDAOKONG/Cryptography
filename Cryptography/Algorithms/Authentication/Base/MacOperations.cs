using Org.BouncyCastle.Crypto;

namespace Cryptography.Algorithms.Authentication.Base;

internal static class MacOperations
{
    internal static byte[] Finish(IMac mac, Stream inputStream, int outputLength)
    {
        Span<byte> buffer = stackalloc byte[4096];
        int bytesRead;
        while ((bytesRead = inputStream.Read(buffer)) > 0)
        {
            mac.BlockUpdate(buffer[..bytesRead]);
        }

        return Finish(mac, outputLength);
    }

    internal static byte[] Finish(IMac mac, int outputLength)
    {
        var tag = new byte[mac.GetMacSize()];
        mac.DoFinal(tag);
        return tag.Length == outputLength ? tag : tag[..outputLength];
    }
}
