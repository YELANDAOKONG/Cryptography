using Cryptography.Core;
using Cryptography.Entities;

namespace Cryptography.Tools;

public static class CertificateChainSerializer
{
    private const string CertificateChainMagic = "CRYPTOGRAPHY-CERTIFICATE-CHAIN";
    private const int FormatVersion = 2;
    private const int MaximumCertificateCount = 4096;
    private const int MaximumChainLength = 64 * 1024 * 1024;

    public static byte[] Serialize(CertificateChain chain)
    {
        ArgumentNullException.ThrowIfNull(chain);
        ArgumentNullException.ThrowIfNull(chain.Certificates);
        if (chain.Certificates.Count > MaximumCertificateCount)
        {
            throw new ArgumentException("Certificate-chain length exceeds the supported maximum.", nameof(chain));
        }

        var writer = new CanonicalWriter(MaximumChainLength);
        writer.WriteString(CertificateChainMagic);
        writer.WriteInt32(FormatVersion);
        writer.WriteInt32(chain.Certificates.Count);
        foreach (var certificate in chain.Certificates)
        {
            writer.WriteBytes(CertificateSerializer.Serialize(certificate));
        }

        return writer.ToArray();
    }

    public static CertificateChain Deserialize(byte[] data)
    {
        ArgumentNullException.ThrowIfNull(data);
        if (data.Length > MaximumChainLength)
        {
            throw new FormatException("Certificate-chain encoding exceeds the supported size.");
        }

        var reader = new CanonicalReader(data);
        if (reader.ReadString() != CertificateChainMagic)
        {
            throw new FormatException("The data is not a supported certificate-chain encoding.");
        }

        if (reader.ReadInt32() != FormatVersion)
        {
            throw new FormatException("The certificate-chain encoding version is not supported.");
        }

        var count = reader.ReadInt32();
        if (count < 0 || count > MaximumCertificateCount)
        {
            throw new FormatException("Invalid certificate-chain length.");
        }

        var certificates = new List<Certificate>(count);
        for (var index = 0; index < count; index++)
        {
            certificates.Add(CertificateSerializer.Deserialize(reader.ReadBytes()));
        }

        reader.EnsureEnd();
        return new CertificateChain { Certificates = certificates };
    }
}
