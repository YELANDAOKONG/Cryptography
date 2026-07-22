using Cryptography.Core;
using Cryptography.Entities;
using Cryptography.Enums;

namespace Cryptography.Tools;

public static class PrivateCertificateSerializer
{
    private const string PrivateCertificateMagic = "CRYPTOGRAPHY-PRIVATE-CERTIFICATE";
    private const int FormatVersion = 1;
    private const int MaximumKeyCount = 4096;
    private const int MaximumParameterCount = 64;

    public static byte[] Serialize(PrivateCertificate privateCertificate)
    {
        ArgumentNullException.ThrowIfNull(privateCertificate);
        ArgumentNullException.ThrowIfNull(privateCertificate.MasterKey);
        ArgumentNullException.ThrowIfNull(privateCertificate.SubKeys);
        if (privateCertificate.SubKeys.Count > MaximumKeyCount)
        {
            throw new ArgumentException(
                "Private subkey count exceeds the supported maximum.",
                nameof(privateCertificate));
        }

        var writer = new CanonicalWriter();
        writer.WriteString(PrivateCertificateMagic);
        writer.WriteInt32(FormatVersion);
        writer.WriteGuid(privateCertificate.CertificateId);
        WriteStorage(writer, privateCertificate.MasterKey);
        writer.WriteInt32(privateCertificate.SubKeys.Count);
        foreach (var subKey in privateCertificate.SubKeys)
        {
            WriteStorage(writer, subKey);
        }

        return writer.ToArray();
    }

    public static PrivateCertificate Deserialize(byte[] data)
    {
        ArgumentNullException.ThrowIfNull(data);

        var reader = new CanonicalReader(data);
        if (reader.ReadString() != PrivateCertificateMagic)
        {
            throw new FormatException("The data is not a supported private-certificate encoding.");
        }

        if (reader.ReadInt32() != FormatVersion)
        {
            throw new FormatException("The private-certificate encoding version is not supported.");
        }

        var certificateId = reader.ReadGuid();
        var masterKey = ReadStorage(reader);
        var keyCount = reader.ReadInt32();
        if (keyCount < 0 || keyCount > MaximumKeyCount)
        {
            throw new FormatException("Invalid private subkey count.");
        }

        var subKeys = new List<PrivateKeyStorage>(keyCount);
        for (var index = 0; index < keyCount; index++)
        {
            subKeys.Add(ReadStorage(reader));
        }

        reader.EnsureEnd();
        return new PrivateCertificate
        {
            CertificateId = certificateId,
            MasterKey = masterKey,
            SubKeys = subKeys
        };
    }

    private static void WriteStorage(CanonicalWriter writer, PrivateKeyStorage storage)
    {
        ArgumentNullException.ThrowIfNull(storage);
        ArgumentNullException.ThrowIfNull(storage.KdfParameters);
        if (storage.KdfParameters.Count > MaximumParameterCount)
        {
            throw new ArgumentException(
                "KDF parameter count exceeds the supported maximum.",
                nameof(storage));
        }

        writer.WriteGuid(storage.KeyId);
        writer.WriteDateTimeOffset(storage.LastAccessed);
        writer.WriteInt32(storage.FormatVersion);
        writer.WriteBoolean(storage.IsEncrypted);
        writer.WriteBytes(storage.KeyData);
        writer.WriteInt32((int)storage.EncryptionAlgorithm);
        writer.WriteInt32((int)storage.KdfAlgorithm);
        writer.WriteInt32(storage.KdfParameters.Count);
        foreach (var (name, value) in storage.KdfParameters.OrderBy(
                     parameter => parameter.Key,
                     StringComparer.Ordinal))
        {
            writer.WriteString(name);
            writer.WriteInt64(value);
        }

        writer.WriteBytes(storage.Iv);
        writer.WriteBytes(storage.Salt);
        writer.WriteNullableBytes(storage.Tag);
    }

    private static PrivateKeyStorage ReadStorage(CanonicalReader reader)
    {
        var keyId = reader.ReadGuid();
        var lastAccessed = reader.ReadDateTimeOffset();
        var envelopeVersion = reader.ReadInt32();
        var isEncrypted = reader.ReadBoolean();
        var keyData = reader.ReadBytes();
        var encryptionAlgorithm = (EncryptionAlgorithms)reader.ReadInt32();
        var kdfAlgorithm = (DerivationAlgorithms)reader.ReadInt32();
        var parameterCount = reader.ReadInt32();
        if (parameterCount < 0 || parameterCount > MaximumParameterCount)
        {
            throw new FormatException("Invalid KDF parameter count.");
        }

        var parameters = new Dictionary<string, long>(parameterCount, StringComparer.Ordinal);
        for (var index = 0; index < parameterCount; index++)
        {
            if (!parameters.TryAdd(reader.ReadString(), reader.ReadInt64()))
            {
                throw new FormatException("KDF parameters contain a duplicate name.");
            }
        }

        return new PrivateKeyStorage
        {
            KeyId = keyId,
            LastAccessed = lastAccessed,
            FormatVersion = envelopeVersion,
            IsEncrypted = isEncrypted,
            KeyData = keyData,
            EncryptionAlgorithm = encryptionAlgorithm,
            KdfAlgorithm = kdfAlgorithm,
            KdfParameters = parameters,
            Iv = reader.ReadBytes(),
            Salt = reader.ReadBytes(),
            Tag = reader.ReadNullableBytes()
        };
    }
}
