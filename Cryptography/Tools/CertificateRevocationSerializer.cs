using Cryptography.Core;
using Cryptography.Entities;
using Cryptography.Enums;

namespace Cryptography.Tools;

public static class CertificateRevocationSerializer
{
    private const string RevocationMagic = "CRYPTOGRAPHY-REVOCATION";
    private const string RevocationPayloadDomain = "CRYPTOGRAPHY-REVOCATION-PAYLOAD";
    private const string RevocationSignatureDomain = "CRYPTOGRAPHY-REVOCATION-SIGNATURE";
    private const int FormatVersion = 1;

    public static byte[] Serialize(CertificateRevocation revocation)
    {
        ArgumentNullException.ThrowIfNull(revocation);

        var writer = new CanonicalWriter();
        writer.WriteString(RevocationMagic);
        writer.WriteInt32(FormatVersion);
        WriteRevocationCore(writer, revocation);
        WriteSignatureMetadata(writer, revocation.RevocationSignature);
        writer.WriteBytes(revocation.RevocationSignature.SignatureData);
        return writer.ToArray();
    }

    public static CertificateRevocation Deserialize(byte[] data)
    {
        ArgumentNullException.ThrowIfNull(data);

        var reader = new CanonicalReader(data);
        if (reader.ReadString() != RevocationMagic)
        {
            throw new FormatException("The data is not a supported revocation encoding.");
        }

        if (reader.ReadInt32() != FormatVersion)
        {
            throw new FormatException("The revocation encoding version is not supported.");
        }

        var revocation = ReadRevocationCore(reader);
        revocation.RevocationSignature = ReadSignatureMetadata(reader);
        revocation.RevocationSignature.SignatureData = reader.ReadBytes();
        reader.EnsureEnd();
        return revocation;
    }

    public static byte[] GetUnsignedPayload(CertificateRevocation revocation)
    {
        ArgumentNullException.ThrowIfNull(revocation);

        var writer = new CanonicalWriter();
        writer.WriteString(RevocationPayloadDomain);
        writer.WriteInt32(FormatVersion);
        WriteRevocationCore(writer, revocation);
        return writer.ToArray();
    }

    public static byte[] GetSigningPayload(CertificateRevocation revocation)
    {
        ArgumentNullException.ThrowIfNull(revocation);

        var writer = new CanonicalWriter();
        writer.WriteString(RevocationSignatureDomain);
        writer.WriteInt32(FormatVersion);
        writer.WriteBytes(GetUnsignedPayload(revocation));
        WriteSignatureMetadata(writer, revocation.RevocationSignature);
        return writer.ToArray();
    }

    private static void WriteRevocationCore(
        CanonicalWriter writer,
        CertificateRevocation revocation)
    {
        writer.WriteGuid(revocation.Id);
        writer.WriteGuid(revocation.CertificateSerial);
        writer.WriteBoolean(revocation.TargetKeyId.HasValue);
        if (revocation.TargetKeyId.HasValue)
        {
            writer.WriteGuid(revocation.TargetKeyId.Value);
        }

        writer.WriteInt32((int)revocation.Reason);
        writer.WriteNullableString(revocation.Explanation);
        writer.WriteDateTimeOffset(revocation.RevocationTime);
    }

    private static CertificateRevocation ReadRevocationCore(CanonicalReader reader)
    {
        return new CertificateRevocation
        {
            Id = reader.ReadGuid(),
            CertificateSerial = reader.ReadGuid(),
            TargetKeyId = reader.ReadBoolean() ? reader.ReadGuid() : null,
            Reason = (RevocationReason)reader.ReadInt32(),
            Explanation = reader.ReadNullableString(),
            RevocationTime = reader.ReadDateTimeOffset()
        };
    }

    private static void WriteSignatureMetadata(
        CanonicalWriter writer,
        CertificateSignature signature)
    {
        if (signature.TargetKeyId is not null)
        {
            throw new ArgumentException("A revocation target belongs to the revocation record.", nameof(signature));
        }

        writer.WriteGuid(signature.Id);
        writer.WriteInt32((int)signature.Type);
        writer.WriteGuid(signature.IssuerCertificateId);
        writer.WriteGuid(signature.IssuerKeyId);
        writer.WriteNullableBytes(signature.IssuerFingerprint);
        writer.WriteInt32((int)signature.Algorithm);
        writer.WriteDateTimeOffset(signature.CreationTime);
        writer.WriteNullableDateTimeOffset(signature.ExpirationTime);
    }

    private static CertificateSignature ReadSignatureMetadata(CanonicalReader reader)
    {
        return new CertificateSignature
        {
            Id = reader.ReadGuid(),
            Type = (SignatureType)reader.ReadInt32(),
            IssuerCertificateId = reader.ReadGuid(),
            IssuerKeyId = reader.ReadGuid(),
            IssuerFingerprint = reader.ReadNullableBytes(),
            Algorithm = (SignatureAlgorithms)reader.ReadInt32(),
            CreationTime = reader.ReadDateTimeOffset(),
            ExpirationTime = reader.ReadNullableDateTimeOffset()
        };
    }
}
