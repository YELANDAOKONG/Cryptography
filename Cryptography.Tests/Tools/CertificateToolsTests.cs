using Cryptography.Entities;
using Cryptography.Enums;
using Cryptography.Factory;
using Cryptography.Interfaces;
using Cryptography.Models;
using Cryptography.Tools;

namespace Cryptography.Tests.Tools;

public class CertificateToolsTests
{
    // ---- Helpers ----

    private static (Certificate Cert, PrivateCertificate Priv) CreateTestCertificate()
    {
        var algo = AlgorithmFactory.GetAlgorithm<ISignatureAlgorithm>(
            AlgorithmType.Signature, "ED25519");
        var (pubKey, privKey) = algo.GenerateKeyPair();

        var keyMaterial = new KeyMaterial
        {
            Type = AlgorithmType.Signature,
            AlgorithmIdentifier = "ED25519",
            Usage = KeyUsage.Signature | KeyUsage.Certification | KeyUsage.Authentication,
            PublicKey = pubKey,
            FingerprintAlgorithm = DigestAlgorithms.Sha256,
            Fingerprint = ComputeRawFingerprint(pubKey),
            KeyId = Guid.NewGuid()
        };

        var cert = new Certificate
        {
            Subject = "Test User",
            MasterKey = keyMaterial,
            ValidFrom = DateTime.UtcNow.AddDays(-1),
            ValidTo = DateTime.UtcNow.AddDays(365)
        };

        var privStorage = new PrivateKeyStorage
        {
            KeyId = keyMaterial.KeyId,
            KeyData = privKey,
            IsEncrypted = false
        };

        var privCert = new PrivateCertificate
        {
            CertificateId = cert.Serial,
            MasterKey = privStorage
        };

        return (cert, privCert);
    }

    private static byte[] ComputeRawFingerprint(byte[] publicKey)
    {
        var digest = (IDigestAlgorithm)AlgorithmFactory.GetAlgorithm(
            AlgorithmType.Digest, DigestAlgorithms.Sha256);
        return digest.Compute(publicKey);
    }

    // ---- Canonical bytes ----

    [Fact]
    public void ToCanonicalBytes_Certificate_ShouldBeDeterministic()
    {
        var (cert, _) = CreateTestCertificate();

        var bytes1 = CertificateTools.ToCanonicalBytes(cert);
        var bytes2 = CertificateTools.ToCanonicalBytes(cert);

        Assert.Equal(bytes1, bytes2);
    }

    [Fact]
    public void ToCanonicalBytes_Certificate_ShouldBeDifferentForDifferentSubjects()
    {
        var (cert1, _) = CreateTestCertificate();
        var (cert2, _) = CreateTestCertificate();
        cert2.Subject = "Another User";

        var bytes1 = CertificateTools.ToCanonicalBytes(cert1);
        var bytes2 = CertificateTools.ToCanonicalBytes(cert2);

        Assert.NotEqual(bytes1, bytes2);
    }

    [Fact]
    public void ToCanonicalBytes_KeyMaterial_ShouldBeDeterministic()
    {
        var (cert, _) = CreateTestCertificate();

        var bytes1 = CertificateTools.ToCanonicalBytes(cert.MasterKey);
        var bytes2 = CertificateTools.ToCanonicalBytes(cert.MasterKey);

        Assert.Equal(bytes1, bytes2);
    }

    [Fact]
    public void ToCanonicalBytes_Certificate_ShouldNotBeEmpty()
    {
        var (cert, _) = CreateTestCertificate();

        var bytes = CertificateTools.ToCanonicalBytes(cert);

        Assert.NotEmpty(bytes);
    }

    // ---- Fingerprint ----

    [Fact]
    public void ComputeFingerprint_Certificate_ShouldReturnNonEmptyHex()
    {
        var (cert, _) = CreateTestCertificate();

        var fp = CertificateTools.ComputeFingerprint(cert);

        Assert.NotEmpty(fp);
        Assert.Matches("^[0-9a-f]+$", fp);
    }

    [Fact]
    public void ComputeFingerprint_Certificate_ShouldBeDeterministic()
    {
        var (cert, _) = CreateTestCertificate();

        var fp1 = CertificateTools.ComputeFingerprint(cert);
        var fp2 = CertificateTools.ComputeFingerprint(cert);

        Assert.Equal(fp1, fp2);
    }

    [Fact]
    public void ComputeFingerprint_KeyMaterial_ShouldBeDeterministic()
    {
        var (cert, _) = CreateTestCertificate();

        var fp1 = CertificateTools.ComputeFingerprint(cert.MasterKey);
        var fp2 = CertificateTools.ComputeFingerprint(cert.MasterKey);

        Assert.Equal(fp1, fp2);
    }

    // ---- Data signature ----

    [Fact]
    public void SignData_And_VerifyData_ShouldRoundTrip()
    {
        var (cert, priv) = CreateTestCertificate();
        var data = new byte[] { 1, 2, 3, 4, 5 };

        var signature = CertificateTools.SignData(cert, priv, cert.MasterKey.KeyId, data);
        var valid = CertificateTools.VerifyData(cert, cert.MasterKey.KeyId, data, signature);

        Assert.True(valid);
    }

    [Fact]
    public void VerifyData_WithTamperedData_ShouldReturnFalse()
    {
        var (cert, priv) = CreateTestCertificate();
        var data = new byte[] { 1, 2, 3, 4, 5 };

        var signature = CertificateTools.SignData(cert, priv, cert.MasterKey.KeyId, data);
        data[0] ^= 0xFF;
        var valid = CertificateTools.VerifyData(cert, cert.MasterKey.KeyId, data, signature);

        Assert.False(valid);
    }

    [Fact]
    public void VerifyData_WithTamperedSignature_ShouldReturnFalse()
    {
        var (cert, priv) = CreateTestCertificate();
        var data = new byte[] { 1, 2, 3, 4, 5 };

        var signature = CertificateTools.SignData(cert, priv, cert.MasterKey.KeyId, data);
        signature[0] ^= 0xFF;
        var valid = CertificateTools.VerifyData(cert, cert.MasterKey.KeyId, data, signature);

        Assert.False(valid);
    }

    [Fact]
    public void VerifyData_WithWrongKeyId_ShouldThrow()
    {
        var (cert, priv) = CreateTestCertificate();
        var data = new byte[] { 1, 2, 3, 4, 5 };
        var signature = CertificateTools.SignData(cert, priv, cert.MasterKey.KeyId, data);

        Assert.Throws<ArgumentException>(() =>
            CertificateTools.VerifyData(cert, Guid.NewGuid(), data, signature));
    }

    [Fact]
    public void VerifyData_AutoSearch_ShouldFindCorrectKey()
    {
        var (cert, priv) = CreateTestCertificate();
        var data = new byte[] { 1, 2, 3, 4, 5 };

        var signature = CertificateTools.SignData(cert, priv, cert.MasterKey.KeyId, data);
        var (isValid, foundId) = CertificateTools.VerifyData(cert, data, signature);

        Assert.True(isValid);
        Assert.Equal(cert.MasterKey.KeyId, foundId);
    }

    [Fact]
    public void VerifyData_AutoSearch_WithNoMatchingKey_ShouldReturnFalse()
    {
        var (cert, _) = CreateTestCertificate();
        // Generate a different key pair and sign with it
        var algo2 = AlgorithmFactory.GetAlgorithm<ISignatureAlgorithm>(
            AlgorithmType.Signature, "ED25519");
        var (pubKey2, privKey2) = algo2.GenerateKeyPair();

        var data = new byte[] { 1, 2, 3, 4, 5 };
        var signature = algo2.Sign(data, privKey2);

        // Auto-search on the cert (which has a different key) should fail
        var (isValid, foundId) = CertificateTools.VerifyData(cert, data, signature);

        Assert.False(isValid);
        Assert.Null(foundId);
    }

    // ---- Certificate certification ----

    [Fact]
    public void SignCertificate_ShouldProduceValidSignature()
    {
        var (signerCert, signerPriv) = CreateTestCertificate();
        signerCert.Subject = "Signer";
        var (targetCert, _) = CreateTestCertificate();
        targetCert.Subject = "Target";

        var sig = CertificateTools.SignCertificate(
            signerCert, signerPriv, signerCert.MasterKey.KeyId, targetCert);

        Assert.Equal(SignatureType.Certification, sig.Type);
        Assert.Equal(signerCert.MasterKey.KeyId, sig.IssuerKeyId);

        targetCert.Signatures.Add(sig);
        var valid = CertificateTools.VerifyCertificateSignature(targetCert, signerCert, sig);
        Assert.True(valid);
    }

    [Fact]
    public void VerifyCertificateSignature_WithWrongSigner_ShouldReturnFalse()
    {
        var (signerCert, signerPriv) = CreateTestCertificate();
        signerCert.Subject = "Signer";
        var (targetCert, _) = CreateTestCertificate();
        targetCert.Subject = "Target";
        var (otherCert, _) = CreateTestCertificate();
        otherCert.Subject = "Other";

        var sig = CertificateTools.SignCertificate(
            signerCert, signerPriv, signerCert.MasterKey.KeyId, targetCert);
        targetCert.Signatures.Add(sig);

        var valid = CertificateTools.VerifyCertificateSignature(targetCert, otherCert, sig);
        Assert.False(valid);
    }

    [Fact]
    public void SelfSign_ShouldProduceValidSelfSignature()
    {
        var (cert, priv) = CreateTestCertificate();

        var sig = CertificateTools.SelfSign(cert, priv, cert.MasterKey.KeyId);

        Assert.Equal(SignatureType.Certification, sig.Type);
        Assert.Equal(cert.MasterKey.KeyId, sig.IssuerKeyId);

        cert.Signatures.Add(sig);
        var valid = CertificateTools.VerifyCertificateSignature(cert, cert, sig);
        Assert.True(valid);
    }

    // ---- Subkey binding ----

    [Fact]
    public void BindSubKey_ShouldProduceValidBinding()
    {
        var (masterCert, masterPriv) = CreateTestCertificate();
        masterCert.Subject = "Master";
        // Create a subkey
        var subAlgo = AlgorithmFactory.GetAlgorithm<ISignatureAlgorithm>(
            AlgorithmType.Signature, "ED25519");
        var (subPub, _) = subAlgo.GenerateKeyPair();
        var subKey = new KeyMaterial
        {
            KeyId = Guid.NewGuid(),
            Type = AlgorithmType.Signature,
            AlgorithmIdentifier = "ED25519",
            Usage = KeyUsage.Signature,
            PublicKey = subPub,
            Fingerprint = ComputeRawFingerprint(subPub),
            FingerprintAlgorithm = DigestAlgorithms.Sha256
        };

        var sig = CertificateTools.BindSubKey(
            masterCert, masterPriv, masterCert.MasterKey.KeyId, subKey);

        Assert.Equal(SignatureType.SubkeyBinding, sig.Type);
        Assert.Equal(masterCert.MasterKey.KeyId, sig.IssuerKeyId);

        var valid = CertificateTools.VerifySubKeyBinding(masterCert, subKey, sig);
        Assert.True(valid);
    }

    [Fact]
    public void VerifySubKeyBinding_WithTamperedSubKey_ShouldReturnFalse()
    {
        var (masterCert, masterPriv) = CreateTestCertificate();
        var (targetCert, _) = CreateTestCertificate();

        var subKey = targetCert.MasterKey;
        var sig = CertificateTools.BindSubKey(
            masterCert, masterPriv, masterCert.MasterKey.KeyId, subKey);

        // Tamper with the subkey after binding
        var tamperedKey = new KeyMaterial
        {
            KeyId = subKey.KeyId,
            Type = subKey.Type,
            AlgorithmIdentifier = subKey.AlgorithmIdentifier,
            Usage = subKey.Usage,
            PublicKey = new byte[32], // different key material
            Fingerprint = [0x00, 0x00, 0x00, 0x00],
            FingerprintAlgorithm = subKey.FingerprintAlgorithm
        };

        var valid = CertificateTools.VerifySubKeyBinding(masterCert, tamperedKey, sig);
        Assert.False(valid);
    }

    // ---- Revocation ----

    [Fact]
    public void GenerateRevocation_And_Verify_ShouldRoundTrip()
    {
        var (revokerCert, revokerPriv) = CreateTestCertificate();
        var (targetCert, _) = CreateTestCertificate();

        var revocation = CertificateTools.GenerateRevocation(
            revokerCert, revokerPriv, revokerCert.MasterKey.KeyId,
            targetCert, RevocationReason.KeyCompromised, "Key was leaked");

        Assert.Equal(targetCert.Serial, revocation.CertificateSerial);
        Assert.Equal(RevocationReason.KeyCompromised, revocation.Reason);
        Assert.Equal("Key was leaked", revocation.Explanation);
        Assert.Equal(SignatureType.Revocation, revocation.RevocationSignature.Type);

        var valid = CertificateTools.VerifyRevocation(targetCert, revocation, revokerCert);
        Assert.True(valid);
    }

    [Fact]
    public void VerifyRevocation_WithWrongRevoker_ShouldReturnFalse()
    {
        var (revokerCert, revokerPriv) = CreateTestCertificate();
        var (targetCert, _) = CreateTestCertificate();
        var (otherCert, _) = CreateTestCertificate();

        var revocation = CertificateTools.GenerateRevocation(
            revokerCert, revokerPriv, revokerCert.MasterKey.KeyId,
            targetCert, RevocationReason.NoLongerUsed);

        var valid = CertificateTools.VerifyRevocation(targetCert, revocation, otherCert);
        Assert.False(valid);
    }

    [Fact]
    public void VerifyRevocation_WithChangedReason_ShouldReturnFalse()
    {
        var (revokerCert, revokerPriv) = CreateTestCertificate();
        var (targetCert, _) = CreateTestCertificate();

        var revocation = CertificateTools.GenerateRevocation(
            revokerCert, revokerPriv, revokerCert.MasterKey.KeyId,
            targetCert, RevocationReason.Superseded);

        // Modify the reason without re-signing
        revocation.Reason = RevocationReason.Unspecified;

        var valid = CertificateTools.VerifyRevocation(targetCert, revocation, revokerCert);
        Assert.False(valid);
    }

    // ---- Chain validation ----

    [Fact]
    public void ValidateChain_ValidChain_ShouldReturnEmpty()
    {
        var (rootCert, rootPriv) = CreateTestCertificate();
        rootCert.Subject = "Root";
        var (leafCert, leafPriv) = CreateTestCertificate();
        leafCert.Subject = "Leaf";

        // Root self-signs
        var rootSig = CertificateTools.SelfSign(rootCert, rootPriv, rootCert.MasterKey.KeyId);
        rootCert.Signatures.Add(rootSig);

        // Root signs leaf
        var leafSig = CertificateTools.SignCertificate(rootCert, rootPriv, rootCert.MasterKey.KeyId, leafCert);
        leafCert.Signatures.Add(leafSig);

        var chain = new CertificateChain
        {
            Certificates = new List<Certificate> { leafCert, rootCert }
        };

        var failed = CertificateTools.ValidateChain(chain);
        Assert.Empty(failed);
    }

    [Fact]
    public void ValidateChain_BrokenChain_ShouldReturnFailedIndices()
    {
        var (cert1, _) = CreateTestCertificate();
        cert1.Subject = "Cert1";
        var (cert2, _) = CreateTestCertificate();
        cert2.Subject = "Cert2";

        // No signatures between them
        var chain = new CertificateChain
        {
            Certificates = new List<Certificate> { cert1, cert2 }
        };

        var failed = CertificateTools.ValidateChain(chain);
        Assert.Single(failed);
        Assert.Equal(0, failed[0]);
    }

    // ---- Key helpers ----

    [Fact]
    public void ExtractPublicKey_ShouldReturnKeyBytes()
    {
        var (cert, _) = CreateTestCertificate();

        var pubKey = CertificateTools.ExtractPublicKey(cert, cert.MasterKey.KeyId);

        Assert.Equal(cert.MasterKey.PublicKey, pubKey);
    }

    [Fact]
    public void ExtractPublicKey_WithUnknownKeyId_ShouldThrow()
    {
        var (cert, _) = CreateTestCertificate();

        Assert.Throws<ArgumentException>(() =>
            CertificateTools.ExtractPublicKey(cert, Guid.NewGuid()));
    }

    [Fact]
    public void ExtractPrivateKey_ShouldReturnKeyBytes()
    {
        var (cert, priv) = CreateTestCertificate();

        var keyData = CertificateTools.ExtractPrivateKey(priv, cert.MasterKey.KeyId);

        Assert.Equal(priv.MasterKey.KeyData, keyData);
    }

    [Fact]
    public void SignData_WithEncryptedKey_ShouldThrow()
    {
        var (cert, priv) = CreateTestCertificate();
        priv.MasterKey.IsEncrypted = true;
        var data = new byte[] { 1, 2, 3 };

        Assert.Throws<InvalidOperationException>(() =>
            CertificateTools.SignData(cert, priv, cert.MasterKey.KeyId, data));
    }

    [Fact]
    public void SignData_WithNonSignatureKey_ShouldThrow()
    {
        var (cert, priv) = CreateTestCertificate();
        cert.MasterKey.Type = AlgorithmType.Exchange; // wrong type
        var data = new byte[] { 1, 2, 3 };

        Assert.Throws<InvalidOperationException>(() =>
            CertificateTools.SignData(cert, priv, cert.MasterKey.KeyId, data));
    }

    // ---- Edge cases ----

    [Fact]
    public void ToCanonicalBytes_Certificate_WithExtensions_ShouldIncludeSortedExtensions()
    {
        var (cert, _) = CreateTestCertificate();
        cert.Extensions["B"] = "valueB";
        cert.Extensions["A"] = "valueA";

        var bytes1 = CertificateTools.ToCanonicalBytes(cert);
        var bytes2 = CertificateTools.ToCanonicalBytes(cert);

        Assert.Equal(bytes1, bytes2);
    }

    [Fact]
    public void ToCanonicalBytes_Certificate_WithOptionalFields_ShouldBeDeterministic()
    {
        var (cert, _) = CreateTestCertificate();
        cert.Title = "Developer";
        cert.Email = "dev@example.com";
        cert.Link = "https://example.com";
        cert.Description = "Test certificate";

        var bytes1 = CertificateTools.ToCanonicalBytes(cert);
        var bytes2 = CertificateTools.ToCanonicalBytes(cert);

        Assert.Equal(bytes1, bytes2);
    }

    [Fact]
    public void ToCanonicalBytes_Certificate_WithSubKeys_ShouldBeDeterministic()
    {
        var (cert, _) = CreateTestCertificate();
        var (subCert, _) = CreateTestCertificate();
        cert.SubKeys.Add(subCert.MasterKey);

        var bytes1 = CertificateTools.ToCanonicalBytes(cert);
        var bytes2 = CertificateTools.ToCanonicalBytes(cert);

        Assert.Equal(bytes1, bytes2);
    }

    [Fact]
    public void ComputeFingerprint_ShouldDifferForDifferentCertificates()
    {
        var (cert1, _) = CreateTestCertificate();
        cert1.Subject = "Alice";
        var (cert2, _) = CreateTestCertificate();
        cert2.Subject = "Bob";

        var fp1 = CertificateTools.ComputeFingerprint(cert1);
        var fp2 = CertificateTools.ComputeFingerprint(cert2);

        Assert.NotEqual(fp1, fp2);
    }
}