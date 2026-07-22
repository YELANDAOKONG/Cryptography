using Cryptography.Algorithms.Signature.Base;
using Org.BouncyCastle.Crypto.Digests;

namespace Cryptography.Algorithms.Signature;

// NIST P-256 (secp256r1) Variants

public class EcdsaNistP256Sha256 : EcdsaAlgorithmBase { public EcdsaNistP256Sha256() : base("secp256r1", () => new Sha256Digest(), "ECDSA-NIST-P256/SHA-256") { } }
public class EcdsaNistP256Sha384 : EcdsaAlgorithmBase { public EcdsaNistP256Sha384() : base("secp256r1", () => new Sha384Digest(), "ECDSA-NIST-P256/SHA-384") { } }
public class EcdsaNistP256Sha512 : EcdsaAlgorithmBase { public EcdsaNistP256Sha512() : base("secp256r1", () => new Sha512Digest(), "ECDSA-NIST-P256/SHA-512") { } }

public class EcdsaNistP256Sha3256 : EcdsaAlgorithmBase { public EcdsaNistP256Sha3256() : base("secp256r1", () => new Sha3Digest(256), "ECDSA-NIST-P256/SHA3-256") { } }
public class EcdsaNistP256Sha3384 : EcdsaAlgorithmBase { public EcdsaNistP256Sha3384() : base("secp256r1", () => new Sha3Digest(384), "ECDSA-NIST-P256/SHA3-384") { } }
public class EcdsaNistP256Sha3512 : EcdsaAlgorithmBase { public EcdsaNistP256Sha3512() : base("secp256r1", () => new Sha3Digest(512), "ECDSA-NIST-P256/SHA3-512") { } }

// Raw / Pre-hashed
public class EcdsaNistP256 : EcdsaAlgorithmBase { public EcdsaNistP256() : base("secp256r1", () => new NullDigest(), "ECDSA-NIST-P256") { } }