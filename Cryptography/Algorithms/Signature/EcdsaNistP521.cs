using Cryptography.Algorithms.Signature.Base;
using Org.BouncyCastle.Crypto.Digests;

namespace Cryptography.Algorithms.Signature;

// NIST P-521 (secp521r1) Variants

public class EcdsaNistP521Sha256 : EcdsaAlgorithmBase { public EcdsaNistP521Sha256() : base("secp521r1", () => new Sha256Digest(), "ECDSA-NIST-P521/SHA-256") { } }
public class EcdsaNistP521Sha384 : EcdsaAlgorithmBase { public EcdsaNistP521Sha384() : base("secp521r1", () => new Sha384Digest(), "ECDSA-NIST-P521/SHA-384") { } }
public class EcdsaNistP521Sha512 : EcdsaAlgorithmBase { public EcdsaNistP521Sha512() : base("secp521r1", () => new Sha512Digest(), "ECDSA-NIST-P521/SHA-512") { } }

public class EcdsaNistP521Sha3256 : EcdsaAlgorithmBase { public EcdsaNistP521Sha3256() : base("secp521r1", () => new Sha3Digest(256), "ECDSA-NIST-P521/SHA3-256") { } }
public class EcdsaNistP521Sha3384 : EcdsaAlgorithmBase { public EcdsaNistP521Sha3384() : base("secp521r1", () => new Sha3Digest(384), "ECDSA-NIST-P521/SHA3-384") { } }
public class EcdsaNistP521Sha3512 : EcdsaAlgorithmBase { public EcdsaNistP521Sha3512() : base("secp521r1", () => new Sha3Digest(512), "ECDSA-NIST-P521/SHA3-512") { } }

// Raw / Pre-hashed
public class EcdsaNistP521 : EcdsaAlgorithmBase { public EcdsaNistP521() : base("secp521r1", () => new NullDigest(), "ECDSA-NIST-P521") { } }