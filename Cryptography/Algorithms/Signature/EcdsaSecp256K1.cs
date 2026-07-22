using Cryptography.Algorithms.Signature.Base;
using Org.BouncyCastle.Crypto.Digests;

namespace Cryptography.Algorithms.Signature;

// Secp256k1 Variants

public class EcdsaSecp256K1Sha256 : EcdsaAlgorithmBase { public EcdsaSecp256K1Sha256() : base("secp256k1", () => new Sha256Digest(), "ECDSA-SECP256K1/SHA-256") { } }
public class EcdsaSecp256K1Sha384 : EcdsaAlgorithmBase { public EcdsaSecp256K1Sha384() : base("secp256k1", () => new Sha384Digest(), "ECDSA-SECP256K1/SHA-384") { } }
public class EcdsaSecp256K1Sha512 : EcdsaAlgorithmBase { public EcdsaSecp256K1Sha512() : base("secp256k1", () => new Sha512Digest(), "ECDSA-SECP256K1/SHA-512") { } }

public class EcdsaSecp256K1Sha3256 : EcdsaAlgorithmBase { public EcdsaSecp256K1Sha3256() : base("secp256k1", () => new Sha3Digest(256), "ECDSA-SECP256K1/SHA3-256") { } }
public class EcdsaSecp256K1Sha3384 : EcdsaAlgorithmBase { public EcdsaSecp256K1Sha3384() : base("secp256k1", () => new Sha3Digest(384), "ECDSA-SECP256K1/SHA3-384") { } }
public class EcdsaSecp256K1Sha3512 : EcdsaAlgorithmBase { public EcdsaSecp256K1Sha3512() : base("secp256k1", () => new Sha3Digest(512), "ECDSA-SECP256K1/SHA3-512") { } }

public class EcdsaSecp256K1 : EcdsaAlgorithmBase { public EcdsaSecp256K1() : base("secp256k1", () => new NullDigest(), "ECDSA-SECP256K1") { } }