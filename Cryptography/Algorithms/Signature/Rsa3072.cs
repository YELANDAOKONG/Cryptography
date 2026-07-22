using Cryptography.Algorithms.Signature.Base;
using Org.BouncyCastle.Crypto.Digests;

namespace Cryptography.Algorithms.Signature;

// PKCS1 Variants
public class Rsa3072Pkcs1Sha256 : RsaAlgorithmBase { public Rsa3072Pkcs1Sha256() : base(3072, () => new Sha256Digest(), false, "RSA-3072-PKCS1/SHA-256") { } }
public class Rsa3072Pkcs1Sha384 : RsaAlgorithmBase { public Rsa3072Pkcs1Sha384() : base(3072, () => new Sha384Digest(), false, "RSA-3072-PKCS1/SHA-384") { } }
public class Rsa3072Pkcs1Sha512 : RsaAlgorithmBase { public Rsa3072Pkcs1Sha512() : base(3072, () => new Sha512Digest(), false, "RSA-3072-PKCS1/SHA-512") { } }
public class Rsa3072Pkcs1Sha3256 : RsaAlgorithmBase { public Rsa3072Pkcs1Sha3256() : base(3072, () => new Sha3Digest(256), false, "RSA-3072-PKCS1/SHA3-256") { } }
public class Rsa3072Pkcs1Sha3384 : RsaAlgorithmBase { public Rsa3072Pkcs1Sha3384() : base(3072, () => new Sha3Digest(384), false, "RSA-3072-PKCS1/SHA3-384") { } }
public class Rsa3072Pkcs1Sha3512 : RsaAlgorithmBase { public Rsa3072Pkcs1Sha3512() : base(3072, () => new Sha3Digest(512), false, "RSA-3072-PKCS1/SHA3-512") { } }

// PSS Variants
public class Rsa3072PssSha256 : RsaAlgorithmBase { public Rsa3072PssSha256() : base(3072, () => new Sha256Digest(), true, "RSA-3072-PSS/SHA-256") { } }
public class Rsa3072PssSha384 : RsaAlgorithmBase { public Rsa3072PssSha384() : base(3072, () => new Sha384Digest(), true, "RSA-3072-PSS/SHA-384") { } }
public class Rsa3072PssSha512 : RsaAlgorithmBase { public Rsa3072PssSha512() : base(3072, () => new Sha512Digest(), true, "RSA-3072-PSS/SHA-512") { } }
public class Rsa3072PssSha3256 : RsaAlgorithmBase { public Rsa3072PssSha3256() : base(3072, () => new Sha3Digest(256), true, "RSA-3072-PSS/SHA3-256") { } }
public class Rsa3072PssSha3384 : RsaAlgorithmBase { public Rsa3072PssSha3384() : base(3072, () => new Sha3Digest(384), true, "RSA-3072-PSS/SHA3-384") { } }
public class Rsa3072PssSha3512 : RsaAlgorithmBase { public Rsa3072PssSha3512() : base(3072, () => new Sha3Digest(512), true, "RSA-3072-PSS/SHA3-512") { } }
