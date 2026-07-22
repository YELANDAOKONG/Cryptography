# Cryptography

一个面向 .NET 的密码学二次封装库，用于提供统一的算法接口、算法标识、证书与密钥数据结构，以及少量必要的基础工具。

本项目专注于密码学原语和可组合的数据模型，不负责自动签发证书、生成自签名证书、建立信任根或替应用决定信任策略。

## 设计目标

- 为同类密码算法提供一致、明确的接口。
- 区分 CBC、AEAD、非对称加密、普通 KDF、密码 KDF、固定长度摘要和 XOF。
- 提供可序列化的证书、公钥、私钥存储、签名和吊销数据结构。
- 保留私钥包装、单个子密钥解密和事务性批量解密等基础能力。
- 避免在高层工具中隐藏安全策略或证书生命周期管理。

## 环境要求

- .NET SDK 10.0 或兼容的更新版本
- 目标框架：`net10.0`

当前仓库尚未提供 NuGet 包。可在另一个项目中直接引用：

```shell
dotnet add reference ../Cryptography/Cryptography.csproj
```

## 功能概览

| 类别 | 主要实现 |
| --- | --- |
| 认证 | HMAC-SHA-2、HMAC-SHA-3、KMAC128、KMAC256 |
| 普通密钥派生 | HKDF-SHA-2、HKDF-SHA-3、KMAC-KDF |
| 密码密钥派生 | PBKDF2、scrypt、Argon2id |
| 摘要与 XOF | SHA-2、SHA-3、SHAKE、cSHAKE |
| 对称加密 | AES-GCM/CBC、Twofish-GCM/CBC、Threefish-CBC、ChaCha20-Poly1305 |
| 非对称加密 | RSA-2048/3072/4096 OAEP-SHA-256 |
| 数字签名 | Ed25519、Ed448、ECDSA、RSA-PKCS#1 v1.5、RSA-PSS、ML-DSA、FN-DSA、SLH-DSA |
| 密钥交换 | NIST/Brainpool/secp256k1 ECDH、X25519、X448 |
| 密钥封装 | ML-KEM-512/768/1024 |
| 编码 | Base64 |

所有算法都实现 `IAlgorithm`，公开：

```csharp
AlgorithmType Type { get; }
string Identifier { get; }
```

可以通过具体类直接创建算法，也可以使用 `AlgorithmFactory` 根据枚举或字符串标识创建。

## 快速开始

### AEAD 加密

AEAD 算法实现 `IAuthenticatedEncryptionAlgorithm`，同时处理密文完整性和可选的关联数据。

```csharp
using System.Security.Cryptography;

using Cryptography.Algorithms.Encryption;
using Cryptography.Interfaces;

namespace Example;

public static class AeadExample
{
    public static byte[] RoundTrip(byte[] plaintext, byte[] associatedData)
    {
        IAuthenticatedEncryptionAlgorithm algorithm = new Aes256Gcm();
        var key = algorithm.GenerateKey();

        try
        {
            var encrypted = algorithm.Encrypt(
                plaintext,
                key,
                associatedData: associatedData);

            return algorithm.Decrypt(
                encrypted.CipherText,
                key,
                encrypted.Nonce,
                encrypted.Tag,
                associatedData);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
        }
    }
}
```

同一密钥下不得重复使用 Nonce。流式 AEAD 解密会在认证成功后才向目标流写入明文。

### RSA-OAEP 加密

RSA 加密与 RSA 签名使用不同接口。RSA-OAEP 仅适合加密长度受限的数据或对称密钥，不适合直接加密大文件。

```csharp
using System.Security.Cryptography;

using Cryptography.Algorithms.Encryption;
using Cryptography.Interfaces;

namespace Example;

public static class RsaExample
{
    public static byte[] RoundTrip(byte[] plaintext)
    {
        IAsymmetricEncryptionAlgorithm algorithm = new Rsa2048OaepSha256();
        if (plaintext.Length > algorithm.MaxPlaintextSizeBytes)
        {
            throw new ArgumentException("Plaintext is too large for this RSA suite.", nameof(plaintext));
        }

        var keyPair = algorithm.GenerateKeyPair();

        try
        {
            var cipherText = algorithm.Encrypt(plaintext, keyPair.PublicKey);
            return algorithm.Decrypt(cipherText, keyPair.PrivateKey);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(keyPair.PrivateKey);
        }
    }
}
```

### 使用算法工厂

```csharp
using Cryptography.Enums;
using Cryptography.Factory;
using Cryptography.Interfaces;
using Cryptography.Models;

namespace Example;

public static class FactoryExample
{
    public static IAuthenticatedEncryptionAlgorithm CreateAead()
    {
        return (IAuthenticatedEncryptionAlgorithm)AlgorithmFactory.GetAlgorithm(
            AlgorithmType.Encryption,
            EncryptionAlgorithms.Aes256Gcm);
    }

    public static IAlgorithm CreateByIdentifier()
    {
        return AlgorithmFactory.GetAlgorithm(
            AlgorithmType.AsymmetricEncryption,
            "RSA-2048-OAEP/SHA-256");
    }
}
```

算法类型和算法枚举必须匹配。未知组合、未知标识或初始化错误不会被工厂静默忽略。

## 私钥包装与子密钥解密

`KeyWrapper` 使用密码 KDF 和 AEAD 保护 `PrivateKeyStorage`。新封装只接受认证加密；为兼容已有数据，解密仍能读取使用 CBC 保存的旧数据。

```csharp
using Cryptography.Entities;
using Cryptography.Tools;

namespace Example;

public static class KeyWrapperExample
{
    public static byte[] WrapAndRead(byte[] privateKey, byte[] password)
    {
        var storage = new PrivateKeyStorage
        {
            KeyId = Guid.NewGuid()
        };

        KeyWrapper.Encrypt(storage, privateKey, password);
        return KeyWrapper.Decrypt(storage, password);
    }

    public static byte[] ReadSubKey(
        PrivateCertificate privateCertificate,
        Guid keyId,
        byte[] password)
    {
        var storage = privateCertificate.FindKey(keyId)
            ?? throw new KeyNotFoundException("Private key was not found.");

        return KeyWrapper.Decrypt(storage, password);
    }
}
```

`KeyWrapper.DecryptAll` 会先解密全部加密密钥，再统一更新 `PrivateCertificate`。任一主密钥或子密钥解密失败时，不会留下部分解密状态。

密码包装支持以下 `IPasswordDerivationAlgorithm`：

- Argon2id
- scrypt
- PBKDF2-SHA-2 / PBKDF2-SHA-3

HKDF 和 KMAC-KDF 属于普通密钥派生算法，不接受人类密码作为直接用途，因此不能用于 `KeyWrapper`。

## 证书数据结构

`Certificate` 是数据结构，不会自动生成签名或验证证书链。

```csharp
using Cryptography.Entities;
using Cryptography.Models;

namespace Example;

public static class CertificateExample
{
    public static Certificate CreateDataStructure(byte[] publicKey)
    {
        return new Certificate
        {
            Subject = "example-subject",
            Level = -1,
            MasterKey = new KeyMaterial
            {
                Type = AlgorithmType.Signature,
                AlgorithmIdentifier = "ED25519",
                Usage = KeyUsage.Signature | KeyUsage.Certification,
                PublicKey = publicKey
            }
        };
    }
}
```

`Level` 为 `long`：

- `-1`：不执行证书链深度限制。
- 非负值：由上层证书链验证策略解释为允许的链深度。

库本身只保存该字段，不隐式执行信任链验证。

已定稿且底层库支持标准编码的公钥使用 ASN.1 DER `SubjectPublicKeyInfo`，私钥使用 ASN.1 DER `PrivateKeyInfo`，并通过 `KeyId` 与公开的 `KeyMaterial` 关联。FN-DSA 仍在标准化中，当前公钥为 Falcon 原始编码，私钥为本项目带版本和参数标记的内部封装；标准或底层实现更新后，其密钥编码可能变化。

## 接口划分

### 加密

- `IEncryptionAlgorithm`：加密算法标记接口。
- `ISymmetricEncryptionAlgorithm`：固定密钥长度和密钥生成。
- `ICbcEncryptionAlgorithm`：CBC、IV、无认证标签。
- `IAuthenticatedEncryptionAlgorithm`：AEAD、Nonce、Tag、AAD。
- `IAsymmetricEncryptionAlgorithm`：密钥对、最大明文长度、非对称加解密。

### 派生

- `IKeyDerivationAlgorithm`：处理输入密钥材料，可接收 Salt 和 Context。
- `IPasswordDerivationAlgorithm`：处理密码，要求 Salt，并公开默认 Salt 长度。

### 摘要

- `IDigestAlgorithm`：固定长度摘要。
- `IExtendableOutputAlgorithm`：显式指定输出长度的 SHAKE/cSHAKE。

## 安全注意事项

- 优先使用 AEAD，例如 AES-GCM 或 ChaCha20-Poly1305。
- CBC 不提供完整性保护；若必须使用，需要独立且正确的认证方案。
- 不要在同一密钥下重复使用 GCM 或 ChaCha20-Poly1305 Nonce。
- RSA-OAEP 的输入长度受 `MaxPlaintextSizeBytes` 限制。
- RSA-1024 签名套件仅为兼容旧数据保留，不应用于新系统。新应用至少使用 RSA-2048。
- FN-DSA 基于当前 Falcon 实现，但 FIPS 206 尚未定稿，应视为实验性功能，不要把当前密钥编码当作稳定的跨实现交换格式。
- 私钥、密码、派生密钥和共享秘密使用完毕后，应尽快通过 `CryptographicOperations.ZeroMemory` 清除。
- 不要把示例中的内存存储方式直接当作生产密钥管理方案；生产环境应结合经过评估的密钥库或硬件安全模块。
- 本项目不代表已通过独立密码学审计、FIPS 认证或其他合规认证。

RSA 选型可参考 [RFC 8017](https://www.rfc-editor.org/info/rfc8017/)；密钥长度迁移可参考 [NIST SP 800-131A Rev. 2](https://csrc.nist.gov/pubs/sp/800/131/a/r2/final)。SLH-DSA 以 [FIPS 205](https://csrc.nist.gov/pubs/fips/205/final) 为准；FN-DSA 的标准化状态可参考 NIST 的 [FIPS 206: FN-DSA (Falcon)](https://csrc.nist.gov/Presentations/2025/fips-206-fn-dsa-falcon) 说明。

## 构建与测试

```shell
dotnet build Cryptography.sln
dotnet test Cryptography.sln
```

3072/4096/8192 位 RSA 签名及完整 SLH-DSA 参数集往返测试默认标记为重型测试并跳过。可显式启用：

```shell
CRYPTOGRAPHY_TESTS_INCLUDE_HEAVY=1 dotnet test Cryptography.sln
```

普通测试中出现的 `Skipped` 表示计算密集型测试未启用，不代表测试失败。

## 项目边界

本项目提供：

- 密码算法实现的统一封装。
- 算法枚举、字符串标识和工厂。
- 证书、公私钥、签名、吊销和证书链数据结构。
- 私钥包装与基础解密工具。

本项目不提供：

- 自签名证书生成器。
- 自动证书签发或 CA 工作流。
- 隐式信任根管理。
- 自动证书链验证或业务授权策略。
- 生产级密钥托管服务。
