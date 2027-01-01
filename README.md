# AES-256 CTR、ECB、CBC、CFB 与 OFB 教学

## Secret-key and public-key cryptography

The main difference is **which keys are used and who may know them**.

|                 | Secret-key cryptography (symmetric)       | Public-key cryptography (asymmetric)                                  |
|-----------------|-------------------------------------------|-----------------------------------------------------------------------|
| Keys            | A shared secret key                       | A mathematically related public/private key pair                      |
| Who knows them? | Communicating parties know the secret key | Anyone may know the public key; only its owner knows the private key  |
| Examples        | AES, ChaCha20                             | RSA, elliptic-curve schemes                                           |
| Typical uses    | Encrypting data, message authentication   | Establishing shared keys, digital signatures, some encryption schemes |
| Performance     | Generally fast                            | Generally more computationally expensive                              |

### Secret-key encryption

Alice and Bob share a secret key `K`:

```text
Alice: plaintext  -- Encrypt with K --> ciphertext
Bob:   ciphertext -- Decrypt with K --> plaintext
```

AES works this way. Although encryption and decryption apply different
operations, they use the **same secret key**.

The challenge is establishing that shared secret securely before communicating.

### Public-key encryption

Bob generates two keys:

- **Public key:** he distributes it.
- **Private key:** he keeps it secret.

Alice can encrypt a message using Bob's public key. Bob decrypts it using his
private key:

```text
Alice: plaintext  -- Encrypt with Bob's public key --> ciphertext
Bob:   ciphertext -- Decrypt with Bob's private key --> plaintext
```

Knowing the public key should not make recovering the private key
computationally feasible.

Alice must still establish that the public key **really belongs to Bob**.
Otherwise, an attacker could substitute their own public key.

### Other public-key operations

Not every public-key algorithm provides encryption:

- **Key agreement:** Alice and Bob establish a shared secret over a public
  channel—for example, using Diffie–Hellman.
- **Digital signatures:** Bob signs using his private key; others verify using
  his public key. A signature is not generally "encryption with the private key."

### Using both together

Practical systems commonly use public-key cryptography to establish and
authenticate shared keys, then symmetric cryptography to protect the actual
data:

```text
Public-key cryptography --> establish shared secret
                                  |
                                  v
                         derive symmetric keys
                                  |
                                  v
                     encrypt data using AES-GCM
                     or ChaCha20-Poly1305
```

This combines public-key cryptography's key-establishment capabilities with
symmetric cryptography's efficiency.

## HMAC construction (RFC 2104)

[`hmac_demo.py`](hmac_demo.py) contains the complete HMAC construction, console
demo, and verification functions in one file. It follows the structure of the
[Wikipedia pseudocode](https://en.wikipedia.org/wiki/HMAC#Implementation), with
[RFC 2104 section 2 and its appendix](https://www.rfc-editor.org/rfc/rfc2104.html)
taking precedence. It uses ordinary bytes, bytearrays, integers, and simple
containers; no third-party dependencies or performance optimizations.

### Construction and function names

`hmac(key, message, algorithm="sha256", verbose=False)` returns raw tag bytes;
`hmac_hex(...)` returns hexadecimal text. Text inputs use UTF-8. `to_bytes`
normalizes inputs without changing caller-owned bytearrays, and `xor_bytes`
performs equal-length bytewise XOR.

1. `compute_block_sized_key` hashes the key only when it exceeds the hash block
   size B, then appends zero bytes to reach B. A key of exactly B bytes is not
   hashed. This normalization is separate from the hash's own message padding.
2. Create `ipad` as B copies of `0x36`, and `opad` as B copies of `0x5c`.
3. Form `i_key_pad = block_sized_key XOR ipad` and
   `o_key_pad = block_sized_key XOR opad`.
4. Compute `inner_hash = H(i_key_pad || message)`.
5. Return `H(o_key_pad || inner_hash)`. Concatenation uses raw bytes, never hex
   strings. Each H call starts with the underlying hash's normal initial state.

The CLI prints the original and normalized key, pads, inner/outer inputs,
intermediate digest, and final tag. It verifies the result using Python's
standard-library `hmac`. `reference_hmac` is only an independent oracle: the
construction itself never uses `hmac` or `hashlib`.

### Local hash implementations

| `--algo`   | Local implementation | B: block bytes | L: tag bytes |
|------------|----------------------|---------------:|-------------:|
| `md5`      | `md5_demo.md5`       |             64 |           16 |
| `sha1`     | `sha1_demo.sha1`     |             64 |           20 |
| `sha224`   | `sha256_demo.sha224` |             64 |           28 |
| `sha256`   | `sha256_demo.sha256` |             64 |           32 |
| `sha384`   | `sha512_demo.sha384` |            128 |           48 |
| `sha512`   | `sha512_demo.sha512` |            128 |           64 |
| `sha3_224` | `sha3_demo.sha3_224` |            144 |           28 |
| `sha3_256` | `sha3_demo.sha3_256` |            136 |           32 |
| `sha3_384` | `sha3_demo.sha3_384` |            104 |           48 |
| `sha3_512` | `sha3_demo.sha3_512` |             72 |           64 |

For SHA-3, B is the sponge rate in bytes, not its 200-byte internal state or
digest length. RFC 2104 predates SHA-3; the same HMAC construction uses these
rate-based block sizes.

```sh
# Default SHA-256 demonstration with intermediate values
python hmac_demo.py
python hmac_demo.py --algo sha3_256 --key "example-key" --text "Hello!"

# Show only final tags and verification for every supported hash
python hmac_demo.py --algo all --quiet

# All verification lives in the same file; checks also remain active under -O
python hmac_demo.py --self-test
```

```python
from hmac_demo import hmac, hmac_hex

tag = hmac(b"key", b"message", "sha256")
print(hmac_hex(b"key", b"message", "sha3_512", verbose=True))
```

Verification includes all four literal Wikipedia example tags and all three
RFC 2104 appendix vectors, plus 360 independent library comparisons across the
ten algorithms. Boundary cases cover empty inputs, keys/messages just below,
at, and above B, and multiple blocks. Additional checks cover long-key
normalization, UTF-8, bytearrays, unchanged inputs, verbose output, and invalid
inputs. Explicit exceptions keep the checks active with Python's `-O` option.

This is a one-shot teaching implementation with full-length tags. The trace
exposes secret key material. MD5 and SHA-1 are included for historical learning;
the default is SHA-256. HMAC authenticates a message but does not encrypt it.

## RSA demo

```sh
python -m pip install -r requirements.txt
python rsa_demo.py
python rsa_demo.py --text "Hello, RSA!"
```

`rsa_demo.py` generates a fresh RSA-2048 key pair, encrypts a UTF-8 message with the public key using OAEP/SHA-256, and
decrypts it with the private key. It prints the ciphertext as Base64 and checks the round trip. Keys exist only in
memory and are not saved. The message limit is 190 UTF-8 bytes for these parameters; larger data needs hybrid encryption
rather than direct RSA encryption.

## ChaCha20 demo

```sh
python -m pip install -r requirements.txt
python chacha20_demo.py
```

Edit the multiline `text` in `chacha20_demo.py`. The demo generates a fresh
32-byte key and 8-byte nonce, prints the keystream and ciphertext, and decrypts
the text. It demonstrates `ciphertext = plaintext XOR keystream`, without padding.
It uses the library's original ChaCha20 layout (64-bit counter and 64-bit nonce),
not the IETF layout (32-bit counter and 96-bit nonce).
Never reuse a key/nonce pair for different messages. Keys and keystreams are
printed only for teaching. Raw ChaCha20 does not authenticate messages;
applications should use ChaCha20-Poly1305 for tamper detection.

Reference: [cryptography ChaCha20 documentation](https://cryptography.io/en/latest/hazmat/primitives/symmetric-encryption/#cryptography.hazmat.primitives.ciphers.algorithms.ChaCha20).

## OFB 演示

`ofb_demo.py` 使用 AES-256 OFB，共用现有依赖：

```sh
python -m pip install -r requirements.txt
python ofb_demo.py
python ofb_demo.py --text "我正在学习 OFB 模式"
python ofb_demo.py --self-test
```

脚本逐段展示反馈值、AES 密钥流、输入输出和首字节异或。令 `S_0 = IV`，密钥流为 `S_i = AES_K(S_(i-1))`。加密为
`C_i = P_i XOR S_i`，解密为 `P_i = C_i XOR S_i`，两个方向都使用 AES 加密运算。OFB 反馈完整 AES 输出；CFB 反馈密文；CTR 更新计数器。

最后不足 16 字节时仅使用所需长度的密钥流，不填充；空输入得到空密文。密文长度等于明文字节数，不含 IV。教学函数一次处理完整消息，每次调用从
IV 重新开始，不支持通过重复调用续传同一消息。

同一密钥下 IV 绝不能重复，否则会重复密钥流。本例每次生成新密钥和随机的 16 字节 IV。IV 可公开，解密使用原密钥和 IV。OFB
不提供完整性保护，密文某位翻转会使对应明文位翻转；仅供教学。

自检包含 NIST SP 800-38A F.4.5 四块向量、库加解密对照、空输入、短段、整段、中文、位翻转和非法长度。

## CFB 演示

`cfb_demo.py` 使用 AES-256 CFB-128，共用现有依赖：

```sh
python -m pip install -r requirements.txt
python cfb_demo.py
python cfb_demo.py --text "我正在学习 CFB 模式"
python cfb_demo.py --self-test
```

脚本逐段显示反馈值、AES 产生的密钥流、输入输出及首字节异或。CFB-128 的反馈段长为 128 位（16 字节），不同于每次反馈 1 字节的
CFB-8；这里 256 指密钥位数。

令 `C_0 = IV`，密钥流为 `S_i = AES_K(C_(i-1))`。加密为 `C_i = P_i XOR S_i`，解密为 `P_i = C_i XOR S_i`。两个方向都使用 AES
加密运算，都反馈密文：加密取输出密文，解密取输入密文。与 CBC 直接处理异或后的明文不同，CFB 用 AES 加密反馈值来生成密钥流。

最后不足 16 字节时，仅取相同长度的密钥流，无需 PKCS#7 填充；空输入得到空密文。密文长度等于明文字节数，不包含
IV。本教学函数一次处理完整消息，每次调用重新从 IV 开始，不支持通过重复调用续传同一消息。

每次加密应使用新的不可预测的 16 字节 IV，解密使用原 IV。IV 可公开，密钥必须保密。CFB 本身不提供完整性保护，脚本仅供教学。

自检覆盖 NIST SP 800-38A F.3.17 的 AES-256 CFB-128 四段向量、库加解密对照、空输入、短段、整段、中文和非法长度。

## CBC 演示

`cbc_demo.py` 是独立的 AES-256 CBC 教学脚本，共用现有依赖：

```sh
python -m pip install -r requirements.txt
python cbc_demo.py
python cbc_demo.py --text "我正在学习 CBC 模式"
python cbc_demo.py --self-test
```

脚本展示 PKCS#7 填充、每块与 IV/前一密文块的异或、AES 加解密中间值及去填充，并用库自带 CBC 核对结果。最后保持密钥和明文相同，更换
IV，观察第一密文块的变化。

令 `C_0 = IV`，加密为 `C_i = AES_K(P_i XOR C_(i-1))`，解密为 `P_i = AES_K^(-1)(C_i) XOR C_(i-1)`。这里 P 表示填充后的明文块。CBC
的 IV 为 16 字节，每次加密应生成新的不可预测 IV；IV 可公开，解密时必须使用原 IV。密文长度统计不包含 IV。

CBC 本身不提供完整性保护，填充校验也不能替代认证。脚本仅供教学。自检覆盖 NIST SP 800-38A F.2.5
四块向量、库结果对照、空输入、短块、整块、中文和非法输入。

## ECB 演示

新增 `ecb_demo.py`，与 CTR 脚本共用依赖：

```sh
python -m pip install -r requirements.txt
python ecb_demo.py
python ecb_demo.py --text "我正在学习 ECB 模式"
python ecb_demo.py --text "0123456789ABCDEF"
python ecb_demo.py --self-test
```

脚本逐块显示加解密输入和输出，并解释 PKCS#7 填充：缺 n 字节就补 n 个值为 n 的字节；已对齐或空明文补 16 个 `0x10`
。最后演示相同明文块产生相同密文块。ECB 直接加密明文块，解密使用 AES 逆运算；CTR 加解密都使用 AES 加密运算生成密钥流。

ECB 不使用 IV 或计数器，会暴露重复模式，也不提供完整性保护。填充校验不能替代认证。此脚本仅用于教学。

自检包含 NIST SP 800-38A F.1.5 的 AES-256 ECB 四块向量（无填充），以及 PKCS#7 边界、中文、重复块和非法输入。

## CTR 演示

使用 Python 3.8 或更新版本，在项目目录运行：

```sh
python -m pip install -r requirements.txt
python ctr_demo.py
python ctr_demo.py --text "我正在学习 CTR 模式"
python ctr_demo.py --self-test
```

PyCharm 用户应使用项目所选解释器安装依赖，然后运行 main.py。

脚本逐块显示计数器、密钥流、输入和输出，以及首字节的二进制异或。中文先编码为 UTF-8；按字节分组，可能跨越汉字边界。

AES-256 的密钥为 32 字节，但 AES 分组始终为 16 字节。CTR 加解密都计算 `AES_K(counter)`
，再与输入异或。最后一个短块仅使用所需的密钥流，不需要填充，密文和明文字节数相等。

本例使用完整 128 位大端计数器；有些协议约定使用 nonce 与较短计数器拼接。cryptography 的 CTR 接口把完整初始计数器参数称作
nonce。代码中的 ECB 仅用来展示单块 AES 运算，结果会与库自带 CTR 对照。

同一密钥下，计数器块不能重复或重叠，否则会重复密钥流。CTR 本身不验证完整性。本脚本打印密钥以便学习，不应作为生产加密工具。

自检包含 NIST 四块已知答案，以及空输入、短块、整块、进位和溢出边界。

参考：[cryptography 官方文档](https://cryptography.io/en/latest/hazmat/primitives/symmetric-encryption/)、[NIST SP 800-38A F.5.5](https://nvlpubs.nist.gov/nistpubs/Legacy/SP/nistspecialpublication800-38a.pdf)。

## Argon2 演示与测试向量验证

`argon2_demo.py` 与 `verify_argon2.py` 实现了 RFC 9106 定义的 Argon2 内存硬哈希算法（版本 1.3，`0x13`），包含全部三种变体：

- **Argon2d**（Type 0）：数据依赖寻址，适合抗 GPU 挖矿与不需要防御侧信道计时的场景。
- **Argon2i**（Type 1）：数据无关寻址，适合密码哈希与基于密码的密钥派生（防御基于缓存/计时的侧信道攻击）。
- **Argon2id**（Type 2）：混合模式（第 0 轮前半段采用 Argon2i，其余采用 Argon2d），RFC 9106 首选推荐方案。

仅使用 Python 标准库（`hashlib.blake2b` 与 `math`），无第三方依赖。

```sh
python argon2_demo.py
python verify_argon2.py
```

支持输出预哈希摘要 $H_0$、每轮结束时首尾内存块、最终异或块 $C$ 与输出标签（Tag），严格通过 RFC 9106 第 5 节全部测试向量。代码及
API 统一遵循标准 Python 蛇形命名（`password`、`salt`、`parallelism`、`tag_length`、`memory_size_kb`、`iterations`、`version`、
`key`、`associated_data`、`hash_type`）。

## MD5 演示与测试向量验证

`md5_demo.py` 与 `verify_md5.py` 实现了 RFC 1321 与 Wikipedia 算法伪代码定义的 MD5 消息摘要算法（128 位）：

- **设计目标**：代码直观清晰，仅使用 Python 原生数据类型（整数、字节串、字节数组），不依赖任何第三方库；
- **分步封装**：清晰封装了填充处理（`pad_message`）、非线性辅助函数（`f_func`、`g_func`、`h_func`、`i_func`）、512 位分组压缩处理（
  `process_block`）及摘要生成（`md5`、`md5_hex`）；
- **过程可视化**：支持在终端打印原始消息长度、填充细节、每组 16 个 32 位小端字 $M[0..15]$、每轮（Round 1..4）寄存器中间状态及最终累加器值；
- **规范与测试**：统一遵循 Python 蛇形命名规范，严格通过 RFC 1321 第 A.5 节官方全部 7 个测试向量、Wikipedia 测试向量及各种边界长度测试。

```sh
python md5_demo.py
python md5_demo.py --text "The quick brown fox jumps over the lazy dog"
python verify_md5.py
```

### 深度剖析：为什么 MD5 采用小端序（Little-Endian）而 SHA-1 采用大端序（Big-Endian）？

在对比 RFC 1321（MD5）第 3.2 节与 RFC 3174（SHA-1）第 4 节时，会发现两者在填充消息长度（Bit Length）时采用了相反的端序： **MD5
将长度作为 64 位小端序整数追加，而 SHA-1 则作为 64 位大端序整数追加**。这一差异源自设计者背景、目标架构优化及行业标准的历史分化：

| 维度               | MD5（1991 年，Ronald Rivest 设计）                       | SHA-1（1993/1995 年，NSA 设计 / NIST 发布）                  |
|:-------------------|:---------------------------------------------------------|:-------------------------------------------------------------|
| **设计主体**       | 麻省理工学院学者、RSA 创始人 Ronald Rivest               | 美国国家安全局（NSA）设计，NIST 发布为联邦标准（FIPS）       |
| **核心优化目标**   | **32 位 x86 个人电脑（PC）软件吞吐速度最大化**           | **标准规范的数学直观性、网络字节序统一性与 FIPS 标准一致性** |
| **当时硬件背景**   | Intel 80386 / 80486 架构（原生 **Little-Endian**）       | 政府与科研大型机/工作站（IBM, Sun SPARC 等 **Big-Endian**）  |
| **全算法端序策略** | **全流程 Little-Endian**（字解析、长度填充、摘要序列化） | **全流程 Big-Endian**（字解析、长度填充、摘要序列化）        |

#### 1. MD5 的选择：追求在 Intel x86 上的极致软件性能

1990 年代初，以 Intel 80386/80486 为代表的 32 位 PC 正席卷市场，该架构为原生小端序。在早期的 80386 处理器上，尚未提供专门的单周期字节反转指令（
`BSWAP` 于 80486 才加入）。如果算法在内存中规定为小端序，C 语言中只需一条简单的指针转换：

```c
/* x86 平台直接读取 32 位字，零额外转换指令 */
uint32_t *M = (uint32_t *)block_buffer;
```

Rivest 在 RFC 1320（MD4）与 RFC 1321（MD5）第 1 节中明确写道： *"The algorithm is designed to be quite fast on 32-bit
machines..."*。为了在 PC 软件层面上消除所有字节反转开销，Rivest 决定全流程统一使用小端序。

#### 2. SHA-1 的选择：网络字节序、数学自然顺序与政府标准体系

SHA-1 由 NSA 设计并由 NIST 作为联邦标准（FIPS PUB 180-1）发布。其选择大端序的原因包括：

* **网络字节序（Network Byte Order）标准**：IETF 基础通信协议（RFC 791 IPv4、RFC 793 TCP 等）均规定大端序为标准网络字节序，国家级密码标准自然优先向网络协议看齐；
* **数学书写的自然性（MSB First）**：人类习惯高位在左、低位在右。例如 40 比特的长度，在 SHA-1 的内存十六进制转储中表现为
  `00 00 00 00 00 00 00 28`，直观易读；而在 MD5 中则为 `28 00 00 00 00 00 00 00`；
* **与 DSA（FIPS 186）等大数算法体系对齐**：NIST 推出 SHA 主要是为了搭配数字签名算法 DSA。大数算术（如 512~1024 位大素数运算）以及
  ASN.1 / DER 等公钥编码标准历来均采用大端序。

#### 3. 端序差异贯穿全算法，而非仅限于填充长度

这两个算法在各个数据交互阶段上的端序均严格自洽且完全相反：

1. **消息块解析为 32 位字**：
    * 输入字符串 `"abcd"`（字节 `0x61, 0x62, 0x63, 0x64`）：
        * MD5（小端序）：$M[0] = \text{0x64636261}$（第 1 字节 `0x61` 在最低有效字节）；
        * SHA-1（大端序）：$W[0] = \text{0x61626364}$（第 1 字节 `0x61` 在最高有效字节）。
2. **填充时的长度字段**：
    * MD5：追加 `bit_length.to_bytes(8, 'little')`；
    * SHA-1：追加 `bit_length.to_bytes(8, 'big')`。
3. **输出摘要（Digest）串联序列化**：
    *
   MD5：$\text{Digest} = \text{LE32} (A) \parallel \text{LE32} (B) \parallel \text{LE32} (C) \parallel \text{LE32} (D)$；
    *
   SHA-1：$\text{Digest} = \text{BE32} (H_0) \parallel \text{BE32} (H_1) \parallel \text{BE32} (H_2) \parallel \text{BE32} (H_3) \parallel \text{BE32} (H_4)$。

#### 4. 后续密码学演进的历史反转

* **SHA-2 家族**（SHA-256、SHA-512）：沿袭 NIST 传统，依然保持大端序；
* **现代密码学算法**（ChaCha20、Poly1305、BLAKE2、BLAKE3）：随着 x86-64、ARM64（默认小端）与 RISC-V 全面统治计算硬件，现代密码学家为了榨干现代
  CPU 向量指令集吞吐， **重新全面回归了小端序**；
* **SHA-3（Keccak）**：NIST 发布的下一代标准 SHA-3（FIPS 202）中，其内部状态阵列转换也正式采纳了 **小端序（Little-Endian）**。

### 架构与算法对称性：为什么 SHA-1 的伪代码实现比 MD5 更简洁？

单从规范与伪代码实现的视角对比， **SHA-1 展现出了比 MD5 高得多的数学对称性、规整性与结构美感**。MD5 的核心循环中充斥着经验性的杂乱参数（64
个不同常数、64 项移位表、复杂的模运算置换），而 SHA-1 则极其正交平滑：

#### 1. 核心循环伪代码直观对照

```python
# -------------------------------------------------------------
# SHA-1 核心循环（80 步，极度规整，无查表，顺序读取）
# -------------------------------------------------------------
# 消息扩展：一次性线性生成 80 个字
for i in range(16, 80):
    W[i] = left_rotate(W[i - 3] ^ W[i - 8] ^ W[i - 14] ^ W[i - 16], 1)

# 主循环：每步结构完全一致
for i in range(80):
    temp = (left_rotate(A, 5) + f(B, C, D) + E + W[i] + K) & 0xFFFFFFFF
    E = D
    D = C
    C = left_rotate(B, 30)
    B = A
    A = temp
```

```python
# -------------------------------------------------------------
# MD5 核心循环（64 步，参数异构，依赖两张 64 项大表与模运算）
# -------------------------------------------------------------
for i in range(64):
    if 0 <= i <= 15:
        f = (B & C) | (~B & D);
        g = i
    elif 16 <= i <= 31:
        f = (D & B) | (~D & C);
        g = (5 * i + 1) % 16
    elif 32 <= i <= 47:
        f = B ^ C ^ D;
        g = (3 * i + 5) % 16
    else:
        f = C ^ (B | ~D);
        g = (7 * i) % 16

    temp = (A + f + K[i] + M[g]) & 0xFFFFFFFF  # K[i] 依赖 64 个不同常数
    new_b = (B + left_rotate(temp, s[i])) & 0xFFFFFFFF  # s[i] 依赖 64 项移位表
    A = D
    D = C
    C = B
    B = new_b
```

#### 2. 四大结构维度的降维打击

| 比较维度              | MD5（Ronald Rivest 设计）                                                                                                        | SHA-1（NSA 设计）                                                                                                                        | 为什么 SHA-1 更简洁？                                  |
|:----------------------|:---------------------------------------------------------------------------------------------------------------------------------|:-----------------------------------------------------------------------------------------------------------------------------------------|:-------------------------------------------------------|
| **1. 加法常数**       | **64 个各不相同的 32 位常数**<br>（由正弦函数 $2^{32} \cdot \|\sin(i+1)\|$ 生成）                                                | **全程仅 4 个常数**<br>（每 20 步共享一个，分别来自 $\sqrt{2}, \sqrt{3}, \sqrt{5}, \sqrt{10}$）                                          | SHA-1 不需要存储或计算庞大的 64 字常数表。             |
| **2. 循环移位位数**   | **由 16 个不同数字组成的 64 项数组**<br>（7, 12, 17, 22, 5, 9, 14, 20...）                                                       | **全程固定仅 2 个常量**<br>（永远是固定的 `A <<< 5` 与 `B <<< 30`）                                                                      | SHA-1 完全**不需要**移位查找表，每一步移位量完全恒定。 |
| **3. 消息字寻址**     | **复杂的模同余跳跃置换**<br>第 1 轮：$i$<br>第 2 轮：$(5i+1) \bmod 16$<br>第 3 轮：$(3i+5) \bmod 16$<br>第 4 轮：$(7i) \bmod 16$ | **线性递增读取**<br>第 $i$ 步直接顺序读取 $W[i]$，无分支、无模运算                                                                       | SHA-1 将消息字映射完全平铺为顺序流水线访问。           |
| **4. 状态寄存器更新** | **非对称轮换**<br>对 `temp` 移位后累加到 $B$，再进行非对称置换                                                                   | **经典的五级移位寄存器管道（Feistel 风格）**<br>$E \leftarrow D \leftarrow C \leftarrow (B \lll 30) \leftarrow A \leftarrow \text{temp}$ | SHA-1 每一轮状态像规整的移位寄存器流水线单向流动。     |

#### 3. 为什么 NSA 能把 SHA-1 设计得如此规整？

从密码工程学角度看，这是 NSA（美国国家安全局）对 Rivest 的 MD4/MD5 架构做的一次 **工程降维解耦**：

1. **“消息扩展（Message Schedule）”解耦了混乱度**：
    * MD5 没有消息扩展，全流程只能反复复用原本的 16 个输入字。为了防止相邻轮次和步骤使用相同的字而削弱抗差分能力，Rivest
      不得不在主循环内使用复杂的模同余公式（如 $(5i+1) \bmod 16$）强行打乱访问次序；
    * NSA 引入了线性反馈移位寄存器（LFSR）式的扩展机制：先在输入级将 16 个字扩展到 80
      个字（$W_i = (W_{i-3} \oplus W_{i-8} \oplus W_{i-14} \oplus W_{i-16}) \lll 1$）。
      **这一步在预处理阶段提前吸收了“雪崩效应”和“字间混淆”的开销**，使得后续的主压缩循环可以写得极其规整和平滑。
2. **硬件实现（ASIC / FPGA）极其友好**：
    * MD5 在硬件上充斥着随周期不断切换的多路选择器（Mux）和 64 项常数 ROM；
    * SHA-1 的核心算子在 80 个时钟周期内结构高度同构，流水线连线固定（Hardwired），硬件面积更小，时钟频率更容易提高。
      这一“在消息扩展层做混淆、保持压缩内核极简规整”的架构，也直接奠定了后来的 **SHA-2（SHA-256 / SHA-512）** 标准范式。

## SHA-1 演示与测试向量验证

`sha1_demo.py` 与 `verify_sha1.py` 实现了 RFC 3174 与 FIPS PUB 180-1 定义的 SHA-1 安全哈希算法（160 位）：

- **设计目标**：纯 Python 标准库实现，不依赖任何第三方库；遵循蛇形命名（`snake_case`）；
- **模块化步骤**：封装大端序填充（`pad_message`）、消息扩展（`expand_message_schedule`：16 个 32 位大端字扩展至 80 个字）、非线性轮函数（
  `f_func`）、轮常数（`get_k`）、512 位分组压缩处理（`process_block`）及摘要序列化（`sha1`、`sha1_hex`）；
- **过程追踪与对比注释**：支持控制台详细打印填充、消息扩展、每 20 步中间寄存器 $(A, B, C, D, E)$ 状态演进；代码中包含大量针对其前身
  MD5 的机制对比注释（端序、扩展、移位与常数差异）；
- **严格测试覆盖**：通过 RFC 3174 第 7.3 节官方全部测试向量（包含 100 万个 `'a'` 的性能测试）、Wikipedia 测试向量及多字节
  UTF-8 边界测试。

```sh
python sha1_demo.py
python sha1_demo.py --text "The quick brown fox jumps over the lazy dog"
python verify_sha1.py
```

## SHA-2 家族（SHA-224, SHA-256, SHA-384, SHA-512）实现与对比

项目中提供了符合 FIPS PUB 180-4 与 RFC 6234 规范的 SHA-2 密码哈希算法纯 Python 教学参考实现，分为两个核心实现文件与一个综合验证套件：

- [`sha256_demo.py`](file://./sha256_demo.py)：实现 32 位字长核心引擎，承载 **SHA-256** 与 **SHA-224**；
- [`sha512_demo.py`](file://./sha512_demo.py)：实现 64 位字长核心引擎，承载 **SHA-512** 与 **SHA-384**；
- [`verify_sha2.py`](file://./verify_sha2.py)：独立的跨算法综合测试套件。

### 1. 算法架构与跨代/跨族横向对比

#### 对比一：SHA-256 vs SHA-1（算法演进与安全性跃升）

1. **内部状态位宽**：
    - SHA-1：160 位内部状态（5 个 32 位寄存器 $A, B, C, D, E$）；
    - SHA-256：256 位内部状态（8 个 32 位寄存器 $A, B, C, D, E, F, G, H$）。
2. **消息扩展（Message Schedule）抗差分强化**：
    - SHA-1：使用极度脆弱的线性递归方程（仅异或和 1 位循环左移）：
      $$W_t = (W_{t-3} \oplus W_{t-8} \oplus W_{t-14} \oplus W_{t-16}) \lll 1$$
    - SHA-256：引入两个非线性小 $\sigma$ 函数，混合了循环右移与逻辑右移，并通过模 $2^{32}$ 加法打破仿射性：
      $$W_t = (\sigma_1 (W_{t-2}) + W_{t-7} + \sigma_0 (W_{t-15}) + W_{t-16}) \bmod 2^{32}$$
      其中逻辑右移（`SHR`）的引入破坏了纯循环移位的旋转对称性，大幅增强对差分密码分析的抵御能力。
3. **轮函数状态扩散速度**：
    - SHA-1：每步仅计算 1 个中间变量 $temp$，仅更新 1 个工作寄存器（$A \leftarrow temp$，其余平移）；
    - SHA-256：每步同时计算 2 个中间变量 $T_1$ 和 $T_2$，同时更新 2 个工作寄存器：
      $$e \leftarrow (d + T_1) \bmod 2^{32}, \quad a \leftarrow (T_1 + T_2) \bmod 2^{32}$$
      扩散速度提升一倍，有效阻断局部差分特征的构造。
4. **轮常数分布**：
    - SHA-1：全程仅 4 个常数（每 20 步共享一个）；
    - SHA-256：每一步均拥有独立的 32 位常数（共 64 个，源自前 64 个素数的三次方根小数部分）。
5. **碰撞阻力**：
    - SHA-1：已于 2017 年被实证碰撞（SHAttered），理论复杂度仅约 $2^{63}$；
    - SHA-256：提供 128 位抗碰撞强度与 256 位抗原像强度，是全球密码基础设施基石。

#### 对比二：SHA-224 vs SHA-256（32 位族截断与长度扩展抵御）

1. **压缩引擎复用**：SHA-224 与 SHA-256 的 512 位分组压缩循环、64 步迭代逻辑、填充对齐逻辑（对齐至 56 模 64 字节并追加 64
   位大端长度）和 64 个轮常数 $K$ **100% 完全相同**。
2. **初始状态差异**：SHA-224 使用了与 SHA-256 独立的初始向量 $H^{ (0)}$（取自第 9 至第 16 个素数平方根的小数部分第 33 至
   64 位），确保同一输入在两算法下哈希值完全无关。
3. **输出截断**：SHA-256 输出全部 8 个 32 位字（32 字节 / 256 位）；SHA-224 舍弃末尾的 $H_7$，只输出前 7 个 32 位字（28 字节 /
   224 位）。
4. **天然免疫长度扩展攻击（Length Extension Attack）**：
   因为 SHA-224 丢弃了 32 位内部状态，攻击者仅凭输出摘要无法逆向还原完整的 256 位寄存器状态，因此在无需使用 HMAC 的场景下，直接作为
   MAC 时亦对标准长度扩展攻击天然免疫。

#### 对比三：SHA-512 vs SHA-256（64 位架构飞跃与吞吐优势）

1. **字长与算术**：SHA-256 基于 32 位模 $2^{32}$ 运算；SHA-512 基于 64 位模 $2^{64}$ 运算。
2. **分组规模**：SHA-256 分组为 512 位（64 字节，16 个 32 位字）；SHA-512 分组为 1024 位（128 字节，16 个 64 位字）。
3. **轮数与常数表**：SHA-256 迭代 64 轮（64 个 32 位常数）；SHA-512 迭代 80 轮（80 个 64 位常数，取自前 80 个素数的三次方根）。
4. **填充长度字段**：SHA-256 追加 64 位（8 字节）大端长度；SHA-512 追加 128 位（16
   字节）大端长度，理论支持最大输入可达 $2^{128}-1$ 位。
5. **计算效率反超**：
   在现代 64 位 CPU 硬件上，处理 128 字节消息时，SHA-512 仅需 80 轮（平均每字节只需 $80 / 128 = 0.625$ 轮运算），而 SHA-256
   处理 128 字节需要 2 个分组共 128 轮（平均每字节 $64 / 64 = 1.0$ 轮运算）。因此在 64 位硬件上处理大文件时， **SHA-512
   的实际运算速度通常比 SHA-256 更快**。

#### 对比四：SHA-384 vs SHA-512（64 位族截断与长度扩展抵御）

1. **压缩引擎复用**：SHA-384 与 SHA-512 的 1024 位分组压缩函数、80 步迭代结构、80 个 64 位轮常数 $K$ **100% 完全相同**。
2. **初始状态差异**：SHA-384 使用独立的初始状态向量 $H^{ (0)}$（取自第 9 至第 16 个素数平方根的前 64 位小数部分）。
3. **输出截断**：SHA-512 输出全部 8 个 64 位字（64 字节 / 512 位）；SHA-384 舍弃末尾的 $H_6$ 和 $H_7$，只输出前 6 个 64 位字（48
   字节 / 384 位）。
4. **抵御长度扩展攻击**：SHA-384 丢弃了多达 128 位内部状态，同样天然免疫标准长度扩展攻击。

### 2. 核心函数命名与密码学意图：BSIG0, BSIG1, SSIG0, SSIG1 的由来

在阅读 RFC 6234 或 C 源码时，经常会看到 `BSIG0`、`BSIG1`、`SSIG0`、`SSIG1` 这组函数名。它们的命名渊源与设计意图如下：

#### ① 命名溯源（ASCII 音译）

* **NIST 官方数学符号**：在 FIPS PUB 180-4 规范中，NIST 采用希腊字母表示两类非线性扩散函数：
    * 大写 Sigma：$\Sigma_0 (x)$ 与 $\Sigma_1 (x)$；
    * 小写 sigma：$\sigma_0 (x)$ 与 $\sigma_1 (x)$。
* **RFC / 源码助记缩写**：因 IETF RFC 文档和 C 语言早期受限于 7-bit ASCII 字符集，无法直接渲染希腊字母，作者（Eastlake &
  Hansen）采用了直观的音译缩写：
    * **`BSIG`** = **B**ig **Sig**ma（对应大写 $\Sigma$）；
    * **`SSIG`** = **S**mall **Sig**ma（对应小写 $\sigma$）；
    * `0` 和 `1` 分别表示该类别下的第 0 号与第 1 号函数。

| RFC / C 源码标识 | NIST FIPS 符号 | 英文全称                  | 应用阶段                                    | 运算构成                                                |
|:-----------------|:---------------|:--------------------------|:--------------------------------------------|:--------------------------------------------------------|
| **`BSIG0`**      | $\Sigma_0$     | **B**ig **Sig**ma **0**   | **主压缩循环**（作用于工作寄存器 $a$）      | 全循环移位（3 项 $\text{ROTR}$ 异或）                   |
| **`BSIG1`**      | $\Sigma_1$     | **B**ig **Sig**ma **1**   | **主压缩循环**（作用于工作寄存器 $e$）      | 全循环移位（3 项 $\text{ROTR}$ 异或）                   |
| **`SSIG0`**      | $\sigma_0$     | **S**mall **Sig**ma **0** | **消息扩展调度**（作用于历史字 $W_{t-15}$） | 混合移位（2 项 $\text{ROTR}$ + 1 项 $\text{SHR}$ 异或） |
| **`SSIG1`**      | $\sigma_1$     | **S**mall **Sig**ma **1** | **消息扩展调度**（作用于历史字 $W_{t-2}$）  | 混合移位（2 项 $\text{ROTR}$ + 1 项 $\text{SHR}$ 异或） |

#### ② 密码学设计意图对比

1. **BSIG（大 $\Sigma$）：状态高阶无损扩散**
    - 用于主压缩函数每一步计算：$T_1$ 结合 $\text{BSIG1} (e)$，而 $T_2$ 结合 $\text{BSIG0} (a)$；
    - 运算 **全部由循环右移（$\text{ROTR}$）组成**，属于双射可逆变换，不会丢失任何比特熵，确保内部状态在轮与轮之间获得最大化的雪崩扩散。
2. **SSIG（小 $\sigma$）：打破旋转对称性以抵御差分分析**
    - 用于将 16 个输入字扩展为 64 字（SHA-256）或 80 字（SHA-512）：
      $$W_t = (\text{SSIG1} (W_{t-2}) + W_{t-7} + \text{SSIG0} (W_{t-15}) + W_{t-16}) \bmod 2^w$$
    - 注意最后一项是 **逻辑右移（$\text{SHR}$）**，而不是循环移位；
    - 逻辑右移会在高位直接补 0，彻底破坏了纯循环移位的 **旋转对称性（Rotational Symmetry）**
      与仿射不变性，使得攻击者无法构造沿消息扩展链无阻力传递的高概率差分特征。

#### ③ 数学公式对照表

| 族系                               | $\text{BSIG0}(x)$                                   | $\text{BSIG1}(x)$                                   | $\text{SSIG0}(x)$                                | $\text{SSIG1}(x)$                                  |
|:-----------------------------------|:----------------------------------------------------|:----------------------------------------------------|:-------------------------------------------------|:---------------------------------------------------|
| **32 位族**<br>(SHA-224 / SHA-256) | $(x \ggg 2) \oplus (x \ggg 13) \oplus (x \ggg 22)$  | $(x \ggg 6) \oplus (x \ggg 11) \oplus (x \ggg 25)$  | $(x \ggg 7) \oplus (x \ggg 18) \oplus (x \gg 3)$ | $(x \ggg 17) \oplus (x \ggg 19) \oplus (x \gg 10)$ |
| **64 位族**<br>(SHA-384 / SHA-512) | $(x \ggg 28) \oplus (x \ggg 34) \oplus (x \ggg 39)$ | $(x \ggg 14) \oplus (x \ggg 18) \oplus (x \ggg 41)$ | $(x \ggg 1) \oplus (x \ggg 8) \oplus (x \gg 7)$  | $(x \ggg 19) \oplus (x \ggg 61) \oplus (x \gg 6)$  |

### 3. 运行与验证指令

```sh
# 运行 32 位族（SHA-256 & SHA-224）演示
python sha256_demo.py
python sha256_demo.py --text "The quick brown fox jumps over the lazy dog"

# 运行 64 位族（SHA-512 & SHA-384）演示
python sha512_demo.py
python sha512_demo.py --text "The quick brown fox jumps over the lazy dog"

# 运行综合测试套件（覆盖 RFC 6234 官方向量、Wikipedia 雪崩测试、边界对齐与 hashlib 全量对比）
python verify_sha2.py
```

## SHA-3 家族（Keccak-f[1600] 海绵结构）实现与解析

项目中提供了依据 **NIST FIPS PUB 202** 规范与 Keccak 官方白皮书实现的 SHA-3 及 SHAKE 系列算法纯 Python 参考实现：

- [`sha3_demo.py`](file://./sha3_demo.py)：实现底层 $\text{Keccak-f}[1600]$ 置换核、海绵吸收与挤压驱动器，涵盖固定长度哈希（
  **SHA3-224**, **SHA3-256**, **SHA3-384**, **SHA3-512**）与可扩展输出函数（ **SHAKE128**, **SHAKE256**）；
- [`verify_sha3.py`](file://./verify_sha3.py)：全覆盖测试套件，严格校验 NIST 官方向量、Wikipedia 案例、多速率边界与
  `hashlib` 全量对比。

### 1. 为什么 SHA-3 彻底颠覆了前代哈希算法架构？

从 MD4、MD5 到 SHA-1、SHA-2，长达二十余年的主流哈希算法均沿用 **Merkle-Damgård 结构** 与 **ARX 范式**（加法 Add、旋转
Rotate、异或 XOR）。SHA-3（Keccak）则带来了彻底的密码学范式革命：

| 对比维度             | 前代哈希（MD5 / SHA-1 / SHA-2）                        | 现代哈希（SHA-3 / Keccak）                                | 带来的优势                                                                             |
|:---------------------|:-------------------------------------------------------|:----------------------------------------------------------|:---------------------------------------------------------------------------------------|
| **基础数学模型**     | **Merkle-Damgård 结构**（压缩函数迭代）                | **Sponge（海绵结构）**（置换函数迭代）                    | 彻底解耦哈希输出长度与内部状态大小；支持任意长度挤压输出（XOF）。                      |
| **内部状态与隐匿性** | 状态大小几乎等同于输出长度（如 SHA-256 为 256 位状态） | 状态固定为 **1600 位**，划分 Rate $r$ 与 Capacity $c$     | **天然免疫长度扩展攻击**：未公开的 Capacity $c$ 彻底隔绝了从摘要逆推寄存器状态的可能。 |
| **基础运算集**       | **模加法 ARX 体系**（依赖 32/64 位进位链加法）         | **纯位逻辑运算**（仅异或、与、非、循环移位，无进位加法）  | 在硬件（ASIC / FPGA）中几乎无门延迟瓶颈，抗侧信道功耗分析能力大幅提升。                |
| **非线性机制**       | 复杂的轮展开、选择函数、多数函数混合                   | 全算法**仅有一个极简的 5 比特非线性 S 盒**：$\chi$（Chi） | 数学结构高度清晰规整，易于进行严格的代数度与差分概率边界证明。                         |
| **内存与数据端序**   | 历史遗留的大端序（Big-Endian）                         | **原生小端序（Little-Endian）**                           | 完全契合现代主流 CPU（x86-64 / ARM / RISC-V）的硬件存取习惯，零字节翻转开销。          |

### 2. 海绵结构（Sponge Construction）工作流程

海绵结构由两个阶段组成（内部状态宽 $b = r + c = 1600$ 位 / 200 字节）：

1. **吸收阶段（Absorbing Phase）**：
    * 输入消息经填充对齐后分割为大小为 $r$（比特率，Rate）的数据块；
    * 每个输入块与当前状态的前 $r$ 比特执行按位异或（XOR）；
    * 随后调用 24 轮 $\text{Keccak-f}[1600]$ 置换函数混淆打乱状态。
2. **挤压阶段（Squeezing Phase）**：
    * 直接从状态的前 $r$ 比特按需读取输出；
    * 若请求的输出长度超出 $r$（如 SHAKE 函数长流输出），则重新调用 $\text{Keccak-f}[1600]$ 进行状态更新，继续读取下一段 $r$
      比特。

### 3. NIST FIPS PUB 202 官方算法编号与 $\text{Keccak-f}[1600]$ 核心映射

在阅读与实现 NIST FIPS PUB 202 规范时，标准文档对置换步映射、辅助函数、海绵结构与填充规则给出了清晰权威的算法编号（
**Algorithm 1 至 Algorithm 9**）：

| 算法编号        | FIPS 202 章节 | 官方函数名称                     | 对应实现函数                                                                                     | 核心功能与密码学意图                                                                                                               |
|:----------------|:--------------|:---------------------------------|:-------------------------------------------------------------------------------------------------|:-----------------------------------------------------------------------------------------------------------------------------------|
| **Algorithm 1** | Section 3.2.1 | $\theta(A)$                      | [`step_theta`](file://./sha3_demo.py#L277)                                                       | **列混合线性扩散**：计算每列校验位 $C[x]$ 并计算 $D[x]$ 扩散至全平面，提供跨 Sheet 的雪崩扩散                                      |
| **Algorithm 2** | Section 3.2.2 | $\rho(A)$                        | [`step_rho`](file://./sha3_demo.py#L295)                                                         | **通道内循环移位**：按预计算三角形偏置矩阵 $r[x][y]$ 循环左移通道字，提供位切片间混淆                                              |
| **Algorithm 3** | Section 3.2.3 | $\pi(A)$                         | [`step_pi`](file://./sha3_demo.py#L307)                                                          | **坐标空间置换**：按矩阵变换 $(x, y) \to (y, (2x+3y)\bmod 5)$ 置换通道，防止活动位局部化                                           |
| **Algorithm 4** | Section 3.2.4 | $\chi(A)$                        | [`step_chi`](file://./sha3_demo.py#L321)                                                         | **行非线性映射**：$A'[x] = A[x] \oplus (\neg A[x+1] \land A[x+2])$，全算法**唯一的非线性 S-Box 层**                                |
| **Algorithm 5** | Section 3.2.5 | $rc(t)$                          | [`rc_lfsr`](file://./sha3_demo.py#L121) / [`compute_round_constant`](file://./sha3_demo.py#L160) | **轮常数比特发生器**：基于本原多项式 $x^8+x^6+x^5+x^4+1$ 的 8 级 LFSR 动态生成单比特常数并组装 64 位常数                           |
| **Algorithm 6** | Section 3.2.5 | $\iota(A, i_r)$                  | [`step_iota`](file://./sha3_demo.py#L337)                                                        | **轮常数注入映射**：将由 $rc(t)$ 组装的 64 位常数异或注入原点通道 $A[0][0]$，打破轮对称性                                          |
| **Algorithm 7** | Section 3.3   | $\text{KECCAK-}p[b, n_r](S)$     | [`keccak_f1600`](file://./sha3_demo.py#L375)                                                     | **完整置换**：将 200 字节状态映射为 $5\times 5$ 阵列，迭代 24 轮 $\text{Rnd} = \iota \circ \chi \circ \pi \circ \rho \circ \theta$ |
| **Algorithm 8** | Section 4     | $\text{SPONGE}[f, pad, r](N, d)$ | [`keccak_sponge`](file://./sha3_demo.py#L427)                                                    | **海绵构造驱动器**：管理任意输入的分块吸收（Absorb）与多块长流挤压（Squeeze）                                                      |
| **Algorithm 9** | Section 5.1   | $pad10^*1(x, m)$                 | [`pad10star1`](file://./sha3_demo.py#L389)                                                       | **多速率填充规则**：向填充区填充 $10^*1$ 模式比特串（在字节粒度配合域分离后缀生成）                                                |

> **关键勘误与设计细节说明**：
> 初读 FIPS PUB 202 时极易误以为 5 个步映射依次对应 Algorithm 1 ~ 5，从而误把 $\iota$ 当作 Algorithm 5。但实际上，FIPS 202
> 规范在第 3.2.5 节先将 LFSR 轮常数比特生成过程独立定义为 **Algorithm 5: $rc (t)$**，随后才将利用该常数对通道 $A[0][0]$
> 执行异或注入的步映射定义为 **Algorithm 6: $\iota (A, i_r)$**。因此代码与文档中均严格标注 $\iota$ 为 Algorithm 6。

### 4. 域分离（Domain Separation）与首字节填充陷阱

FIPS PUB 202 在多速率填充（$pad10^*1$）前引入了 **域分离后缀位**，这导致了不同变体在字节边界上的填充首字节差异：

* **标准 SHA-3（SHA3-224..512）**：追加后缀位 `01`，与首个填充位 `1` 组合后，字节级填充首字节为 **`0x06`**；
* **可扩展输出 SHAKE（SHAKE128 / SHAKE256）**：追加后缀位 `1111`，字节级填充首字节为 **`0x1F`**；
* **原始 Keccak 提案（以太坊采用的 `keccak256`）**：无官方域分离后缀，首字节为 **`0x01`**。

### 5. 运行与验证指令

```sh
# 运行默认教学演示（输出 SHA3-256 详细海绵吸收与挤压日志）
python sha3_demo.py

# 指定算法对任意文本计算摘要
python sha3_demo.py --algo sha3-256 --text "The quick brown fox jumps over the lazy dog"
python sha3_demo.py --algo sha3-512 --text "The quick brown fox jumps over the lazy dog"

# 运行可扩展输出函数 SHAKE 并指定输出长度（例如 64 字节）
python sha3_demo.py --algo shake128 --text "abc" --length 64

# 运行全量验证套件（通过 NIST FIPS 202 官方测试、Wikipedia 案例、多块长流挤压与 hashlib 比对）
python verify_sha3.py
```

## BLAKE2 家族（BLAKE2b 与 BLAKE2s）实现与解析

项目提供依据 [RFC 7693](https://www.rfc-editor.org/rfc/rfc7693.html) 实现的 BLAKE2 顺序哈希与带密钥哈希。代码使用 Python
整数、列表和字节串，按旋转、混合、压缩、完整消息处理分步封装，并附有面向初学者的注释。无需第三方库；`hashlib` 仅用于演示中的
SHA-2 对比及测试参考。

- [blake2b_demo.py](blake2b_demo.py)：实现 **BLAKE2b**，使用 64 位字，并与 SHA-512 对比。
- [blake2s_demo.py](blake2s_demo.py)：实现 **BLAKE2s**，使用 32 位字，并与 SHA-256 对比。
- [verify_blake2.py](verify_blake2.py)：统一验证两种算法的固定摘要向量、分组边界、密钥与输出长度参数，以及输入类型和非法参数。

### 1. BLAKE2b 与 BLAKE2s 的参数

这里的“字”是固定宽度的整数；一个消息分组包含 16 个字。Python 整数没有固定宽度，因此每次加法后使用掩码保留低位，实现模加法。

| 参数                 | BLAKE2b                  | BLAKE2s                  |
|:---------------------|:-------------------------|:-------------------------|
| 字长                 | 64 位                    | 32 位                    |
| 分组长度             | 128 字节                 | 64 字节                  |
| 持续保存的哈希状态   | 8 个 64 位字             | 8 个 32 位字             |
| 每次压缩的轮数       | 12                       | 10                       |
| 摘要长度             | 1～64 字节，默认 64      | 1～32 字节，默认 32      |
| 密钥长度             | 0～64 字节，0 表示无密钥 | 0～32 字节，0 表示无密钥 |
| 累计字节计数器       | 128 位                   | 64 位                    |
| G 函数的循环右移位数 | 32、24、16、63           | 16、12、8、7             |
| 消息字与摘要的端序   | 小端序                   | 小端序                   |

输出长度在初始化时参与计算。因此，`blake2b(message, digest_size=16)` 与 `blake2b(message)[:16]` 是不同的计算方式。BLAKE2
的可选摘要长度也有上限，不是 SHAKE 那样的可扩展输出函数。

### 2. 从消息到摘要的处理流程

1. **初始化**：复制固定初始向量 IV，将摘要长度和密钥长度编码到参数字 `0x0101kknn` 中，再异或到首个状态字。`kk` 是密钥字节数，
   `nn` 是摘要字节数；另外两个 `01` 选择顺序模式。
2. **准备密钥分组**：若密钥非空，先将密钥补零至一个完整分组，再放在消息之前。这个密钥分组按完整分组长度计入计数器。
3. **逐块压缩**：将分组解析为 16 个小端整数，以当前 8 字状态和 8 字 IV 构造临时工作状态，并注入累计字节数。
4. **执行混合轮**：每轮调用 8 次 G 函数，先混合四列，再混合四条对角线。G 使用模加法、循环右移和异或（ARX），每次注入两个消息字。SIGMA
   表决定选取消息字的顺序；BLAKE2b 的最后两轮复用表中的前两行。
5. **更新持续状态**：将原哈希状态与临时工作状态的前后两半异或，得到下一块的输入状态。
6. **完成最后一块**：设置最终分组标志，再进行压缩。将最终状态按小端序序列化，取所要求的摘要字节数。

| RFC 7693 章节 | 对应代码                                           | 阅读重点                                   |
|:--------------|:---------------------------------------------------|:-------------------------------------------|
| 2.5～2.7      | 参数字、`INITIAL_VECTOR`、`MESSAGE_SCHEDULE`       | 初始参数、常数与消息字排列                 |
| 3.1           | `mix_words`、`rotate_right_64` / `rotate_right_32` | 四个工作字与两个消息字如何混合             |
| 3.2           | `compress_block`                                   | 计数器、最终标志、列与对角线混合、状态更新 |
| 3.3           | `blake2b` / `blake2s`                              | 密钥分组、消息分块、最后一块与摘要输出     |

### 3. 最后一块、空消息与密钥的边界情况

BLAKE2 通过 **累计字节数与最终分组标志**区分消息的实际长度。最后不足一块的部分补零，但这些消息填充字节不计入计数器。

- **空消息、无密钥**：仍压缩一个全零分组，计数器为 0，并设置最终标志。
- **消息正好占满分组**：最后一个完整分组直接设置最终标志，不追加额外的填充分组。代码中保留最后一块的条件是
  `len(pending_data) > BLOCK_BYTES`。
- **空消息、有密钥**：补零后的密钥分组本身就是最终分组；计数器为 128（BLAKE2b）或 64（BLAKE2s）。
- **密钥后还有消息**：密钥分组先按非最终分组处理，再处理消息。
- **文本输入**：字符串先转为 UTF-8，长度统计采用编码后的字节数；密钥接受 `bytes` 或 `bytearray`。

### 4. 与 SHA-256、SHA-512 的对比

| 对比维度     | BLAKE2s / BLAKE2b                    | SHA-256 / SHA-512                 |
|:-------------|:-------------------------------------|:----------------------------------|
| 字长与分组   | 分别为 32 位/64 字节、64 位/128 字节 | 对应相同                          |
| 初始常数     | 复用对应 SHA-2 的 IV，再注入参数字   | 使用各自的 IV                     |
| 消息调度     | 每轮排列原来的 16 个消息字           | 扩展为 64 或 80 个调度字          |
| 压缩轮数     | 10 或 12 轮，每轮 8 次 G             | 64 或 80 轮，轮结构不同           |
| 字节顺序     | 小端序                               | 大端序                            |
| 消息结束处理 | 补零、字节计数器、最终标志           | 追加 1 比特、零和消息比特长度字段 |
| 输出长度     | 初始化时指定，范围内可选             | 固定为 32 或 64 字节              |
| 带密钥认证   | 内置 keyed hashing                   | 通常使用 HMAC 构造                |

共享字长、分组长度和 IV 不意味着产生相同摘要；不同结构的轮数也不能直接比较安全性。演示脚本打印同一文本的 BLAKE2 与对应
SHA-2 摘要，便于观察输出。

### 5. 运行、调用与验证

```sh
# 默认文本演示，同时显示对应的 SHA-512 / SHA-256 摘要
python3 blake2b_demo.py
python3 blake2s_demo.py

# 指定文本和摘要字节数
python3 blake2b_demo.py --text "abc" --length 32
python3 blake2s_demo.py --text "密码学" --length 16

# 运行两种算法的统一验证文件
python3 verify_blake2.py
```

带密钥模式通过 Python 函数调用：

```python
from blake2b_demo import blake2b, blake2b_hex
from blake2s_demo import blake2s_hex

raw_digest = blake2b(b"abc")  # bytes 类型，默认 64 字节
short_digest = blake2b_hex("abc", digest_size=16)  # 32 个十六进制字符
authentication_tag = blake2s_hex(b"message", key=b"example-key")
```

验证文件包含空消息与 `abc` 的固定摘要，以及与标准库 `hashlib` 的独立对比：覆盖 63/64/65、127/128/129
等分组边界、多分组消息、不同摘要和密钥长度、空消息的带密钥模式、UTF-8、`bytearray` 与非法参数。它使用 `unittest`，测试断言不会因
Python 的 `-O` 选项而被移除。

当前实现每次处理一条完整消息，支持 RFC 7693 的顺序模式与可选密钥，不提供增量更新、树形哈希、盐或个性化参数。

参考：[RFC 7693](https://www.rfc-editor.org/rfc/rfc7693.html)、[Wikipedia：BLAKE / BLAKE2](https://en.wikipedia.org/wiki/BLAKE_(hash_function)#BLAKE2)。

## SM3（GM/T 0004）实现与测试向量验证

依据 [GM/T 0004《SM3 Cryptographic Hash Algorithm》英文译本](http://www.gmbz.org.cn/upload/2024-11-18/1731899426565012428.pdf)
（2012 年发布，2024 年翻译），提供面向初学者的纯 Python 实现，无第三方依赖。

- [sm3_demo.py](sm3_demo.py)：封装循环左移、P0/P1 变换、FF/GG 布尔函数、消息填充、消息扩展、单轮与分组压缩，提供 `sm3` 和
  `sm3_hex`。
- [verify_sm3.py](verify_sm3.py)：保存附录 A 两个例子的固定数据，检查填充、三个分组的全部消息扩展字、192
  轮寄存器状态和最终摘要；另含边界与独立实现对比测试。

### 1. 从消息到摘要

SM3 使用 **32 位字、64 字节分组、64 轮压缩和 256 位摘要**。文本先转为 UTF-8 字节串，再按以下流程计算：

1. **填充（5.2）**：追加 `0x80` 和若干零字节，最后追加 8 字节大端序的原消息比特长度。55 字节的消息可填成一块，56
   字节需要两块；空消息也要填充。
2. **初始化（4.1）**：复制标准给定的八个初始状态字。
3. **消息扩展（5.3.2）**：将每块的大端序 16 个字扩展为 68 个 `W` 字，再计算 64 个 `W'` 字，其中 `W'[j] = W[j] XOR W[j+4]`。
4. **压缩（5.3.3）**：执行 64 轮；FF/GG 与常数在第 16 轮（从 0 编号）切换。用最终工作寄存器与本块的输入状态异或，形成下一块的状态。
5. **输出（5.4）**：将八个最终状态字按大端序拼接，得到 32 字节摘要，或 64 个十六进制字符。

SM3 与 SHA-256 的字长、分组长度、轮数和长度填充方式相同，但初始向量、消息扩展和轮函数不同；SM3 的分组末尾使用异或合并状态，SHA-256
使用模加法，因此两者的摘要不同。

### 2. 运行与验证

```sh
python3 sm3_demo.py --text abc
python3 sm3_demo.py --text abc --verbose
python3 verify_sm3.py
```

`--verbose` 按标准的 `A B C D E F G H` 顺序显示每一轮的八个工作寄存器，便于与附录 A 对照。

```python
from sm3_demo import sm3, sm3_hex

raw_digest = sm3(b"abc")  # 32 字节
hex_digest = sm3_hex("密码学")  # UTF-8 编码后计算摘要
```

测试覆盖附录 A 的 `abc`、`abcd` 重复 16 次，以及空消息、55/56/57 和 63/64/65 等长度边界、UTF-8、`bytearray`、重复调用和非法输入。额外的
190 条消息与 `hashlib.new("sm3", ...)` 对比；若 Python/OpenSSL 未提供 SM3，仅该对比测试会明确跳过，固定标准向量测试仍可运行。

接口一次处理完整消息，支持 `bytes`、`bytearray` 和字符串。标准允许非整字节的比特串，但此教学接口仅支持整字节输入，消息比特长度须小于
`2**64`。

## ChaCha20-Poly1305 vs. AES-GCM Comparison

Both [`chacha20_poly1305_demo.py`](chacha20_poly1305_demo.py) and [`gcm_demo.py`](gcm_demo.py) implement **AEAD (
Authenticated Encryption with Associated Data)** following the **Encrypt-then-MAC** paradigm. They represent the two
dominant cipher suites on the modern internet (e.g., TLS 1.3, QUIC, WireGuard, SSH).

### 1. High-Level Architectural Comparison

| Feature               | ChaCha20-Poly1305 ([`chacha20_poly1305_demo.py`](chacha20_poly1305_demo.py)) | AES-GCM ([`gcm_demo.py`](gcm_demo.py))                                                                    |
|:----------------------|:-----------------------------------------------------------------------------|:----------------------------------------------------------------------------------------------------------|
| **Standard**          | RFC 8439                                                                     | NIST SP 800-38D                                                                                           |
| **Key Sizes**         | Fixed **256-bit** (32 bytes) (`KEY_BYTES`)                                   | **128, 192, or 256-bit** (16, 24, 32 bytes) (`VALID_KEY_LENGTHS_BYTES`)                                   |
| **Nonce (IV) Size**   | Fixed **96-bit** (12 bytes) (`NONCE_BYTES`)                                  | **96-bit recommended**; arbitrary non-empty up to $2^{64}-1$ bits supported via GHASH (`initial_counter`) |
| **Cipher Block Size** | **64 bytes** (512 bits) per counter (`BLOCK_BYTES`)                          | **16 bytes** (128 bits) per counter (`BLOCK_BYTES`)                                                       |
| **Max Payload Size**  | $(2^{32}-1) \times 64 \approx \mathbf{256\text{ GiB}}$ (`MAX_PAYLOAD_BYTES`) | $2^{39}-256\text{ bits} \approx \mathbf{64\text{ GiB}}$ (`MAX_PLAINTEXT_BYTES`)                           |
| **Endianness**        | **Little-endian** throughout                                                 | **Big-endian** (with reversed bit-order in $\text{GF}(2^{128})$)                                          |
| **Dependencies**      | 100% pure Python (no external libraries)                                     | Uses `cryptography` for raw AES block encryption (`aes_block`)                                            |

### 2. Encryption Layer: ChaCha20 vs. AES-CTR

Both algorithms turn a block function into a **stream cipher** by encrypting sequential 32-bit counters and XORing the
resulting keystream with the plaintext.

1. **Core Primitive:**
    - **ChaCha20 (`quarter_round` & `chacha20_block`):** Uses 20 rounds of **ARX** (32-bit modular addition, XOR, and
      fixed rotations) on a 16-word (64-byte) state matrix, followed by feed-forward addition of the initial state.
    - **AES-CTR (`aes_block` & `counter_transform`):** Evaluates the AES block cipher on a 16-byte counter block
      (`nonce (12B) || counter (4B)`).
2. **Counter Allocation (`0` vs `1` vs `2`):**
    - **ChaCha20-Poly1305:** Reserves **counter `0`** to generate the 32-byte one-time Poly1305 key, and starts payload
      encryption at **counter `1`**.
    - **AES-GCM:** Uses the all-zero block $\text{AES}_K (0^{128})$ to derive the GHASH key $H$. For a 96-bit nonce, the
      initial counter $J_0$ starts at **counter `1`** (`nonce || 0x00000001`), which is reserved to mask the GHASH tag
      ($\text{AES}_K (J_0)$). Payload encryption therefore starts at **counter `2`** ($\text{inc}_{32} (J_0)$).

### 3. Authentication Layer: Poly1305 vs. GHASH

#### A. Prime Field Arithmetic vs. Galois Field Arithmetic

* **Poly1305 (`poly1305`):**
    - Uses ordinary **integer addition and multiplication modulo the prime $2^{130} - 5$**:
      ```python
      accumulator = ((accumulator + number) * multiplier) % POLY1305_MODULUS
      ```
    - Every CPU natively has fast integer multipliers and adders, making this fast and constant-time in software.
* **GHASH (`field_multiply` & `ghash`):**
    - Uses **binary polynomial arithmetic (carryless multiplication) in $\text{GF} (2^{128})$**
      modulo $x^{128} + x^7 + x^2 + x + 1$ (`0xE100...00`).
    - Addition is bitwise XOR (`accumulator ^ block`), and multiplication requires a 128-step bit-by-bit shift-and-XOR
      loop in software unless the CPU has dedicated carryless multiplication instructions (`PCLMULQDQ` on x86, `PMULL`
      on ARM).

#### B. How MAC Keys Are Derived and Masked (Why Nonce Reuse Breaks Both)

* **ChaCha20-Poly1305:**
    - Derives a **brand-new $(r, s)$ key pair for every message** from `chacha20_block(key, 0, nonce)[:32]`.
    - Finalizes the tag by adding $s \bmod 2^{128}$: `((accumulator + pad) % (1 << 128))`.
* **AES-GCM:**
    - Uses a **static hash subkey $H = \text{AES}_K (0^{128})$** across **all messages** encrypted under the same AES
      key $K$.
    - Only the final tag mask $\text{AES}_K (J_0)$ changes per nonce: `tag = GHASH(H, A, C) ^ AES_K(J_0)`
      (`authentication_tag`).
    - **Consequence of Nonce Reuse:** In ChaCha20-Poly1305, reusing a nonce compromises the one-time key $(r, s)$ for
      *that specific nonce*. In AES-GCM, reusing a nonce
      leaks $\text{GHASH} (H, A_1, C_1) \oplus \text{GHASH} (H, A_2, C_2) = T_1 \oplus T_2$, allowing an attacker to
      solve a polynomial in $\text{GF} (2^{128})$ to recover the **master hash key $H$**—permanently breaking
      authentication for **every past and future message** under that AES key (the "Forbidden Attack").

#### C. Handling Leading Zeros in Messages

* **Poly1305:** Appends `b"\x01"` to every 16-byte chunk (`fragment + b"\x01"`) so an all-zero chunk still evaluates to
  a non-zero coefficient ($2^{128}$).
* **GHASH:** Does **not** append a `1` bit to blocks (an all-zero block in GHASH has value `0`), and instead relies
  entirely on the final 16-byte length block to distinguish messages with different numbers of leading zeros.

### 4. AEAD Framing: `mac_input` vs. `ghash`

Both algorithms authenticate the same structure—`zero_pad(AAD) || zero_pad(Ciphertext) || length_block`—with two subtle
encoding differences:

```python
# In chacha20_poly1305_demo.py (mac_input):
# Little-endian BYTE counts
+ len(associated_data).to_bytes(8, "little")
+ len(ciphertext).to_bytes(8, "little")

# In gcm_demo.py (ghash):
# Big-endian BIT counts (len * 8)
length_block = ((len(associated_data) * 8).to_bytes(8, "big")
                + (len(ciphertext) * 8).to_bytes(8, "big"))
```

### 5. Security & Verification Commonalities

Both implementations follow two critical cryptographic engineering rules during decryption (`chacha20_poly1305` and
`gcm_decrypt`):

1. **Constant-Time Tag Verification:** Both use `hmac.compare_digest(expected_tag, received_tag)` to prevent timing
   side-channel attacks.
2. **Verify-Before-Decrypt (Doom Principle):** Both verify the authentication tag over the ciphertext *before* running
   the stream cipher decryption or returning any data to the caller, ensuring unauthenticated plaintext is never
   exposed.

```sh
# Run ChaCha20-Poly1305 demo and verification
python3 chacha20_poly1305_demo.py
python3 verify_chacha20_poly1305.py

# Run AES-GCM demo and self-test
python3 gcm_demo.py
python3 gcm_demo.py --self-test
```

## DES & SM4 Block Ciphers: Balanced vs. Unbalanced Feistel Networks

[`des_demo.py`](des_demo.py) (FIPS PUB 46-3) and [`sm4_demo.py`](sm4_demo.py) (GM/T 0002-2012 / GB/T 32907-2016) provide
pure-Python educational implementations of the **DES** and **SM4** block ciphers using only primitive data types (`int`,
`list`, `str`) with full intermediate round-state tracing.

```sh
# Run DES demonstration (16-round Balanced Feistel Network)
python des_demo.py

# Run SM4 demonstration (32-round Unbalanced Feistel Network)
python sm4_demo.py
```

---

### 1. What is a Balanced Feistel Network (DES)?

A **Feistel network** (named after IBM cryptographer Horst Feistel) is a symmetric construction that turns **any
function $F$—even a non-invertible, one-way function—into an invertible permutation**, allowing encryption and
decryption to share the exact same circuit and code.

In [`des_demo.py`](des_demo.py), a 64-bit block (after Initial Permutation `IP`) is split into two equal 32-bit halves:
**Left ($L_0$)** and **Right ($R_0$)**. In each round $i$ ($1 \dots 16$), the state is updated using the Feistel
function $F$ and a 48-bit round subkey $K_i$:

$$L_i = R_{i-1}$$
$$R_i = L_{i-1} \oplus F (R_{i-1}, K_i)$$

```
      L_{i-1}                   R_{i-1}
         │                         │
         │          ┌─────────┐    ├─────────┐
         ▼          │         │    │         │
       ( ⊕ ) ◄──────┤ F(R, K) │◄───┘         │
         │          │   ▲     │              │
         │          └───┼─────┘              │
         │              │ K_i                │
         │                                   │
         └─────────────────────┐             │
                               │   ┌─────────┘
                               ▼   ▼
                              L_i, R_i
```

#### Why $F$ Does Not Need to Be Invertible

In DES, `feistel()` expands 32 bits to 48 bits (`E`), XORs the subkey, and compresses 48 bits back down to 32 bits via 8
S-boxes. Many 48-bit inputs map to the same 32-bit output, so `feistel()` itself cannot be inverted. Yet every round is
trivially reversible because **$R_{i-1}$ passes through untouched to become $L_i$**:

1. Given $(L_i, R_i)$, we already have $R_{i-1} = L_i$ in the clear.
2. We evaluate the **forward** function $F (L_i, K_i) = F (R_{i-1}, K_i)$ and XOR it with $R_i$:
   $$R_i \oplus F (L_i, K_i) = \big (L_{i-1} \oplus F (R_{i-1}, K_i)\big) \oplus F (R_{i-1}, K_i) = L_{i-1}$$

#### Step-by-Step DES Decryption Trace (Why the Final Swap $R_{16} \parallel L_{16}$ Exists)

After Round 16, DES swaps the two halves into $(R_{16}, L_{16})$ before applying the Final Permutation
($\text{FP} = \text{IP}^{-1}$). Feeding the ciphertext into the exact same [`des_process_block`](des_demo.py) function
with reversed subkeys ($K_{16} \dots K_1$) produces a mirror-image trace:

| Decryption Step               | Algebraic State $(L^{\text{dec}}, R^{\text{dec}})$                                                    | Hex Output in [`des_demo.py`](des_demo.py) | Matches Encryption State                            |
|:------------------------------|:------------------------------------------------------------------------------------------------------|:-------------------------------------------|:----------------------------------------------------|
| **Input (After IP)**          | $(R_{16},\ L_{16})$                                                                                   | `L0 = 0A4CD995, R0 = 43423234`             | Swapped Round 16 output                             |
| **Round 1 Output** ($K_{16}$) | $L_1^{\text{dec}} = L_{16} = R_{15}$<br>$R_1^{\text{dec}} = R_{16} \oplus F(L_{16}, K_{16}) = L_{15}$ | `L1 = 43423234, R1 = C28C960D`             | Swapped Round 15 (`L15 = C28C960D, R15 = 43423234`) |
| **Round 2 Output** ($K_{15}$) | $(R_{14},\ L_{14})$                                                                                   | `L2 = C28C960D, R2 = 18C3155A`             | Swapped Round 14 (`L14 = 18C3155A, R14 = C28C960D`) |
| $\vdots$                      | $\vdots$                                                                                              | $\vdots$                                   | $\vdots$                                            |
| **Round 15 Output** ($K_2$)   | $(R_1,\ L_1)$                                                                                         | `L15 = EF4A6544, R15 = F0AAF0AA`           | Swapped Round 1 (`L1 = F0AAF0AA, R1 = EF4A6544`)    |
| **Round 16 Output** ($K_1$)   | $(R_0,\ L_0)$                                                                                         | `L16 = F0AAF0AA, R16 = CC00CCFF`           | Swapped IP output (`L0 = CC00CCFF, R0 = F0AAF0AA`)  |
| **Final Swap** (`R + L`)      | $(L_0,\ R_0)$                                                                                         | `R16\|\|L16 = CC00CCFFF0AAF0AA`            | Exact `IP(Plaintext)`                               |
| **Final Permutation** (`FP`)  | $\text{FP}(L_0, R_0) = \text{FP}(\text{IP}(P)) = P$                                                   | `0123456789ABCDEF`                         | Original Plaintext                                  |

---

### 2. How SM4's Unbalanced Feistel Network Works

Unlike DES (which splits a block into **2 equal halves**), SM4 uses a **4-branch Unbalanced (Generalized) Feistel
Network** (an expanding/contracting shift-register structure):

- The 128-bit block is split into **four 32-bit words**: $(X_0, X_1, X_2, X_3)$.
- In each round $i \in \{0, \dots, 31\}$, **three words (96 bits)**—$X_{i+1}, X_{i+2}, X_{i+3}$—are XORed together with
  the 32-bit round key $rk_i$ and passed into the composite round function $T (\cdot) = L (\tau (\cdot))$.
- The 32-bit output of $T$ masks the remaining **one word (32 bits)**, $X_i$, to produce the new word $X_{i+4}$:

$$X_{i+4} = X_i \oplus T (X_{i+1} \oplus X_{i+2} \oplus X_{i+3} \oplus rk_i)$$

```
   X_i           X_{i+1}       X_{i+2}       X_{i+3}
    │               │             │             │
    │               ├──────┐      ├──────┐      ├──────┐
    │               │      ▼      │      ▼      │      ▼
    │               │    ( ⊕ ) ◄──┘    ( ⊕ ) ◄──┘    ( ⊕ ) ◄── rk_i
    │               │      │             │             │
    │               │      └─────────────┴──────┐      │
    │               │                           ▼      │
    │               │                      ┌─────────┐ │
    ▼               │                      │  T(.)   │ │
  ( ⊕ ) ◄───────────┼──────────────────────┤ L(τ(.)) │ │
    │               │                      └─────────┘ │
    │               ▼             ▼                    ▼
    └────────────► X_{i+4} (new rightmost word; X_{i+1}, X_{i+2}, X_{i+3} shift left untouched!)
```

Because only **one 32-bit word (1/4 of the 128-bit block)** is updated per round, it takes **4 rounds** for SM4 to
modify every bit of the block once (equivalent to 1 full SPN round in AES or 2 rounds in DES). That is why SM4 runs **32
rounds** ($32 / 4 = 8$ full-block cycles, identical to DES's $16 / 2 = 8$ full-block cycles).

---

### 3. Why SM4 Decryption Reuses the Exact Encryption Circuit

Look at the state transition in Round $i$:
$$(X_i,\ X_{i+1},\ X_{i+2},\ X_{i+3}) \longrightarrow (X_{i+1},\ X_{i+2},\ X_{i+3},\ X_{i+4})$$

Notice that **$X_{i+1}, X_{i+2}, X_{i+3}$ pass into the next state completely unmodified!**

After Round 31 (the 32nd round), the state register holds $(X_{32}, X_{33}, X_{34}, X_{35})$, where:
$$X_{35} = X_{31} \oplus T (X_{32} \oplus X_{33} \oplus X_{34} \oplus rk_{31})$$

Before outputting the ciphertext, SM4 applies the **Reverse Transformation $R$**, reversing the order of the four words:
$$\text{Ciphertext} = R (X_{32}, X_{33}, X_{34}, X_{35}) = (X_{35},\ X_{34},\ X_{33},\ X_{32})$$

When we feed $(X_{35}, X_{34}, X_{33}, X_{32})$ directly into the **exact same encryption function** [
`sm4_crypt_block`](sm4_demo.py) with the round keys reversed ($rk_{31}, rk_{30}, \dots, rk_0$):

1. **Decryption Round 0** (with $rk_{31}$):
    - Input state: $(X_{35},\ X_{34},\ X_{33},\ X_{32})$.
    - The right three words are $X_{34}, X_{33}, X_{32}$. Because **XOR is commutative and associative**,
      $$X_{34} \oplus X_{33} \oplus X_{32} = X_{32} \oplus X_{33} \oplus X_{34}$$
    - Therefore, $T (X_{34} \oplus X_{33} \oplus X_{32} \oplus rk_{31})$ produces the **exact same 32-bit value**
      (`138D5078`) as Encryption Round 31!
    - XORing that with the leftmost word $X_{35}$ cancels out $T$ and recovers $X_{31}$:
      $$X_{35} \oplus T (X_{34} \oplus X_{33} \oplus X_{32} \oplus rk_{31}) = X_{31}$$
    - New state after shifting left: $(X_{34},\ X_{33},\ X_{32},\ X_{31})$.

2. **Decryption Round 1** (with $rk_{30}$):
    - Input state: $(X_{34},\ X_{33},\ X_{32},\ X_{31})$ $\longrightarrow$ recovers $X_{30}$, shifting
      to $(X_{33},\ X_{32},\ X_{31},\ X_{30})$.

3. **Decryption Round 31** (with $rk_0$):
    - Input state: $(X_4,\ X_3,\ X_2,\ X_1)$ $\longrightarrow$ recovers $X_0$, shifting to $(X_3,\ X_2,\ X_1,\ X_0)$.

4. **Final Reverse Transformation $R$**:
   $$R (X_3,\ X_2,\ X_1,\ X_0) = (X_0,\ X_1,\ X_2,\ X_3) = \text{Original Plaintext!}$$

---

### 4. Thorough Comparison: DES vs. AES vs. SM4

| Feature                          | DES (FIPS 46-3, 1977)                                                                             | AES (FIPS 197, 2001)                                                                             | SM4 (GM/T 0002-2012, 2006/2012)                                                                                                                |
|:---------------------------------|:--------------------------------------------------------------------------------------------------|:-------------------------------------------------------------------------------------------------|:-----------------------------------------------------------------------------------------------------------------------------------------------|
| **Network Architecture**         | **Balanced Feistel Network** (2 branches of 32 bits)                                              | **Substitution-Permutation Network (SPN)** (4×4 byte matrix)                                     | **Unbalanced Feistel Network** (4 branches of 32 bits)                                                                                         |
| **Block Size**                   | 64 bits (8 bytes)                                                                                 | 128 bits (16 bytes)                                                                              | 128 bits (16 bytes)                                                                                                                            |
| **Key Size**                     | 56 bits effective (+ 8 parity bits)                                                               | 128, 192, or 256 bits                                                                            | 128 bits                                                                                                                                       |
| **Number of Rounds**             | 16 rounds (8 full-block updates)                                                                  | 10, 12, or 14 rounds (10–14 full-block updates)                                                  | 32 rounds (8 full-block updates; 32 bits updated/round)                                                                                        |
| **Round Key Size**               | Sixteen 48-bit subkeys                                                                            | Eleven to fifteen 128-bit round keys                                                             | Thirty-two 32-bit round keys                                                                                                                   |
| **Decryption Datapath**          | **Identical to Encryption** (reverse subkeys $K_{16}\dots K_1$)                                   | **Different from Encryption** (requires `InvSubBytes`, `InvShiftRows`, `InvMixColumns`)          | **Identical to Encryption** (reverse round keys $rk_{31}\dots rk_0$)                                                                           |
| **Non-Linear Layer (Confusion)** | **8 distinct S-boxes** (6-bit $\to$ 4-bit), combinatorially chosen lookup tables                  | **1 S-box** (8-bit $\to$ 8-bit), $GF(2^8)$ inverse $\pmod{\text{0x11B}}$ + affine map            | **1 S-box** (8-bit $\to$ 8-bit), $GF(2^8)$ inverse $\pmod{\text{0x1F5}}$ + pre/post affine maps                                                |
| **Linear Layer (Diffusion)**     | Bit-level permutations (`E`, `P`, `IP`, `FP`); optimal for 1970s hardware wires, slow in software | `ShiftRows` + `MixColumns` (matrix multiplication over $GF(2^8)$); branch number = 5             | Pure 32-bit XOR + rotations: $L(B) = B \oplus (B \lll 2) \oplus (B \lll 10) \oplus (B \lll 18) \oplus (B \lll 24)$; branch number = 5          |
| **Key Schedule Structure**       | Bit-selection (`PC-1`, `PC-2`) and circular left shifts (`SHIFTS`)                                | Byte rotations (`RotWord`), S-box (`SubWord`), and `Rcon` XORs                                   | **Same 4-branch Unbalanced Feistel structure as encryption**, using $L'(B) = B \oplus (B \lll 13) \oplus (B \lll 23)$ and constants `FK`, `CK` |
| **Hardware/Software Footprint**  | Tiny in hardware (wire crossings are free), awkward in software                                   | Fast in software/hardware, but needs separate encrypt/decrypt circuits (~2× area if both needed) | Extremely compact: single 8-bit S-box, 32-bit word rotations, and shared encrypt/decrypt/key-schedule structure                                |

## A5/1 and Trivium: two shift-register stream ciphers

The teaching implementations are [a51_demo.py](a51_demo.py) and
[trivium_demo.py](trivium_demo.py). Run them to see initialization, intermediate
states, keystream output, and an encryption/decryption example:

```bash
python3 a51_demo.py
python3 trivium_demo.py
```

Both ciphers generate a keystream from three shift registers. Their main design
difference is **where the nonlinearity comes from**: A5/1 controls which registers
advance, while Trivium uses nonlinear feedback and advances every register.

| Property                    | A5/1                                          | Trivium                                               |
|-----------------------------|-----------------------------------------------|-------------------------------------------------------|
| Original purpose            | GSM radio-link encryption                     | Hardware-oriented stream cipher                       |
| Key size                    | 64 bits                                       | 80 bits                                               |
| Public initialization input | 22-bit frame value                            | 80-bit IV                                             |
| Register lengths            | 19, 22, 23 bits                               | 93, 84, 111 bits                                      |
| Total state                 | 64 bits                                       | 288 bits                                              |
| Feedback                    | Linear XOR feedback within each register      | XOR and AND terms, with connections between registers |
| Clocking                    | Majority rule advances two or three registers | All three registers advance each step                 |
| Warm-up                     | 100 steps after key/frame loading             | 1,152 steps after state loading                       |
| Output per step             | One bit                                       | One bit                                               |
| Stream usage                | Two consecutive 114-bit directional halves    | Continuous stream, up to 2^64 bits per key/IV         |
| Authentication              | None                                          | None                                                  |

### Different sources of nonlinearity

A basic linear-feedback shift register (LFSR) can have a long period, yet its
state can be reconstructed from enough observed output. Both designs introduce
nonlinearity beyond simple XOR feedback.

A5/1 uses three clock-control bits to take a majority vote. If those bits are
`1, 0, 1`, the majority is `1`: registers R1 and R3 advance, while R2 waits.
The register feedback is linear, but the state-dependent movement makes the
combined process nonlinear.

Trivium clocks all registers and includes feedback terms such as:

```python
feedback = tap_value ^ (state_bit_a & state_bit_b) ^ other_register_bit
```

For bits, XOR is addition modulo 2 and AND is multiplication. Multiplying two
state bits introduces a nonlinear term. Connections between registers mix their
contents over successive steps.

### Initialization and directional traffic

```text
A5/1:
Zero state -> clock in key -> clock in frame -> 100 warm-up steps
           -> 114 bits for A->B -> 114 bits for B->A

Trivium:
Load key, IV, zeros, and three ones -> 1,152 warm-up steps
                                  -> continuous keystream
```

A5/1's 114-bit halves match the two 57-bit payload groups in a GSM normal burst.
Both endpoints generate the same halves: A encrypts with the A->B half and B
uses that same half to decrypt. The B->A half serves the opposite direction.
There is no reset between halves. Unused keystream is discarded, not reassigned
to the other direction. For a new frame input, initialize fresh registers; the
session key can stay the same. Our API accepts the raw 22-bit initialization
value (COUNT), not an absolute GSM frame number requiring conversion.

Trivium has no built-in directional split. The surrounding protocol must assign
keys and IVs to messages and directions. Our byte-oriented function starts a
fresh stream on every call; repeated calls on chunks do not continue a stream.

### Shared requirements and representation details

Both encrypt and decrypt by XOR:

```text
ciphertext = plaintext XOR keystream
plaintext  = ciphertext XOR keystream
```

Repeating an initialization input with the same key repeats the keystream.
Encrypting different plaintexts with that same stream reveals their XOR when
an observer XORs the ciphertexts. Neither cipher authenticates messages or
detects intentional ciphertext changes.

In these demos, A5/1 packs chronological output bits **MSB-first**, while Trivium
packs them **LSB-first**. This is a byte representation convention, not the
fundamental difference between the algorithms. The Trivium demo also documents
the conversion needed for the linked test-vector file's key/IV display format.

**Key space, state space, period, and security are different quantities.**
Trivium's 288-bit state does not imply 288-bit security: its key has only 80 bits.
A5/1's 64-bit state likewise does not establish 64-bit security or a period near
2^64. Irregular clocking prevents simply combining its individual LFSR periods.
For A5/1, only 228 output bits are used per initialization; resisting state
recovery and attacks across frames matters more than merely avoiding a cycle
within that short output. A long period alone does not make a cipher secure.

A5/1 is broken. Trivium's 80-bit key is not a modern security target. These demos
are for studying cipher structure, not protecting real secrets.

References: [A5/1](https://en.wikipedia.org/wiki/A5/1),
[Trivium](https://en.wikipedia.org/wiki/Trivium_(cipher)), and the
[Trivium specification](https://www.ecrypt.eu.org/stream/p3ciphers/trivium/trivium_p3.pdf).

### Sending bytes over a network: bit order versus byte order

At the application level, bytes are sent in sequence. For example,
`bytes([0x12, 0xAB])` represents byte `0x12` followed by byte `0xAB`.
The link protocol and hardware determine how those bytes are transmitted
physically. Depending on the link, this can involve MSB-first or LSB-first
serialization, additional encoding, or multiple signals rather than a simple
sequence of eight raw bits.

Three separate ordering questions must not be confused:

| Question                                          | What determines it?                |
|---------------------------------------------------|------------------------------------|
| How are generated bits packed into a byte?        | The algorithm/API convention       |
| How is a multi-byte integer represented as bytes? | The application or protocol format |
| How are bytes transmitted physically?             | The link protocol and hardware     |

**Network byte order means big-endian for multi-byte integers.** It does not
mean that every network physically transmits each byte MSB-first. For example,
encoding the integer `0x1234` in network byte order gives:

```text
First byte: 0x12
Next byte:  0x34
```

This specifies which byte comes first, not which bit travels first on the wire.
Protocols can specify other encodings for their own fields; follow the format
of the protocol you are implementing.

For our cipher demos, preserve their documented output packing:

- A5/1 places the first generated bit in the byte's MSB.
- Trivium places the first generated bit in the byte's LSB.

Send the resulting bytes normally. **Do not reverse their bits to match the
physical network.** The receiving network stack reconstructs the byte values;
both applications must agree on how to interpret those values.

Finally, TCP preserves byte order but does not preserve individual send
boundaries. One send may require multiple reads, and one read may contain data
from multiple sends. Applications therefore need message framing, such as a
length prefix, independently of their bit-packing convention.

## RSA and DSA: keys, signatures, randomness, and performance

The demos illustrate two different mathematical approaches to public-key
signatures. See [dsa_demo.py](dsa_demo.py), [rsa_pss_demo.py](rsa_pss_demo.py),
[rsa_pkcs1_v1_5_signature_demo.py](rsa_pkcs1_v1_5_signature_demo.py), and
[rsa_oaep_demo.py](rsa_oaep_demo.py).

| Property                   | RSA                                                                    | DSA                                                                 |
|----------------------------|------------------------------------------------------------------------|---------------------------------------------------------------------|
| Mathematical setting       | Arithmetic modulo n = p*q, with secret prime factors                   | An order-q subgroup of the nonzero elements modulo a public prime p |
| Public information         | Modulus n and exponent e                                               | Domain parameters p, q, g and public value y                        |
| Private information        | Private exponent d; commonly also p, q and CRT parameters              | Secret exponent x, with 1 <= x < q                                  |
| Key relationship           | e*d = 1 modulo lambda(n)                                               | y = g^x modulo p                                                    |
| Relevant hard problem      | RSA inversion; factoring n is sufficient to recover a private exponent | Discrete logarithm: recover x from g and y modulo p                 |
| Encryption                 | Available through separate schemes such as RSA-OAEP                    | Not provided by DSA                                                 |
| Signatures                 | RSA-PSS or RSASSA-PKCS1-v1_5                                           | DSA, with random or RFC 6979 deterministic nonce generation         |
| Signature representation   | One modulus-width integer, encoded as bytes                            | Two integers (r, s)                                                 |
| Usual performance tendency | Particularly fast verification with e = 65537                          | Relatively fast signing with a short subgroup exponent              |

Factoring and RSA inversion are not known to be equivalent in general. Likewise,
these hard-problem descriptions do not by themselves establish the security of
an implementation: encoding, hashing, parameter choices, and secret handling
also matter.

### A small public exponent is not a small public key

RSA commonly fixes e = 65537 = 2^16 + 1. Its sparse binary representation makes
public operations efficient. The public key still includes the large modulus
n: a 3072-bit RSA public key has a 3072-bit n, even though e needs only 17 bits.
The private exponent d is derived as an inverse of e modulo lambda (n), and is
normally large. RSA-PSS specifies signature encoding; it does not change this
key structure.

Our DSA demo generates a 3072-bit p and a 256-bit q. The private exponent x is
at most 256 bits, while y = g^x mod p may need up to 3072 bits. Public parameters
p, q, and g must also be available for verification. The generator g has order
q: it generates a subgroup, not all p-1 nonzero residues modulo p.

```text
RSA: secret primes p, q -> n and lambda(n); choose e -> derive d
DSA: public primes p, q and generator g; choose secret x -> derive public y
```

DSA's shorter secret does not automatically make it weaker. Security depends on
the applicable attacks and the sizes of both p and q. Our RSA key generator
currently uses a 2048-bit modulus, so its default timing is not a comparison
with a 3072-bit RSA key.

### Signing and verification

RSA-PSS first hashes and encodes the message, including its salt, to obtain a
message representative m. Signing computes s = m^d mod n. Verification computes
s^e mod n and checks the recovered PSS encoding against the message. A signature
is not a general-purpose way of encrypting a message with a private key.

For DSA, let z be the message hash truncated to the subgroup-order bit length.
The secret per-signature value k satisfies 1 <= k < q:

```text
r = (g^k mod p) mod q
s = k^-1 * (z + x*r) mod q
```

The verifier checks component ranges, computes w = s^-1 mod q, and then checks:

```text
u1 = z*w mod q
u2 = r*w mod q
v  = ((g^u1 * y^u2) mod p) mod q
Accept only if v == r.
```

Because y = g^x, the verification exponent corresponds to (z + x*r)/s,
which equals k modulo q for a valid signature. Both schemes require an
authentic public key; verification alone cannot establish whose key it is.

### RSA-PSS salt and DSA's k have different roles

| Property                             | RSA-PSS salt                                                                | DSA signing value k                                      |
|--------------------------------------|-----------------------------------------------------------------------------|----------------------------------------------------------|
| Role                                 | Randomizes message encoding                                                 | Participates in the signature equation                   |
| Must remain secret?                  | No                                                                          | Yes                                                      |
| Effect of disclosure                 | Does not expose the private key                                             | Allows recovery of the private key                       |
| Repetition across different messages | Does not cause DSA's nonce-reuse attack                                     | Can expose the private key                               |
| Deterministic option                 | Zero-length salt is permitted by PSS; a protocol may require another length | RFC 6979 derives k from the private key and message hash |

If a DSA nonce is known, the private key follows directly:

```text
x = (s*k - z) * r^-1 mod q
```

If the same k signs two messages whose z values differ modulo q, their shared
r lets an attacker recover k first:

```text
k = (z1 - z2) * (s1 - s2)^-1 mod q
```

Traditional DSA relies on fresh, unbiased secret randomness for k. Our demo
instead implements RFC 6979's HMAC-based derivation. It changes the source of
k, not the DSA equations or verifier. A fixed key and message produce the same
signature, enabling exact test vectors and removing dependence on fresh signing
randomness. Key generation still needs secure randomness. Repeating the same
signature for the same message supplies no new independent equation; using a
fixed or publicly predictable k across messages would be unsafe.

Randomized signatures are not inherently more secure simply because they differ
on repeated signing. PSS's randomized encoding supports its security analysis;
RFC 6979 addresses DSA's sensitivity to nonce-generation failures. Neither
randomization nor determinism alone prevents replay: protocols need context
such as challenges or sequence numbers. Separate RSA key pairs should be used
for different schemes rather than sharing one key between signing and decryption.

### Performance and implementation limits

A straightforward 3072-bit RSA private operation uses a generally large secret
exponent. DSA with a 3072-bit p and 256-bit q exponentiates with a nonce of at
most 256 bits, plus modular inversion and hashing. This makes faster DSA signing
a reasonable expectation for these simple implementations, not a measured
benchmark result. Production RSA commonly uses CRT to speed up private operations.
RSA verification with e = 65537 needs relatively little exponentiation work;
DSA verification involves two exponentiations, which optimized code can combine.
Compare actual implementations at appropriate security levels before drawing
performance conclusions.

The demos use probable-prime generation and Python integer arithmetic; they are
not constant-time production implementations. DSA parameter generation here
also does not implement the full FIPS seed/provenance procedure. Verbose DSA
output deliberately reveals x and/or k for learning and must never be used with
real secret keys. Exact-vector and round-trip tests catch implementation errors,
but do not prove resistance to side channels or validate randomness quality.

References: [RSA schemes (RFC 8017)](https://www.rfc-editor.org/rfc/rfc8017.html)
and [deterministic DSA/ECDSA (RFC 6979)](https://www.rfc-editor.org/rfc/rfc6979.html).

## DSA and ECDSA: the same signature structure on different groups

See [dsa_demo.py](dsa_demo.py), [ecdsa_demo.py](ecdsa_demo.py), and the shared
point arithmetic in [ecdh_demo.py](ecdh_demo.py). ECDSA combines DSA's signature
structure with elliptic-curve group operations already needed by ECDH.

### Mathematical foundation and keys

| Property                 | DSA                                            | ECDSA over a prime field                  |
|--------------------------|------------------------------------------------|-------------------------------------------|
| Group elements           | Integers in a multiplicative subgroup modulo p | Points in a subgroup of an elliptic curve |
| Group operation          | Multiplication modulo p                        | Point addition                            |
| Base element             | Integer g                                      | Point G                                   |
| Prime subgroup order     | q                                              | n                                         |
| Identity                 | 1                                              | Point at infinity O                       |
| Repeated group operation | g^k mod p                                      | kG                                        |
| Domain parameters        | p, q, g                                        | p, a, b, G, n, h                          |
| Private scalar           | 1 <= x < q                                     | 1 <= d < n                                |
| Public key value         | y = g^x mod p                                  | Q = dG                                    |
| Relevant hard problem    | Finite-field discrete logarithm                | Elliptic-curve discrete logarithm         |

For DSA, q divides p-1 and g has order q. For the short Weierstrass curves used
here, y^2 = x^3 + ax + b modulo p, and the curve group contains h*n points,
including infinity. Domain parameters are public and can be shared across
independent key pairs. ECC commonly uses named curves because constructing
safe curves and counting their points is substantially more involved than
observing that the multiplicative group modulo a prime p has p-1 elements.

### Signing and verification

Both hash the message and retain its leftmost subgroup-order bit length if
truncation is needed. Call this integer z. Both require a secret nonce k.

| Signing step       | DSA                        | ECDSA                      |
|--------------------|----------------------------|----------------------------|
| Nonce range        | 1 <= k < q                 | 1 <= k < n                 |
| Intermediate value | t = g^k mod p              | R = kG                     |
| First component    | r = t mod q                | r = R.x mod n              |
| Second component   | s = k^-1 * (z + x*r) mod q | s = k^-1 * (z + d*r) mod n |
| Retry              | If r or s is zero          | If r or s is zero          |

A signature is the integer pair (r, s). Both components must be nonzero and
strictly smaller than the subgroup order. Verification first checks their
ranges, then computes w = s^-1, u1 = z *w, and u2 = r*w modulo that order.

```text
DSA:   v = ((g^u1 * y^u2) mod p) mod q
ECDSA: R' = u1*G + u2*Q; reject infinity; v = R'.x mod n
Both:  accept only if v == r
```

ECDSA works because Q = dG, so:

```text
u1*G + u2*Q = (u1 + u2*d)*G = s^-1*(z + r*d)*G = kG
```

DSA has the corresponding relationship in the exponent of g. This explains
why much of the signing flow is reusable even though the group arithmetic differs.

### Nonce security and RFC 6979

Both schemes are sensitive to nonce disclosure, reuse, bias, and partial leakage.
Writing N for the subgroup order and d for the private scalar, a known k gives:

```text
d = (s*k - z) * r^-1 mod N
```

If the same k signs distinct z values modulo N, two signatures with shared r
allow recovery of k and then the private key. A deterministic nonce is therefore
not a fixed nonce: RFC 6979 derives it using the private scalar and message hash
through HMAC. It changes neither the signature equations nor verification.

The same key/message pair produces the same signature, which enables exact
vectors without fresh randomness during signing. Key generation still needs
secure randomness. Deterministic signing does not prevent timing leaks or faults.
Our ECDSA code reuses DSA's RFC 6979 helper with SHA-384, while DSA retains SHA-256
as its default. The helper depends on scalars and hashes, not the group operation.

### Key sizes and signature sizes

Finite-field discrete logarithms admit attacks that require substantially larger
field sizes than elliptic-curve discrete logarithms at comparable classical
security levels. A conventional comparison around 128-bit security is:

| Item                                      | DSA, 3072/256 bits | ECDSA, P-256                         |
|-------------------------------------------|--------------------|--------------------------------------|
| Fixed-width private scalar                | 32 bytes           | 32 bytes                             |
| Public value, excluding domain parameters | 384 bytes          | 65 bytes uncompressed, 33 compressed |
| Raw fixed-width r concatenated with s     | 64 bytes           | 64 bytes                             |

The main size saving is the field and public key, not necessarily the signature.
Signature components are bounded by the subgroup order in both schemes.

Our ECDSA demo instead uses P-384, targeting approximately 192-bit classical
security. It has a 48-byte private-scalar encoding, a 97-byte uncompressed public
point, and a 96-byte raw signature. Our DSA demo uses 3072/256-bit parameters,
so comparing their default timings is not an equal-security comparison.
ASN.1 DER signatures have additional structure and variable length; the demos
return integer tuples rather than DER encodings.

### Performance and validation

DSA signing mainly performs modular exponentiation; ECDSA signing mainly performs
scalar multiplication. Neither is universally faster. Security level, coordinates,
precomputation, arithmetic libraries, hardware, and side-channel protections all
matter. Our DSA calls Python's native pow (), while our ECC implementation performs
many operations in Python and repeatedly calculates modular inverses. These
teaching implementations are not representative performance benchmarks.

Both require trusted domain parameters, validated public keys, and valid signature
ranges. ECDSA additionally needs careful handling of infinity, canonical coordinate
ranges, curve membership, and subgroup requirements. A valid point is not proof
of its owner's identity. Coordinate arithmetic uses p; scalar arithmetic uses n.
DSA has the analogous distinction between p and q.

### ECDSA signature malleability and broader limits

For ordinary ECDSA, if (r, s) verifies, (r, n-s) also verifies. Negating s negates
the recovered point, whose x coordinate is unchanged. Some protocols require
low-s signatures (s <= n/2) to select a canonical form. Our demo preserves the
exact RFC 6979 output and accepts both forms. This particular transformation
does not generally preserve a DSA signature.

Neither scheme encrypts messages, authenticates a public key by itself, or
prevents replay without protocol context. Both require protection against secret
leakage, and both rely on discrete-logarithm problems vulnerable to a sufficiently
capable quantum computer running Shor's algorithm. Test vectors establish useful
functional evidence, not production security.

References: [RFC 6979](https://www.rfc-editor.org/rfc/rfc6979.html),
[RFC 5903](https://www.rfc-editor.org/rfc/rfc5903.html), and
[ECDSA overview](https://en.wikipedia.org/wiki/Elliptic_Curve_Digital_Signature_Algorithm).

## ECDH comparison: P-256, Curve25519 and Curve448

Our [P-256 demo](ecdh_demo.py) and [X25519/X448 demo](x25519_x448_demo.py)
perform the same kind of key agreement. Alice publishes a multiple of a fixed
base point; Bob does likewise. Each multiplies the other's public value by their
own private scalar. Scalar multiplication gives the same shared point because
`a(bG) = b(aG)`. The demos return one coordinate of that point as a raw secret.
Neither exchange sends the private scalar.

P-256 names a curve. X25519 and X448 name scalar-multiplication functions with
specified byte encodings and scalar processing, using Curve25519 and Curve448
respectively. They are ECDH building blocks; Ed25519 and Ed448 are different,
signature schemes.

### Curve parameters

| Property                       | P-256                              | Curve25519               | Curve448                 |
|--------------------------------|------------------------------------|--------------------------|--------------------------|
| Curve equation                 | `y² = x³ - 3x + b`                 | `v² = u³ + 486662u² + u` | `v² = u³ + 156326u² + u` |
| Field prime                    | `2^256 - 2^224 + 2^192 + 2^96 - 1` | `2^255 - 19`             | `2^448 - 2^224 - 1`      |
| Approximate classical security | 128 bits                           | 128 bits                 | 224 bits                 |
| Curve cofactor                 | 1                                  | 8                        | 4                        |

### ECDH functions and representations

The following properties describe our ECDH APIs and their encodings, rather
than properties of the curves alone. Curve25519 is used through X25519, and
Curve448 through X448.

| Property                 | P-256 ECDH             | X25519 (Curve25519)  | X448 (Curve448)      |
|--------------------------|------------------------|----------------------|----------------------|
| Private input in our API | Integer `1 <= d < n`   | 32 random bytes      | 56 random bytes      |
| Public value in our API  | Integer tuple `(x, y)` | 32-byte u-coordinate | 56-byte u-coordinate |
| Raw shared-secret output | 32-byte x-coordinate   | 32-byte u-coordinate | 56-byte u-coordinate |
| Output byte order        | Big-endian             | Little-endian        | Little-endian        |

The field size is not the security level: a 256-bit field does not provide
256-bit attack resistance. Curve448 offers a larger classical security margin,
with larger values and more arithmetic. The curve definitions and X-function
encodings are specified in [RFC 5903](https://www.rfc-editor.org/rfc/rfc5903.html#section-3.1)
and [RFC 7748](https://www.rfc-editor.org/rfc/rfc7748.html#section-4).

Our P-256 API does not implement public-key serialization. A standard SEC 1
uncompressed P-256 public key occupies 65 bytes (`04 || x || y`); compressed
encoding occupies 33 bytes (a prefix and x). These sizes exclude containers
such as certificates. X25519 and X448 public keys are already fixed-width byte
strings in our API. Equal byte lengths do not make keys interchangeable:
Our P-256 ECDH and X25519 APIs use different curves, scalar rules and byte order.

### Private keys: range selection versus clamping

P-256 key generation samples uniformly from `1..n-1`, where n is the base-point
subgroup order. Its validation rejects zero and out-of-range integers.

The new demo generates random bytes and modifies selected bits inside each
X25519 or X448 call. X25519 clears the lowest three bits, clears bit 255 and
sets bit 254. X448 clears the lowest two bits and sets bit 447. This clamping
makes the scalar a multiple of the curve's cofactor and fixes its highest set
bit. It is not reduction modulo n, and it does not replace secure randomness.
Different raw private byte strings can therefore produce the same scalar.
Even an all-zero private input becomes nonzero after clamping, although choosing
such a predictable input would not provide a secret key.

### Arithmetic: full points versus a Montgomery ladder

The P-256 implementation is designed to expose ordinary point addition. It
stores affine `(x, y)` coordinates, represents infinity with `None`, and handles
point doubling, inverse points and infinity explicitly. Double-and-add scans
the private scalar's bits, doubling every step and adding when a bit is one.
Most point operations compute a modular inverse for the slope.

The new implementation keeps projective pairs `(X, Z)` representing `u = X/Z`.
Its Montgomery ladder tracks adjacent multiples of the input point, performing
a doubling and a differential addition for every scalar bit. Conditional swaps
select their roles. It performs 255 or 448 iterations and only converts back
to an affine coordinate at the end, using one modular exponentiation for the
inverse. It never needs to reconstruct the vertical coordinate.

This difference explains the structure of our code, not a universal speed
ranking. Production P-256 implementations also use projective coordinates and
specialized arithmetic. A timing comparison of these demos would compare both
curve choices and implementation choices. Curve448 has a larger field and uses a longer ladder in X448. Comparing it
with P-256 or Curve25519 also compares different security levels.

### Public inputs and exceptional results

Our P-256 function rejects infinity, coordinates outside `0..p-1`, points not
on the curve, and points for which `nQ` is not infinity. For trusted P-256,
cofactor 1 means every non-infinity curve point is already in its prime-order
group, so the explicit subgroup check is mathematically redundant there. The
generic validation function still performs it. A valid private scalar and
validated P-256 public point cannot produce infinity; the final check remains
a defensive safeguard.

The X25519/X448 API deliberately has different input rules. It checks byte
lengths, accepts noncanonical coordinates by reducing modulo p, and does not
apply P-256's full-point membership check. X25519 ignores the top coordinate
bit; X448 retains it. The ladder also handles inputs on the associated quadratic
twist, so importing the P-256 validation procedure would change its behavior.
These rules come from [RFC 7748 section 5](https://www.rfc-editor.org/rfc/rfc7748.html#section-5).

Small-order inputs can produce an all-zero result after clamping. Our raw
`x25519()` and `x448()` functions return that result, while our `ecdh()` wrapper
rejects it using `compare_digest`. Such a secret would not depend on the local
private key. This output check does not authenticate the peer, and is not a
claim that the input belongs to the main curve's prime-order subgroup.

### What all three still need

All demos are educational: P-256 branches on secret scalar bits, and our
Montgomery ladder uses secret-dependent conditional swaps. Python's large-integer
arithmetic is not constant-time either. A regular ladder structure and a
constant-time comparison do not make the entire implementation constant-time.
Verbose traces expose private material and must not be used with real secrets.

All three return raw shared secrets, not ready-to-use encryption keys. A real
protocol authenticates the exchange and derives keys with a KDF that binds the
secret, both public keys and protocol context. Separate directional keys can be
derived for sending and receiving. Fresh ephemeral keys can support forward
secrecy when authenticated appropriately and erased after use. None of these
curves provides post-quantum security.

The tests in [verify_ecdh.py](verify_ecdh.py) cover the P-256 exchange and its
validation rules. [verify_x25519_x448.py](verify_x25519_x448.py) covers the RFC
scalar-multiplication and exchange vectors, clamping, encoding and rejection
behavior. Its default run includes the 1- and 1,000-iteration vectors for both
functions; `--million` additionally runs the two long million-iteration cases.
Passing vectors demonstrates functional agreement, not side-channel resistance.

## scrypt (RFC 7914)

**scrypt** is a **memory-hard key derivation function (KDF)** designed by Colin Percival in 2009 (standardized in [RFC 7914](https://www.rfc-editor.org/rfc/rfc7914.html)). It is used to turn a password or passphrase into a cryptographic key (or a stored password hash), and is also used as a proof-of-work algorithm in cryptocurrencies like Litecoin and Dogecoin.

### Why scrypt exists: Memory-hardness

Older KDFs like **PBKDF2** slow down brute-force attacks only by requiring more **CPU cycles**. The problem is that attackers can use GPUs or custom chips (ASICs) with thousands of tiny, cheap arithmetic cores to test billions of passwords per second.

`scrypt` makes parallel hardware attacks expensive by requiring a **large amount of fast RAM** for every single password guess. On an ASIC or GPU, memory takes up far more silicon area and power than simple hashing logic, limiting how many guesses an attacker can run in parallel.

### Core parameters

When calling `scrypt(password, salt, N, r, p, dkLen)`, you tune its cost with three parameters:

- **`N`** (CPU/memory cost): Must be a power of 2 (e.g., $2^{14}$ to $2^{20}$). Controls both the number of mixing steps and the number of entries stored in RAM.
- **`r`** (block size): Scales the size of each memory block (`128 * r` bytes). Commonly set to `8`.
- **`p`** (parallelization): Number of independent mixing pipelines to run (can be computed in parallel across CPU cores). Commonly set to `1`.
- **`dkLen`**: Length of the final derived key in bytes.

**Memory required** (per parallel thread) is roughly:

$$\text{Memory} \approx 128 \cdot r \cdot N \text{ bytes}$$

For example, with `N = 2^17` (131,072), `r = 8`, and `p = 1`:

$$128 \times 8 \times 131{,}072 = 128\text{ MiB}$$

### How it works (3 stages)

1. **Initial expansion (`PBKDF2-HMAC-SHA256`)**  
   Takes the password and salt and runs 1 iteration of PBKDF2 to produce `p` large blocks, each `128 * r` bytes long.
2. **Memory-hard mixing (`ROMix`)**  
   Each of the `p` blocks is passed through `ROMix`, which has two phases using a fast permutation function (`BlockMix`, built on **Salsa20/8**):
   - **Fill phase:** Repeatedly mixes the block `N` times, saving every intermediate result in a big array `V[0 ... N-1]` in RAM.
   - **Lookup phase:** Runs another `N` iterations. In each step, it takes part of the current block as an unpredictable index `j`, XORs the current block with `V[j]`, and mixes it again.

   Because `j` depends on the result of the previous step, the lookups are pseudo-random and cannot be predicted in advance. An attacker must either **keep all of `V` in fast RAM** or **recompute `V[j]` on the fly** (paying a huge speed penalty).
3. **Final key derivation (`PBKDF2-HMAC-SHA256`)**  
   Concatenates the `p` mixed blocks and runs 1 more iteration of PBKDF2 with the original password to output a key of `dkLen` bytes.

### How it compares to other KDFs

| Algorithm    | Memory usage           | Strengths / Trade-offs                                                                                                                               |
|--------------|------------------------|------------------------------------------------------------------------------------------------------------------------------------------------------|
| **PBKDF2**   | Negligible             | Widely compliant (FIPS), but weak against GPU/ASIC cracking.                                                                                         |
| **bcrypt**   | Fixed (4 KiB)          | Battle-tested and resists GPUs decently, but 4 KiB is small enough for FPGAs/ASICs.                                                                  |
| **scrypt**   | Configurable (MBs–GBs) | Strong ASIC/GPU resistance and widely available in standard libraries (Python, Node.js, Go). Memory and time are tightly coupled via `N`.            |
| **Argon2id** | Configurable (MBs–GBs) | Modern default for new systems. Lets you tune CPU time and RAM independently, and has stronger resistance to cache-timing side-channel attacks.      |

### Practical guidance

- **When to use it:** `scrypt` is still considered secure and is a great choice when **Argon2id** isn't available natively (for example, in Node.js's built-in `crypto.scrypt` or Python's `hashlib.scrypt`). For greenfield password hashing where Argon2id is available, prefer **Argon2id**.
- **Typical parameters (OWASP guidance):** Use a unique random salt (at least 16 bytes) and parameters such as `N = 2^17, r = 8, p = 1` (128 MiB) or `N = 2^16, r = 8, p = 1` (64 MiB), adjusting `N` based on your server's RAM and acceptable login latency.
- **Watch out for DoS:** Because every verification allocates tens of megabytes of RAM, limit concurrent scrypt calls on a web server so an attacker can't exhaust your memory by flooding login requests.

## JWT: JWS vs JWE (RFC 7519)

Both **JWS JWT** and **JWE JWT** carry the exact same JSON Claims Set ([RFC 7519](https://www.rfc-editor.org/rfc/rfc7519.html)), wrapped in two different JOSE envelopes: **JWS** (signing, [RFC 7515](https://www.rfc-editor.org/rfc/rfc7515.html)) vs **JWE** (encryption, [RFC 7516](https://www.rfc-editor.org/rfc/rfc7516.html)). The local implementations in [jws_demo.py](jws_demo.py) and [jwe_demo.py](jwe_demo.py) cover JWS JWTs (signed and unsecured), JWE JWTs (encrypted), and Nested JWTs.

### Wire format (Compact Serialization)

```text
JWS JWT (3 Base64url segments — signed, readable plaintext)
┌──────────────┐   ┌────────────────┐   ┌───────────────┐
│ JOSE Header  │ . │ JWT Claims Set │ . │ JWS Signature │
└──────────────┘   └────────────────┘   └───────────────┘
       └────────────── signed over ──────────────┘

JWE JWT (5 Base64url segments — encrypted, opaque ciphertext)
┌──────────────┐   ┌───────────────┐   ┌────┐   ┌────────────┐   ┌──────────┐
│ JOSE Header  │ . │ Encrypted Key │ . │ IV │ . │ Ciphertext │ . │ Auth Tag │
└──────────────┘   └───────────────┘   └────┘   └────────────┘   └──────────┘
       │                                               ▲               ▲
       └─────── authenticated as AAD (not encrypted) ──┴─── AEAD ──────┘
```

### Side-by-side comparison

| Dimension                                    | JWS JWT (RFC 7515)                                                                                             | JWE JWT (RFC 7516)                                                                                          |
|----------------------------------------------|----------------------------------------------------------------------------------------------------------------|-------------------------------------------------------------------------------------------------------------|
| **Primary goal**                             | **Integrity & authenticity** (proves claims weren't altered and came from a key holder)                        | **Confidentiality + integrity** (hides claims from anyone without the decryption key)                       |
| **Payload visibility**                       | Plaintext JSON (anyone can Base64url-decode and read it)                                                       | Encrypted bytes (unreadable without the key)                                                                |
| **Header visibility**                        | Plaintext JSON                                                                                                 | Plaintext JSON (authenticated as AAD, never encrypted)                                                      |
| **Required header fields**                   | `alg` (signature/MAC algorithm)                                                                                | `alg` (key management algorithm) **and** `enc` (AEAD content encryption algorithm)                          |
| **Typical algorithms (RFC 7518 / RFC 9864)** | Symmetric MAC: `HS256/384/512`<br>Asymmetric sig: `RS*`, `PS*`, `ES*`, `Ed25519`, `Ed448`<br>Unsecured: `none` | Key mgmt (`alg`): `RSA-OAEP-256`, `A256KW`, `ECDH-ES`, `dir`<br>Content (`enc`): `A256GCM`, `A128CBC-HS256` |
| **Asymmetric key roles**                     | Sender signs with **sender's private key**; anyone with **sender's public key** can verify                     | Sender encrypts with **recipient's public key**; only **recipient's private key** can decrypt               |
| **Token size & cost**                        | Smaller, faster                                                                                                | Larger (adds CEK/IV/Tag), slightly heavier                                                                  |
| **Typical use cases**                        | OAuth 2.0 / OIDC ID tokens, stateless API auth tokens with non-sensitive claims (`sub`, `exp`, `scope`)        | Tokens carrying PII, secrets, or internal data across untrusted clients/proxies                             |

### Nested JWT: When you need both (RFC 7519 Section 5.2)

- **JWS alone** doesn't hide sensitive claims.
- **JWE alone** (with asymmetric key wrap like `RSA-OAEP-256`) doesn't prove *who* created the token—anyone who has the recipient's public key could encrypt a forged claims set.
- To get **both confidentiality and sender authenticity**, RFC 7519 defines a **Nested JWT** (sign-then-encrypt):
  1. Sign the claims as a **JWS JWT**.
  2. Encrypt that entire JWS string as the plaintext of a **JWE JWT**, setting `"cty": "JWT"` in the outer JWE header so the recipient knows to decrypt first and then verify the inner JWS.

### Common misconceptions

- **"Base64url hides my JWS claims":** False — Base64url is encoding, not encryption; never put passwords or secrets inside a JWS.
- **"JWE encrypts the header too":** False — the JWE Protected Header is still Base64url-encoded plaintext (otherwise the receiver wouldn't know which `alg`/`enc`/`kid` to use to decrypt), though it *is* integrity-protected as AEAD Additional Authenticated Data (AAD).
