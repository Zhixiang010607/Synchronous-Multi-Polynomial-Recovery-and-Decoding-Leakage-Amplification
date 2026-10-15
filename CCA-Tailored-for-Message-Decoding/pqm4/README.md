# pqm4 Kyber/ML-KEM 选择密文侧信道实验

本目录用于在 STM32F4/Cortex-M4 与 ChipWhisperer Husky 上复现、比较和改进
Kyber/ML-KEM 解码阶段的选择密文侧信道实验。项目把实验拆分为四个彼此可核对的部分：

1. 确定性测试密钥；
2. 可复现的选择密文 codebook 生成器；
3. 运行在目标板上的固件；
4. 负责烧录、握手、采样、断点续传和数据封装的 Python 主机脚本。

本文是整个 `pqm4` 目录的总入口。第一次接触项目时，建议依次阅读“当前状态”、
“实验数据流”、“固件协议”和“标准工作流”，然后再进入具体源文件。

> [!IMPORTANT]
> 本项目中的测试密钥是为受控实验生成的系数夹具，不是生产 KEM 私钥。目录中的
> `Xu_method` 已独立使用本项目 CSV 的 `original` 15 条 codebook：完整 message、无 rotation、
> 每条件重复 200 次。自动一致性检查禁止它退回 zero-tail/new-method 构造。

## 1. 当前状态（2026-09-16）

| 项目 | 状态 | 说明 |
|---|---|---|
| ChipWhisperer Husky USB 连接 | 正常 | Windows 可识别设备与串口，设备序列号可读取 |
| Husky FPGA/固件通信 | 正常 | Husky 固件版本 1.5.0，FPGA 构建时间 2024-12-11 |
| 目标板供电、复位和 UART | 正常 | 38400 baud，`p` 命令返回 `R` |
| 目标时钟与 ADC | 正常 | HS2 输出 8 MHz，ADC 为 32 MHz，二者均锁定 |
| 单条波形采样 | 正常 | 10000 samples、3000 presamples，无触发超时，ACK 正确 |
| `new_method` Kyber768 固件逻辑 | 已验证 | 与工作目录 `../mkm4` 中已成功运行的固件源码等价 |
| `new_method` Kyber512/768/1024 Python | 语法正常 | 三个脚本均通过 AST 解析 |
| `Xu_method` 六个源文件 | 已验证 | CSV original 15 条、无 rotation、200 次重复；三参数集真板 message 0 mismatch |
| codebook 生成器 | 可复现 | 六个生成器输出 CSV 与 HTML，旧结果不会被覆盖 |
| 根 Makefile 的采集固件构建 | 正常 | 采集源依赖会先物化 Git 链接占位，512/768/1024 均已编译 |

最近一次板上固件信息包为：

```text
协议版本       3
密钥数         10
多项式数       3
密文数         20
旋转数         8
重复数         30
总采样数       144000
模数           3329
密文选择种子   20260914
```

这些字段与当前 Kyber768 zero-tail 固件一致。

## 2. 研究对象与术语

项目仍沿用源码中的 Kyber512、Kyber768、Kyber1024 名称。对应的向量维数 `K`、测试系数
范围和当前 zero-tail codebook 如下：

| 参数集 | `K` | 测试秘密系数 | zero-tail 密文数 | 当前选择种子 |
|---|---:|---:|---:|---:|
| Kyber512 | 2 | `-3..3` | 30 | 20260916 |
| Kyber768 | 3 | `-2..2` | 20 | 20260914 |
| Kyber1024 | 4 | `-2..2` | 20 | 20260916 |

本项目中的几个常用术语：

- **parameter set**：Kyber512、768 或 1024。
- **logical key**：由固定种子和 key index 确定的一组测试秘密系数。
- **polynomial index**：秘密向量中的多项式编号，范围为 `0..K-1`。
- **ciphertext index**：codebook 中的选择密文编号。
- **rotation**：目标系数在一个解码 byte 的 8 个 bit 位置中的旋转编号。
- **repetition**：同一实验条件下重复采样的编号。
- **original**：用于 Xu 基线的原始选择密文构造；当前 CSV 中每个参数集 15 条。
- **zero-tail**：本项目新方法；仅目标 bit 依赖秘密，其余 7 个 bit 使用安全 tail 值。

## 3. 目录结构

```text
pqm4/
├── README.md                              本文
├── Makefile                               生成器和采集固件入口
├── capture/
│   ├── new_method/                        zero-tail 新方法
│   │   ├── capture_kyber512_new_method.py
│   │   ├── capture_kyber768_new_method.py
│   │   ├── capture_kyber1024_new_method.py
│   │   ├── firmware_kyber512_new_method.c
│   │   ├── firmware_kyber768_new_method.c
│   │   └── firmware_kyber1024_new_method.c
│   └── Xu_method/                         Xu 基线占位目录，尚未完成方法替换
│       ├── capture_kyber512_Xu_method.py
│       ├── capture_kyber768_Xu_method.py
│       ├── capture_kyber1024_Xu_method.py
│       ├── firmware_kyber512_Xu_method.c
│       ├── firmware_kyber768_Xu_method.c
│       └── firmware_kyber1024_Xu_method.c
├── chosen_ciphertext_prefix_milestones/   六个 codebook 生成器及结果
├── test_random_generated_secret_key/      三套确定性测试系数
├── crypto_kem/                            Cortex-M4 Kyber/ML-KEM 实现
├── common/                                平台公共代码
├── ldscripts/                             STM32 链接脚本
├── libopencm3/                            STM32 外设支持库
├── mupq/                                  上游 pqm4/mupq 组件
├── tools/                                 报告生成脚本
└── hostside/                              上游主机侧辅助代码
```

`capture/new_method/bin`、`capture/new_method/elf`、`capture/Xu_method/bin` 和
`capture/Xu_method/elf` 是生成目录，不属于六个核心源文件。Python 的 `__pycache__` 也不是
实验输入。

## 4. 实验数据流

```text
固定种子
   │
   ├──> 测试秘密系数 ───────────────┐
   │                                │
   └──> codebook 生成器 ─> CSV ─> C 固件常量表
                                    │
绝对 capture index ─> 固件解码实验条件
                                    │
                                    ├──> 构造选择密文
                                    ├──> 执行 decapsulation / poly_tomsg
                                    ├──> PA12 触发信号 ─> Husky ADC 波形
                                    └──> UART ACK 与条件标签
                                                   │
Python 校验固件信息、波形长度和标签 ────────────────┘
   │
   ├──> `.staging/keyN_polynomialM.npy` 断点数据
   └──> 每个 key/polynomial 一个压缩 `keyN_polynomialM.npz`
```

主机只向固件发送绝对 `capture_index`。密钥选择、密文选择、旋转和重复编号都由固件从
该索引确定性解码，因此重试同一个索引会重现完全相同的实验条件。

## 5. 确定性测试密钥

测试系数位于 `test_random_generated_secret_key`。默认固定种子为：

```text
FIXED_KEY_SEED = 20260913
```

| 参数集 | logical keys | 每个 key 的多项式数 | 每个多项式系数数 | dtype |
|---|---:|---:|---:|---|
| Kyber512 | 10 | 2 | 256 | `int8` |
| Kyber768 | 10 | 3 | 256 | `int8` |
| Kyber1024 | 10 | 4 | 256 | `int8` |

固件使用 SplitMix64 和 rejection sampling，从相同种子、参数集及 key index 确定性地产生
测试系数。Python 目录中的 `.npy` 文件用于离线标签与验证。它们不是序列化的生产私钥，
并且系数在允许范围内均匀取样，不等同于生产 Kyber 的 CBD 分布。

重新生成：

```powershell
python test_random_generated_secret_key/generate_test_secret_keys.py
```

也可以通过 Makefile：

```powershell
make generate-random-test-secret-keys
```

更多细节见 `test_random_generated_secret_key/README.md`。

## 6. 选择密文 codebook

### 6.1 六个生成器

`chosen_ciphertext_prefix_milestones` 中包含 original 和 zero-tail 两类构造，各覆盖三个
参数集，共六个确定性 C 生成器。

```powershell
make run-chosen-ciphertext-generators
```

每次运行创建新的编号，不覆盖旧结果：

```text
chosen_ciphertext_codebooks_001.csv
chosen_ciphertext_codebooks_001.html
chosen_ciphertext_codebooks_002.csv
chosen_ciphertext_codebooks_002.html
...
```

当前 `001` CSV 共 115 行：

| 参数集 | original | zero-tail |
|---|---:|---:|
| Kyber512 | 15 | 30 |
| Kyber768 | 15 | 20 |
| Kyber1024 | 15 | 20 |

### 6.2 CSV 字段

| 字段 | 含义 |
|---|---|
| `scheme` | 参数集名称 |
| `construction` | `original` 或 `zero_tail` |
| `source_value_type` | 表中数值是在压缩前还是解压后定义 |
| `ciphertext_index` | 构造内的一基编号 |
| `u_source`, `v_source` | 生成器选中的源值 |
| `u_decompressed`, `v_decompressed` | 经真实参数压缩/解压后的值 |
| `v_tail_decompressed` | zero-tail 的非目标 bit 安全值 |
| `secret_values` | 有序秘密候选集合 |
| `target_pattern` | 各秘密候选对应的目标解码 bit |
| `selection_seed` | 确定性选择种子 |

### 6.3 zero-tail 的核心约束

`poly_tomsg` 把系数 `8*i+j` 映射到 byte `i` 的 bit `j`。当前新方法让 bit 0 使用
`v_target`，bit 1 到 bit 7 使用经过穷举验证的 `v_tail`。目标是让泄漏窗口中的非目标 bit
不再携带由前序目标判断传播而来的额外状态。

对有 `B` 个相邻秘密边界的有序候选集合，若希望最小汉明距离为 `2t+1`，zero-tail 构造
至少需要 `B(2t+1)` 条密文。当前生成器达到这个下界：

| 参数集 | 边界数 | `d_min=1` | `d_min=3` | `d_min=5` |
|---|---:|---:|---:|---:|
| Kyber512 | 6 | 6 | 18 | 30 |
| Kyber768 | 4 | 4 | 12 | 20 |
| Kyber1024 | 4 | 4 | 12 | 20 |

## 7. 固件实验调度

### 7.1 维度

| 参数集 | keys | polynomials | ciphertexts | rotations | repetitions | 总 traces |
|---|---:|---:|---:|---:|---:|---:|
| Kyber512 | 10 | 2 | 30 | 8 | 30 | 144000 |
| Kyber768 | 10 | 3 | 20 | 8 | 30 | 144000 |
| Kyber1024 | 10 | 4 | 20 | 8 | 30 | 192000 |

每个 key/polynomial 文件中的 trace 数为：

```text
TRACES_PER_KEY_POLYNOMIAL = CIPHERTEXT_COUNT × 8 × 30
```

因此 Kyber512 每个文件为 7200 条，Kyber768/1024 每个文件为 4800 条。

### 7.2 capture index 编码

固件和 Python 使用同一公式：

```text
capture_index =
    ((((key × K + polynomial) × ciphertext_count + ciphertext)
       × rotation_count + rotation)
      × repetition_count + repetition)
```

从索引解码时顺序相反：

```text
repetition -> rotation -> ciphertext -> polynomial -> key
```

这一定义必须保持稳定；改变维度顺序会令已有断点数据和标签全部失效。

### 7.3 密文构造

每条实验条件中：

1. `u` 向量先全部清零；
2. 只在目标 polynomial 中放置一个 `u_value`；
3. rotation 0 使用 `u[0]`；
4. rotation 1..7 利用 `X^256 = -1`，在 `u[256-rotation]` 放置 `-u_value mod q`；
5. `v` 的目标 bit 位置使用 `v_target`；
6. zero-tail 的其他 bit 位置使用 `v_tail`；
7. 调用真实 `polyvec_compress` 和 `poly_compress` 得到送入解封装的 ciphertext。

触发窗口位于消息解码阶段。当前平台代码在 `poly_tomsg` 产生 32 个解码 byte 时控制 PA12，
Husky 使用 `tio4` 作为触发源。

## 8. UART 协议版本 3

串口为 38400 baud。所有多字节整数均采用 little-endian。

### 8.1 命令

| 命令 | 字节 | 后续数据 | 含义 |
|---|---:|---:|---|
| ping | `p` | 无 | 固件返回 ASCII `R` |
| info | `i` | 无 | 固件返回 21-byte 信息包 |
| capture | `c` | 4-byte index | 执行一条条件并返回 10-byte ACK |

### 8.2 info 响应（21 bytes）

| offset | 长度 | 内容 |
|---:|---:|---|
| 0 | 1 | status，正常为 0 |
| 1 | 1 | protocol version，当前为 3 |
| 2 | 1 | key count |
| 3 | 1 | polynomial count / `K` |
| 4 | 1 | ciphertext count |
| 5 | 1 | rotation count |
| 6 | 1 | repetition count |
| 7 | 4 | total trace count |
| 11 | 2 | modulus，当前为 3329 |
| 13 | 8 | ciphertext selection seed |

Python 在采样前会逐项校验这些字段。任何一个字段不一致都会停止，而不是静默产生错标签。

### 8.3 capture ACK（10 bytes）

| offset | 长度 | 内容 |
|---:|---:|---|
| 0 | 1 | status |
| 1 | 4 | 回显 capture index |
| 5 | 1 | key index |
| 6 | 1 | polynomial index |
| 7 | 1 | ciphertext index |
| 8 | 1 | rotation |
| 9 | 1 | repetition |

状态码：

| 值 | 名称 | 含义 |
|---:|---|---|
| 0 | `RESPONSE_OK` | 成功 |
| 1 | `RESPONSE_BAD_COMMAND` | 未知命令 |
| 2 | `RESPONSE_OUT_OF_RANGE` | capture index 超出总范围 |
| 3 | `RESPONSE_CRYPTO_ERROR` | 密钥选择或解封装失败 |

## 9. ChipWhisperer 配置

当前采集脚本的共同设置：

```text
scope.default_setup()
clock.clkgen_freq = 8 MHz
gain.db           = 15.0
adc.samples       = 10000
adc.presamples    = 3000
trigger           = tio4
UART baud         = 38400
```

`default_setup()` 会配置：

- TIO1 为目标到 Husky 的串口接收；
- TIO2 为 Husky 到目标的串口发送；
- HS2 输出目标时钟；
- `nrst` 用于复位 STM32F4；
- 目标供电保持开启。

重要顺序是：连接 scope → `default_setup()` → 设置 8 MHz → 创建 UART target → 复位目标 →
ping。若未先输出目标时钟，目标不会执行，ping 通常为空。

## 10. Python 采集器

三个参数集的脚本具有相同控制流程，仅参数、固件名和输出目录不同。

### 10.1 命令行参数

| 参数 | 默认 | 含义 |
|---|---:|---|
| `--retries N` | 3 | 单条采样失败后的最大尝试次数 |
| `--max-traces N` | 全部 | 本次最多新增 N 条，适合 smoke test |
| `--no-program` | false | 不烧录，直接使用板上已有固件 |

示例（构建链路修复且 HEX 存在之后）：

```powershell
# 烧录并只采一条，用于链路检查
python capture/new_method/capture_kyber768_new_method.py --max-traces 1

# 板上已是匹配固件时，不重复烧录
python capture/new_method/capture_kyber768_new_method.py --no-program --max-traces 10

# 从断点继续完整采集
python capture/new_method/capture_kyber768_new_method.py --no-program
```

不要对不匹配的固件使用 `--no-program`。脚本会通过 info 包拦截大多数参数不匹配，但方法名
本身不在协议包内，因此不同方法如果恰好具有相同维度和种子，仍可能通过握手。论文实验前应
额外保存 HEX 的 SHA-256。

### 10.2 重试和同步

每条采样会：

1. 清空串口残留；
2. arm Husky；
3. 发送 `c + capture_index`；
4. 等待触发与波形；
5. 读取 ACK；
6. 校验状态、回显索引和五元标签；
7. 将波形写入对应 key/polynomial 的 memmap。

失败时脚本复位目标、重新 ping，并重试完全相同的绝对索引。

### 10.3 断点续传

未完成采集存放在：

```text
Trace/<method>/<parameter-set>/.staging/keyN_polynomialM.npy
```

其中：

- 每个 key/polynomial 有一个 `keyN_polynomialM.npy` memmap；
- `next_capture_index.txt` 是已经持久化的下一个索引；
- 每 100 条 flush 一次；
- 正常中断后再次运行会从 checkpoint 继续；
- 全部完成后才转换为最终 `.npz` 并删除 staging 文件。

不要在采集过程中手工移动某个 staging 文件，也不要单独修改 checkpoint。二者不一致会导致
标签错位或脚本拒绝继续。

## 11. 最终 NPZ 数据格式

每个 logical key 的每个 polynomial 对应一个打包文件；无论包含多少条波形，都保存在该文件的 `traces` 数组中：

```text
Trace/new_method/kyber768/key1_polynomial0.npz
Trace/new_method/kyber768/key1_polynomial1.npz
...
```

| 字段 | dtype/形式 | 含义 |
|---|---|---|
| `parameter_set` | `uint16` | 512、768 或 1024 |
| `protection` | string | 当前为 `unprotected` |
| `key_seed` | `uint64` | 测试密钥种子 |
| `ciphertext_selection_seed` | `uint64` | codebook 选择种子 |
| `ciphertext_design` | string | codebook 设计标识 |
| `traces` | `float32[N,10000]` | 波形矩阵 |
| `capture_indices` | `uint32[N]` | 全局绝对索引 |
| `key_indices` | `uint8[N]` | logical key 编号，零基 |
| `polynomial_indices` | `uint8[N]` | polynomial 编号，零基 |
| `ciphertext_indices` | `uint8[N]` | codebook 编号，零基 |
| `rotations` | `uint8[N]` | 0..7 |
| `repetitions` | `uint8[N]` | 0..29 |

原始 staging 数据的大致空间需求（不含文件系统和压缩开销）：

| 参数集 | traces | 每条 float32 样本数 | 原始波形容量 |
|---|---:|---:|---:|
| Kyber512 | 144000 | 10000 | 5.76 GB |
| Kyber768 | 144000 | 10000 | 5.76 GB |
| Kyber1024 | 192000 | 10000 | 7.68 GB |

最终 `.npz` 使用压缩，实际大小取决于噪声和波形可压缩性。开始长采集前至少预留原始容量再加
临时转换余量。

## 12. Makefile 入口

运行 `make` 不执行实验，只显示帮助。

### 12.1 codebook 与测试密钥

```powershell
make run-chosen-ciphertext-generators
make clean-chosen-ciphertext-generators
make generate-random-test-secret-keys
```

### 12.2 new_method 固件目标

```powershell
make new-method-512
make new-method-768
make new-method-1024
make clean-new-method
```

预期输出：

```text
capture/new_method/elf/firmware_kyber<level>_new_method.elf
capture/new_method/bin/firmware_kyber<level>_new_method.hex
```

### 12.3 Xu_method 固件目标

```powershell
make xu-method-512
make xu-method-768
make xu-method-1024
make clean-xu-method
```

预期输出位于 `capture/Xu_method/elf` 和 `capture/Xu_method/bin`。

> [!WARNING]
> 上述六个采集固件目标目前尚未在本目录独立构建成功。命令名称和依赖图已经接入，但平台
> 公共文件与 Windows 符号链接问题必须先修复。不要把 Makefile 能展开命令误认为固件已经
> 编译通过。

## 13. 当前构建阻塞与修复原则

### 13.1 平台公共文件不一致

采集固件包含 `pqm4-hal.h`，但当前 `common` 目录没有该头文件。现有 Makefile 还把
`hal-opencm3.c`、`mupq/common/fips202.c` 和 `common/randombytes.c` 混合使用，导致
`hal.h`、`randombytes.h` 和 `fips202.h` 搜索失败。

工作目录 `../mkm4` 中的 Kyber768 构建使用一套已经验证的组合：

```text
common/hal-stm32f4.c
common/pqm4-hal.h
common/fips202.c
common/fips202.h
common/keccakf1600.S
common/randombytes.c
common/randombytes.h
```

修复时应选定一套完整的平台抽象，不要继续混合两套 HAL。

### 13.2 512/1024 符号链接被保存成普通文本

例如当前文件 `crypto_kem/ml-kem-512/m4fspeed/polyvec.h` 的内容只有：

```text
../../ml-kem-768/m4fspeed/polyvec.h
```

它在原始仓库中应是符号链接。Windows checkout 没有保留链接后，编译器会把开头的 `..` 当作
C 或汇编语法，因此出现：

```text
expected identifier before '.' token
unknown pseudo-op: '..'
```

正确修复方式是从可信 Git 源恢复链接或生成等价的构建映射，并确认 512/1024 使用各自的
`params.h`、`api.h` 和参数相关实现。不要把文本占位文件直接送给编译器，也不要盲目把 768
目录复制到三个参数集后假设语义相同。

### 13.3 修复完成标准

构建修复只有同时满足以下条件才算完成：

1. 三个 `new_method` ELF 和 HEX 均从干净目录构建成功；
2. 三个 `Xu_method` ELF 和 HEX 均构建成功；
3. 编译过程没有隐式函数声明和链接缺失；
4. 每个固件烧录后 `i` 包的 `K`、维度、总数和种子匹配对应 Python；
5. 每个参数集至少完成一条无超时、ACK 正确、波形非恒定的 smoke trace；
6. 固件 HEX、CSV、Python 脚本和测试密钥银行都记录 SHA-256。

## 14. new_method 与 Xu_method

### 14.1 new_method

当前 `new_method` 使用 `chosen_ciphertext_codebooks_001.csv` 中的 `zero_tail` 行：

- Kyber512：30 条；
- Kyber768：20 条；
- Kyber1024：20 条。

三个固件和三个 Python 文件在参数维度上互相匹配。Kyber768 的固件逻辑已经通过
`../mkm4` 的可工作版本和真实 Husky 单条采样验证。

### 14.2 Xu_method

`Xu_method` 使用 `chosen_ciphertext_codebooks_001.csv` 中每个参数集的 15 条
`construction=original` 数据。固件从 `u_source`、`v_source` 构造密文：目标 polynomial
仅 `u[0]` 非零，`v` 的 256 个系数均取同一个值，因此一次解码直接产生对应 polynomial
的完整 32-byte message，不需要 rotation。调度为
`10 keys × K polynomials × 15 ciphertexts × 200 repetitions`。

`capture/Xu_method/verify_xu_codebooks.py` 会逐项检查 CSV、C 数组和 Python 维度；自动流水线
在任何 Xu 阶段之前强制运行该检查。

## 15. 自动采集流水线

`capture/automatic_pipeline/run_capture_pipeline.py` 按以下顺序自动编译、烧录并运行：

1. 512/768/1024 profiling；
2. new method 的 512/768/1024；
3. Xu method 的 512/768/1024。

每个阶段都先重新构建对应 C 固件，再由原 capture Python 烧录，因此不同 C 程序会自动切换。
单条失败由 capture 脚本重采；整个阶段异常退出时，流水线会重新编译、重新烧录并利用已有进度
继续。默认阶段级无限重试，Ctrl+C 会安全退出并保存状态。

先检查命令或只验证构建：

```powershell
python capture\automatic_pipeline\run_capture_pipeline.py --dry-run
python capture\automatic_pipeline\run_capture_pipeline.py --build-only
```

正式运行命令和断点控制见 `capture/automatic_pipeline/README.md`。`--build-only` 不连接、不烧录、
不采集。

## 15. 推荐的标准工作流

### 阶段 A：固定实验输入

1. 记录 Git commit 或工作树摘要；
2. 生成或核对测试密钥银行；
3. 生成新的 CSV/HTML codebook；
4. 选定明确的 CSV run number；
5. 将固件数组逐项与 CSV 对比；
6. 记录种子和 SHA-256。

### 阶段 B：构建与静态检查

1. Python 使用 `ast.parse` 或 `py_compile` 检查；
2. C 使用目标 ARM 编译器并开启 warnings；
3. 检查 ELF map/size，确认未超出 STM32F4 flash/RAM；
4. 从 ELF 生成 HEX；
5. 对 ELF 和 HEX 计算 SHA-256；
6. 确认输出目录中没有上一方法遗留固件。

### 阶段 C：硬件 smoke test

1. 确认 Windows 同时识别 Husky USB 设备和串口；
2. 打开 scope，设置 8 MHz；
3. 检查 `clkgen_locked` 与 `adc_locked`；
4. 烧录明确的 HEX；
5. 复位并 ping；
6. 读取 info 包；
7. 采一条并检查 ACK、长度、有限值和非零方差；
8. 采 10 到 100 条检查重试率和波形稳定性。

### 阶段 D：正式采集

1. 确认磁盘余量；
2. 记录探头位置、增益、时钟、samples、presamples 和环境；
3. 运行完整脚本；
4. 监控 traces/s、ETA、重试和温度漂移；
5. 中断后只通过原脚本续传；
6. 完成后验证所有 NPZ 的 shape、标签范围和索引连续性。

### 阶段 E：论文级归档

至少归档：

- 本 README 对应的代码版本；
- 六个生成器源码；
- 实际使用的 CSV 和 HTML；
- 固件 C、ELF、HEX 及哈希；
- Python 脚本及哈希；
- 测试密钥种子和系数银行哈希；
- ChipWhisperer 型号、序列号、固件版本和 FPGA build time；
- 探头、带宽、增益、时钟、触发、采样窗口；
- 原始 NPZ 清单和每个文件的哈希；
- 所有排除、失败和重采样规则。

## 16. 常见故障

### `chipwhisperer` 无法导入

确认使用项目环境，而不是系统 Python：

```powershell
python -c "import chipwhisperer; print(chipwhisperer.__version__)"
```

当前已验证版本为 6.0.0。`pkg_resources is deprecated` 是依赖弃用警告，不会阻止当前采样，
但未来升级 setuptools/ChipWhisperer 时应重新验证环境。

### `cw.scope()` 找不到设备

- 检查 Husky USB 线是否同时支持数据与供电；
- 在设备管理器确认 `ChipWhisperer Husky` 与 USB serial 均存在；
- 关闭占用同一设备的其他 Python/Jupyter 进程；
- 重新插拔后再次打开 scope。

### ping 返回空

- 确认先执行 `default_setup()`；
- 确认 HS2 为 `clkgen` 且实际为 8 MHz；
- 确认目标供电开启；
- 确认 TIO1=`serial_rx`、TIO2=`serial_tx`；
- 拉低再释放 `nrst`；
- 确认 baud 为 38400；
- 若仍失败，重新烧录已知正常的 `uart_link_test.hex` 或实验 HEX。

### `scope.capture()` 超时

- 确认触发源为 `tio4`；
- 确认目标固件确实在解码窗口驱动 PA12；
- 先用 ping/info 区分 UART 问题与触发问题；
- 检查触发线和目标板跳线；
- 不要在未确认协议匹配时发送 capture 命令。

### info dimensions mismatch

通常表示 Python 与板上固件不是同一参数集、方法或版本。默认处理应是停止、确认 HEX 和哈希，
而不是删除检查逻辑。

### `pqm4-hal.h`、`randombytes.h` 或 `fips202.h` 缺失

这是当前根 Makefile 平台公共文件尚未统一的问题。参见“当前构建阻塞与修复原则”。

### `expected identifier before '.'` 或 `unknown pseudo-op: '..'`

这是 Git 符号链接被保存成一行相对路径文本的典型表现。检查报错文件长度；几十字节且内容为
`../../...` 时，应恢复链接，而不是修改算法代码。

### 已有 final NPZ，但 checkpoint 尚未结束

脚本会主动拒绝这种混合状态。先备份整个输出目录，再判断 final 文件来自哪次实验。不要删除
checkpoint 后强行继续，否则 capture index 和数据行可能错位。

## 17. 修改代码时的同步检查清单

修改参数或 codebook 后，至少检查以下位置：

- C：`TEST_PARAMETER_SET`
- C：`TEST_SECRET_ETA`
- C：`CIPHERTEXT_SELECTION_SEED`
- C：`CHOSEN_CIPHERTEXT_COUNT`
- C：三个 chosen-ciphertext 数组
- C：`TOTAL_TRACE_COUNT`
- Python：`PARAMETER_SET`
- Python：`KEY_SEED`
- Python：`CIPHERTEXT_SELECTION_SEED`
- Python：`CIPHERTEXT_DESIGN`
- Python：五个实验维度
- Python：`SAMPLES`、`PRESAMPLES`、`GAIN_DB`
- Makefile：参数集源码目录和输出文件名
- README：当前状态、命令和存储规模

建议增加自动检查脚本，至少断言：

```text
len(chosen_u_raw) == CHOSEN_CIPHERTEXT_COUNT
len(chosen_v_target_raw) == CHOSEN_CIPHERTEXT_COUNT
len(chosen_v_tail_raw) == CHOSEN_CIPHERTEXT_COUNT
C constants == Python constants
firmware info == Python expected_info
all ACK labels == decode_capture_index(capture_index)
```

## 18. 论文复现注意事项

为了公平比较 Xu baseline 与 new method，除 codebook 构造本身外，其余条件应尽量保持一致：

- 同一目标板、Husky、探头和位置；
- 同一目标时钟、ADC 时钟、增益和采样窗口；
- 同一测试密钥银行；
- 同一 key/polynomial 顺序；
- 同一重复次数；
- 同一预处理与分类器；
- 明确报告两种方法的密文数量不同；
- 同时比较总 traces、每个条件 traces 和总采集时间；
- 把方法改进带来的信息收益与单纯增加密文数的收益分开报告。

如果为了统计稳定性修改 repetition count，应为两个方法同时修改，并重新计算总数据量和
capture index 映射。若改变 samples 或 presamples，应新建输出目录，避免与旧波形混合。

## 19. 下一步建议

按依赖顺序，当前最合理的工作是：

1. 以 `../mkm4` 的可工作 STM32F4 平台层为参照，统一本目录 HAL 与公共密码学依赖；
2. 从可信 Git 源恢复 512/1024 的符号链接或等价构建映射；
3. 让三个 `new_method` 固件全部构建并逐个完成 smoke test；
4. 从 CSV 的 `original` 15 条记录实现真正的三个 Xu 固件；
5. 更新 Xu Python 维度和设计标识；
6. 编写自动一致性检查，阻止 zero-tail 文件误放入 Xu 目录；
7. 再开始大规模对照采集。

在第 4 步完成前，`Xu_method` 目录只能作为文件结构模板，不能作为论文实验数据来源。
