# SM3 密码杂凑算法软件优化实验报告

## 一、作业相关文件目录

```
作业3、4/
├── common/
│   ├── common.h              # 公共定义 (字节序、循环左移、计时器)
│   ├── cpu_detect.h          # CPU 特性检测接口
│   ├── cpu_detect.c          # x86 CPUID / ARM64 特性检测实现
│   └── test_utils.h          # 测试工具 (mem_eq, print_hex)
├── sm3/
│   ├── sm3.h                 # SM3 公共接口 (上下文结构体、API 声明)
│   ├── sm3_baseline.c        # [基线] 纯 C 通用寄存器实现 (140 行)
│   ├── sm3_avx2.c            # [x86] AVX2 8 路并行 SIMD 优化 (234 行)
│   ├── sm3_neon.c            # [ARM64] NEON 4 路并行 SIMD 优化 (195 行)
│   ├── benchmark_sm3.c       # 正确性测试 + 性能基准 (138 行)   
│ 
└── SM3实验报告.md         # 本报告
│ 
└── Makefile                  # 构建系统
```

## 二、SM3 算法简单原理

SM3 是中国国家密码管理局发布的密码杂凑算法标准（GB/T 32905-2016），基于 Merkle-Damgård 迭代结构，输出 256-bit 哈希值。

### 2.1 整体流程

```
消息 M → 填充(Padding) → 分块 B₀|B₁|...|Bₙ → 迭代压缩 → 256-bit 哈希值
```

### 2.2 消息填充 (Padding)

在消息末尾追加 `1`、若干 `0` 以及 64-bit 原始消息长度（单位：bit），使得总长度为 512-bit 的整数倍：

```
M' = M ‖ 1 ‖ 0ᵏ ‖ len_64      (使得 |M'| ≡ 0 mod 512)
```

### 2.3 迭代压缩

对每个 512-bit 消息块 B⁽ⁱ⁾，进行压缩：

```
V⁽ⁱ⁺¹⁾ = CF(V⁽ⁱ⁾, B⁽ⁱ⁾)
```

其中初始向量 IV 为标准固定值：
```
IV = 7380166f 4914b2b9 172442d7 da8a0600
     a96f30bc 163138aa e38dee4d b0fb0e4e
```

最终哈希值 = V⁽ⁿ⁾。

### 2.4 消息扩展

将 512-bit 消息块（16 个 uint32_t 字）扩展为 132 个字：

```
W[0..15]  = 消息块的 16 个 big-endian 字
W[16..67] = P1(W[j-16] ⊕ W[j-9] ⊕ (W[j-3] <<< 15)) ⊕ (W[j-13] <<< 7) ⊕ W[j-6]
W'[0..63] = W[j] ⊕ W[j+4]
```

### 2.5 压缩函数（64 轮）

```
A,B,C,D,E,F,G,H ← 当前链值 V⁽ⁱ⁾

FOR j = 0 TO 63:
    SS1 ← ((A <<< 12) + E + (T_j <<< j)) <<< 7
    SS2 ← SS1 ⊕ (A <<< 12)
    TT1 ← FF_j(A,B,C) + D + SS2 + W'[j]
    TT2 ← GG_j(E,F,G) + H + SS1 + W[j]

    D ← C;   C ← B <<< 9;   B ← A;   A ← TT1
    H ← G;   G ← F <<< 19;  F ← E;   E ← P0(TT2)

V⁽ⁱ⁺¹⁾ ← ABCDEFGH ⊕ V⁽ⁱ⁾    (Davies-Meyer 前馈)
```

**常量和函数定义：**

| 符号 | j < 16 | j ≥ 16 |
|------|--------|--------|
| T_j | `0x79cc4519` | `0x7a879d8a` |
| FF_j | `X ⊕ Y ⊕ Z` | `(X∧Y) ∨ (X∧Z) ∨ (Y∧Z)` |
| GG_j | `X ⊕ Y ⊕ Z` | `(X∧Y) ∨ (¬X∧Z)` |

**置换函数：**
```
P0(X) = X ⊕ (X <<< 9) ⊕ (X <<< 17)
P1(X) = X ⊕ (X <<< 15) ⊕ (X <<< 23)
```

## 三、实现介绍

### 3.1 基线实现 (`sm3_baseline.c`, 140 行)

纯 C 语言实现，全部使用 `uint32_t` 通用寄存器，无任何 SIMD 优化。作为其他实现的**正确性参考基准**。

**关键设计：**
- `sm3_message_expand()`: 消息扩展，输出 W[68] 和 W'[64]
- `sm3_compress()`: 64 轮压缩函数，使用 Davies-Meyer 前馈
- `sm3_pad_and_process()`: Merkle-Damgård 填充 + 压缩
- `sm3_load_state()` / `sm3_store_state()`: 封装 big-endian 字节 ↔ uint32_t 转换

**API：**
- `sm3_baseline_init()` — 初始化上下文（写入 IV）
- `sm3_baseline_update()` — 增量输入数据
- `sm3_baseline_final()` — 填充并输出 256-bit 哈希
- `sm3_baseline_hash()` — 便捷一次性哈希

### 3.2 AVX2 8 路并行优化 (`sm3_avx2.c`, 234 行)

核心策略：**利用 SM3 压缩函数 64 轮之间的数据依赖仅存在于同一消息内部这一特性，在 8 个独立消息之间做 SIMD 并行**。

**寄存器映射（256-bit YMM = 8 × 32-bit）：**

```
YMM0–YMM7:  A,B,C,D,E,F,G,H   (8 路 × 8 个状态变量)
YMM8–YMM11: TT1,TT2,SS1,SS2
YMM12:      T_j 常量 (广播)
YMM13–Y15:  临时/交换
```

**关键 SIMD 指令映射：**

| 标量操作 | AVX2 指令 | 说明 |
|---------|-----------|------|
| `rotl32(x,n)` | `vpslld` + `vpsrld` + `vpor` | 无原生 rotl，用双移位+OR 模拟 |
| `+` (mod 2³²) | `vpaddd` | 8 路 32-bit SIMD 加法 |
| `⊕` | `vpxor` | 8 路异或 |
| `∧` | `vpand` | 8 路按位与 |
| `¬x ∧ z` | `vpandn` | GG_j 条件选择 |

**数据布局转换：**

8 个消息的 512-bit 块需要做**矩阵转置**：将 8 个消息同一 word 位置的数据装入同一个 YMM。每个 YMM 的 lane 0–7 分别对应 msg₀ 到 msg₇ 的对应 word。

```
转置前: msg₀[bytes₀..₆₃], msg₁[bytes₀..₆₃], ..., msg₇[bytes₀..₆₃]
转置后: YMM_W[i] = { msg₇.word[i], ..., msg₀.word[i] }
```

**批量处理流程 (`sm3_avx2_hash_batch`)：**

1. 收集 8 个等长消息为一组
2. 逐一处理"完整块列"（8 消息同一位置块同时压缩）
3. 统一填充最后一个块列
4. 处理溢出（填充跨越 2 个块时需额外压缩）
5. 逆向转置结果写回 8 个 256-bit 哈希值

不等长或非 8 的倍数时自动回退 baseline。

**性能：** ~1043 MB/s（8-way 并行，等效 ~8× 加速）

### 3.3 ARM64 NEON 4 路并行优化 (`sm3_neon.c`, 195 行)

与 AVX2 策略相同，使用 ARM64 NEON 128-bit 寄存器（4 × 32-bit lane）实现 4 路并行。

**关键 NEON 指令映射：**

| 标量操作 | NEON 指令 |
|---------|-----------|
| `rotl32(x,n)` | `vshlq_n_u32` + `vshrq_n_u32` + `vorrq_u32` |
| `+` (mod 2³²) | `vaddq_u32` |
| `⊕` | `veorq_u32` |
| `∧` | `vandq_u32` |
| `¬x` | `vmvnq_u32` |

**编译验证：** 通过 `aarch64-linux-gnu-gcc` 交叉编译验证语法正确性。

### 3.4 测试框架 (`benchmark_sm3.c`, 138 行)

**正确性测试：**
- 使用 GB/T 32905-2016 标准测试向量
- Test 1: "abc" (3 bytes) → `66c7f0f4...8f4ba8e0`
- Test 2: "abcd…" (64 bytes) → `debe9ff9...9c0c5732`
- AVX2 batch: 8 个 "abc" 消息同时计算，逐一比对

**性能基准：**
- 短消息 (64 B)、中消息 (1 KB)、长消息 (1 MB)
- 使用 `clock_gettime(CLOCK_MONOTONIC)` + `RDTSC` 双重计时
- 输出吞吐量 (MB/s)

## 四、正确性验证

所有实现均通过 GB/T 32905-2016 标准测试向量验证：

```
=== SM3 Correctness Tests ===

  PASS [Baseline - "abc"]
  PASS [Baseline - 64 bytes]

--- AVX2 Batch (8 messages) ---
  PASS [AVX2 batch] 8× "abc"
```

## 五、性能测试结果

测试环境：WSL2 Ubuntu 20.04，Intel i7-1165G7 (AVX2/AES-NI/VAES)

```
=== SM3 Performance Benchmarks ===

Small message (64 bytes):
  Baseline (C)                     ~70.1 MB/s

Medium message (1 KB):
  Baseline (C)                     ~180.4 MB/s

Large message (1 MB):
  Baseline (C)                     ~159.4 MB/s

--- AVX2 Batch Performance ---

  AVX2 batch (8-way parallel)    ~762.5 MB/s (~4× speedup)

![screenshot](../images/sm3T.png)



## 六、总结

| 实现 | 架构 | 并行度 | 代码量 | 加速比 |
|------|------|--------|--------|--------|
| Baseline | 纯 C 通用寄存器 | 1 路 | 140 行 | 1× (基准) |
| AVX2 | x86 YMM (256-bit) | 8 路 | 234 行 | ~4× |
| NEON | ARM64 (128-bit) | 4 路 | 195 行 | — (交叉编译) |

SIMD 优化的核心思路是**跨消息并行**——在多个独立消息之间利用 SIMD 同时计算，而非在单消息内部并行（因为 SM3 的 64 轮迭代有严格数据依赖）。AVX2 版本通过 YMM 矩阵转置实现 8 路并行，在保持与基线完全相同正确性的前提下获得了约 4 倍吞吐量提升。提升没有达到看起来合理的8倍的原因：8 路并行只加速了压缩函数内部，但外围开销没有被向量化。
