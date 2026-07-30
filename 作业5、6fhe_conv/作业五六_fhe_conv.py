import numpy as np
from Pyfhel import Pyfhel

rng = np.random.default_rng(42)
X = rng.integers(0, 10, size=(4, 4)).astype(np.int64)      # 4x4 输入
K = rng.choice([-3, -2, -1, 1, 2, 3], size=(3, 3)).astype(np.int64)

print("输入 X =\n", X)
print("卷积核 K =\n", K)

# 明文参考结果 (valid conv, stride=1, 无填充) -> 2x2 输出
def plain_conv2d(X, K):
    H, W = X.shape
    kh, kw = K.shape
    oh, ow = H - kh + 1, W - kw + 1
    out = np.zeros((oh, ow), dtype=np.int64)
    for oi in range(oh):
        for oj in range(ow):
            out[oi, oj] = np.sum(X[oi:oi+kh, oj:oj+kw] * K)
    return out

Y_ref = plain_conv2d(X, K)
print("明文参考卷积结果 Y_ref =\n", Y_ref)

HE = Pyfhel()
HE.contextGen(scheme='bfv', n=2**13, t_bits=20)   # n=8192 个 slot, 足够容纳 16 个元素
HE.keyGen()
HE.rotateKeyGen()

N = 2**13
flat = X.flatten().astype(np.int64)                # 行优先展平, 长度16
pad = np.zeros(N, dtype=np.int64)
pad[:16] = flat
ptxt_in = HE.encodeInt(pad)
ctxt_in = HE.encryptPtxt(ptxt_in)                  # 单个密文, 打包全部16个输入元素

rot_counter = {"count": 0}
def rotate_and_count(ctxt, k):
    """对 ctxt 做旋转 k 次(k 为位移量), 同时记录旋转调用次数(不含 k=0)"""
    if k == 0:
        return ctxt
    rot_counter["count"] += 1
    return HE.rotate(ctxt, k, in_new_ctxt=True)

# 抽取输出所在的4个 slot: flat(oi,oj)=oi*4+oj, oi,oj∈{0,1} -> {0,1,4,5}
OUT_SLOTS = [0, 1, 4, 5]

def decode_outputs(ctxt):
    dec = HE.decryptInt(ctxt)
    return np.array([[dec[0], dec[1]],
                      [dec[4], dec[5]]], dtype=np.int64)

# 9 项逐项旋转累加 
rot_counter["count"] = 0
acc_naive = None
for di in range(3):
    for dj in range(3):
        s = di * 4 + dj
        coeff = int(K[di, dj])
        rotated = rotate_and_count(ctxt_in, s)
        # 明文标量乘法 (乘以 kernel 系数)
        pt_scalar = HE.encodeInt(np.full(N, coeff, dtype=np.int64))
        term = rotated * pt_scalar
        acc_naive = term if acc_naive is None else acc_naive + term

rotations_naive = rot_counter["count"]
Y_naive = decode_outputs(acc_naive)
print("\n[朴素法] 使用旋转次数 =", rotations_naive)
print("[朴素法] 解密输出 =\n", Y_naive)
print("[朴素法] 与明文结果一致:", np.array_equal(Y_naive, Y_ref))

#BSGS(行/列分解)优化法: 4 次旋转
rot_counter["count"] = 0

# --- baby steps: 只做列内位移 dj = 0,1,2 (对输入 ctxt_in 本身旋转,复用于所有 di) ---
baby = {}
for dj in range(3):
    baby[dj] = rotate_and_count(ctxt_in, dj)   # dj=0 时不计入旋转次数

T = {}
for di in range(3):
    acc = None
    for dj in range(3):
        coeff = int(K[di, dj])
        pt_scalar = HE.encodeInt(np.full(N, coeff, dtype=np.int64))
        term = baby[dj] * pt_scalar
        acc = term if acc is None else acc + term
    T[di] = acc   # T[di] 已经等价于 "第 di 行对齐后按kernel系数加权求和" 的结果(未做行间旋转)

acc_bsgs = None
for di in range(3):
    g = di * 4
    rotated = rotate_and_count(T[di], g)   # g=0 时不计入旋转次数
    acc_bsgs = rotated if acc_bsgs is None else acc_bsgs + rotated

rotations_bsgs = rot_counter["count"]
Y_bsgs = decode_outputs(acc_bsgs)
print("\n[BSGS优化法] 使用旋转次数 =", rotations_bsgs)
print("[BSGS优化法] 解密输出 =\n", Y_bsgs)
print("[BSGS优化法] 与明文结果一致:", np.array_equal(Y_bsgs, Y_ref))
d = 9  # 3x3 kernel 对应 9 个非零"对角线"/抽头
theoretical_min = int(np.ceil(2 * np.sqrt(d))) - 2
print(f"\n理论旋转次数下界 (BSGS, d={d} 个抽头): 2*sqrt({d}) - 2 = {theoretical_min}")
print(f"朴素法旋转次数: {rotations_naive}   (= d-1 = {d-1})")
print(f"BSGS优化法旋转次数: {rotations_bsgs}")
print("是否达到理论最小值:", rotations_bsgs == theoretical_min)
