import numpy as np
import openfhe as fhe

rng = np.random.default_rng(42)
X = rng.integers(0, 10, size=(4, 4)).astype(np.int64)          # 4x4 输入
# 卷积核系数取自 {-3,-2,-1,1,2,3} (避开 0, 因为 0 系数会使某些 FHE 库把
# 全零乘法结果判定为"透明密文"而拒绝, 这是实现层面的细节, 与本文探讨的
# "旋转次数"问题无关)
K = rng.choice([-3, -2, -1, 1, 2, 3], size=(3, 3)).astype(np.int64)

print("输入 X =\n", X)
print("卷积核 K =\n", K)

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

params = fhe.CCParamsBFVRNS()
params.SetPlaintextModulus(65537)
params.SetMultiplicativeDepth(2)
cc = fhe.GenCryptoContext(params)
cc.Enable(fhe.PKE)
cc.Enable(fhe.KEYSWITCH)
cc.Enable(fhe.LEVELEDSHE)

kp = cc.KeyGen()
cc.EvalMultKeyGen(kp.secretKey)
# 需要用到的全部旋转量: 朴素法 {1,2,4,5,6,8,9,10}, BSGS法 {1,2,4,8}
cc.EvalRotateKeyGen(kp.secretKey, [1, 2, 4, 5, 6, 8, 9, 10])

flat = X.flatten().tolist()                 # 行优先展平, 长度16 (自动补零到 batch size)
pt_in = cc.MakePackedPlaintext(flat)
ctxt_in = cc.Encrypt(kp.publicKey, pt_in)    # 单个密文, 打包全部16个输入元素

rot_counter = {"count": 0}
def rotate_and_count(ctxt, k):
    if k == 0:
        return ctxt
    rot_counter["count"] += 1
    return cc.EvalRotate(ctxt, k)

def scalar_pt(c):
    return cc.MakePackedPlaintext([int(c)])   # 标量会自动广播到整个明文长度? 需显式填充见下

def scalar_plain_vec(c, n=16):
    return cc.MakePackedPlaintext([int(c)] * n)

OUT_SLOTS = [0, 1, 4, 5]   # flat(oi,oj)=oi*4+oj, oi,oj∈{0,1}

def decode_outputs(ctxt):
    pt = cc.Decrypt(ctxt, kp.secretKey)
    pt.SetLength(16)
    vals = pt.GetPackedValue()
    # BFV 明文模数下的有符号数还原 (t=65537, 取值范围 [-(t-1)/2, (t-1)/2])
    t = 65537
    def to_signed(v):
        v = v % t
        return v - t if v > t // 2 else v
    vals = [to_signed(v) for v in vals]
    return np.array([[vals[0], vals[1]],
                      [vals[4], vals[5]]], dtype=np.int64)

# 朴素法: 9 项逐项旋转累加 
rot_counter["count"] = 0
acc_naive = None
for di in range(3):
    for dj in range(3):
        s = di * 4 + dj
        coeff = int(K[di, dj])
        rotated = rotate_and_count(ctxt_in, s)
        pt_scalar = scalar_plain_vec(coeff)
        term = cc.EvalMult(rotated, pt_scalar)
        acc_naive = term if acc_naive is None else cc.EvalAdd(acc_naive, term)

rotations_naive = rot_counter["count"]
Y_naive = decode_outputs(acc_naive)
print("\n[朴素法] 使用旋转次数 =", rotations_naive)
print("[朴素法] 解密输出 =\n", Y_naive)
print("[朴素法] 与明文结果一致:", np.array_equal(Y_naive, Y_ref))

# BSGS(行/列分解)优化法: 4 次旋转 
rot_counter["count"] = 0

# baby steps: 只做列内位移 dj = 0,1,2 (对 ctxt_in 旋转, 复用于所有 di)
baby = {}
for dj in range(3):
    baby[dj] = rotate_and_count(ctxt_in, dj)     # dj=0 不计入旋转

# 对每个 di, 用明文kernel系数把三个 baby 密文线性组合 (只需 明文乘 + 密文加, 无新旋转)
T = {}
for di in range(3):
    acc = None
    for dj in range(3):
        coeff = int(K[di, dj])
        pt_scalar = scalar_plain_vec(coeff)
        term = cc.EvalMult(baby[dj], pt_scalar)
        acc = term if acc is None else cc.EvalAdd(acc, term)
    T[di] = acc

# giant steps: 只需把 T[di] 按行偏移 di*4 = 0,4,8 旋转后累加
acc_bsgs = None
for di in range(3):
    g = di * 4
    rotated = rotate_and_count(T[di], g)          # g=0 不计入旋转
    acc_bsgs = rotated if acc_bsgs is None else cc.EvalAdd(acc_bsgs, rotated)

rotations_bsgs = rot_counter["count"]
Y_bsgs = decode_outputs(acc_bsgs)
print("\n[BSGS优化法] 使用旋转次数 =", rotations_bsgs)
print("[BSGS优化法] 解密输出 =\n", Y_bsgs)
print("[BSGS优化法] 与明文结果一致:", np.array_equal(Y_bsgs, Y_ref))

# 理论下界对比
d = 9  # 3x3 kernel 对应 9 个非零抽头
theoretical_min = int(np.ceil(2 * np.sqrt(d))) - 2
print(f"\n理论旋转次数下界 (BSGS, d={d} 个抽头): 2*sqrt({d}) - 2 = {theoretical_min}")
print(f"朴素法旋转次数: {rotations_naive}   (= d-1 = {d-1})")
print(f"BSGS优化法旋转次数: {rotations_bsgs}")
print("是否达到理论最小值:", rotations_bsgs == theoretical_min)
