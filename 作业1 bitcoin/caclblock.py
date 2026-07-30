"""
原始区块/交易数据分析工具
支持 SegWit 交易 (BIP 144 序列化格式)
SegWit 格式: version | marker(00) | flag(01) | inputs | outputs | witness | locktime
"""
import hashlib
from datetime import datetime

# ========== 目标 TxID 搜索（硬编码） ==========
TARGET_TXID = "f24b785bdd15c9c2ec9e98dd39fd3f7049d41cd5ebc7104ffe758b3c02c56c33"
found_tx = None  # 存储匹配到的交易数据


def read_varint(data, offset):
    """读取 VarInt，返回 (值, 占用字节数)"""
    if offset >= len(data):
        return 0, 0
    first = data[offset]
    if first < 0xfd:
        return first, 1
    elif first == 0xfd:
        return int.from_bytes(data[offset+1:offset+3], 'little'), 3
    elif first == 0xfe:
        return int.from_bytes(data[offset+1:offset+5], 'little'), 5
    else:
        return int.from_bytes(data[offset+1:offset+9], 'little'), 9


def parse_script_type(script_bytes):
    """识别输出脚本类型"""
    if len(script_bytes) == 0:
        return "空脚本"
    first = script_bytes[0]
    # OP_RETURN
    if first == 0x6a:
        if len(script_bytes) == 1:
            return "OP_RETURN (可证明烧毁)"
        push_len = script_bytes[1]
        if push_len + 2 <= len(script_bytes):
            data = script_bytes[2:2+push_len]
            try:
                text = data.decode('ascii')
                if text.isprintable():
                    return f"OP_RETURN 文本: '{text}'"
            except:
                pass
            return f"OP_RETURN 数据 ({push_len}B): {data.hex()[:50]}"
        return f"OP_RETURN ({len(script_bytes)}B)"
    # P2WPKH
    if first == 0x00 and len(script_bytes) == 22 and script_bytes[1] == 0x14:
        return f"P2WPKH: {script_bytes[2:].hex()}"
    # P2WSH
    if first == 0x00 and len(script_bytes) == 34 and script_bytes[1] == 0x20:
        return f"P2WSH: {script_bytes[2:].hex()}"
    # P2TR
    if first == 0x51 and len(script_bytes) == 34 and script_bytes[1] == 0x20:
        return f"P2TR: {script_bytes[2:].hex()}"
    # P2PKH
    if first == 0x76 and len(script_bytes) == 25:
        return f"P2PKH: {script_bytes[3:23].hex()}"
    # P2SH
    if first == 0xa9 and len(script_bytes) == 23:
        return f"P2SH: {script_bytes[2:22].hex()}"
    return f"非标准脚本 ({len(script_bytes)}B): {script_bytes.hex()[:40]}"


def parse_coinbase_script(script_bytes):
    """解析 Coinbase 输入脚本 (BIP34 区块高度 + 任意数据)"""
    parts = []
    offset = 0
    while offset < len(script_bytes):
        if 0 < script_bytes[offset] <= 0x4b:  # push opcode
            push_len = script_bytes[offset]
            offset += 1
            if offset + push_len <= len(script_bytes):
                data = script_bytes[offset:offset+push_len]
                offset += push_len
                try:
                    text = data.decode('ascii')
                    if all(c.isprintable() or c in '\x00' for c in text):
                        parts.append(f"'{text}'")
                        continue
                except:
                    pass
                # 数字 (小端序)
                if push_len <= 4:
                    val = int.from_bytes(data, 'little')
                    parts.append(f"height={val}")
                    continue
                parts.append(f"0x{data.hex()}")
            else:
                break
        else:
            parts.append(f"OP(0x{script_bytes[offset]:02x})")
            offset += 1
    return " ".join(parts) if parts else script_bytes.hex()


# ========== 读取二进制文件 ==========
with open("raw", "rb") as f:
    block_data = f.read()

print(f" 文件总字节数: {len(block_data):,}")
print()

# ===================================================================
# 区块头 (80 字节)
# ===================================================================
header = block_data[:80]

print("=" * 65)
print("  区 块 头  (80 bytes)")
print("=" * 65)

version = int.from_bytes(header[0:4], 'little')
print(f"  版本 (4B):              {version}  (0x{version:08x})")

prev_hash = header[4:36][::-1].hex()
print(f"  前一区块哈希 (32B):     {prev_hash}")

merkle_root = header[36:68][::-1].hex()
print(f"  Merkle Root (32B):      {merkle_root}")

timestamp = int.from_bytes(header[68:72], 'little')
dt = datetime.fromtimestamp(timestamp)
print(f"  时间戳 (4B):            {timestamp}  →  {dt}")

bits = int.from_bytes(header[72:76], 'little')
print(f"  难度 bits (4B):         0x{bits:08x}")

nonce = int.from_bytes(header[76:80], 'little')
print(f"  Nonce (4B):             0x{nonce:08x}")

hash1 = hashlib.sha256(header).digest()
hash2 = hashlib.sha256(hash1).digest()
block_hash = hash2[::-1].hex()
print(f"  ─────────────────────────────")
print(f"  区块哈希 (SHA256²):     {block_hash}")

# ===================================================================
# 交易数量
# ===================================================================
offset = 80
tx_count, vlen = read_varint(block_data, offset)
offset += vlen

print(f"\n{'='*65}")
print(f"  交 易 总 数: {tx_count}")
print(f"{'='*65}")

# ===================================================================
# 逐笔解析
# ===================================================================
total_inputs = 0
total_outputs = 0
segwit_count = 0
coinbase_count = 0

for tx_idx in range(tx_count):
    tx_start = offset

    # --- 版本 ---
    if offset + 4 > len(block_data):
        print(f"\n❌ 交易 #{tx_idx+1}: 数据不完整")
        break
    tx_version = int.from_bytes(block_data[offset:offset+4], 'little')
    offset += 4

    # --- SegWit 检测 ---
    has_witness = False
    if offset + 2 <= len(block_data):
        if block_data[offset] == 0x00 and block_data[offset+1] == 0x01:
            has_witness = True
            segwit_count += 1
            offset += 2

    # --- 输入 ---
    in_count, vlen = read_varint(block_data, offset)
    offset += vlen
    if in_count == 0 and not (tx_idx == 0):  # coinbase 可以有0输入? 不，coinbase 总是 1 输入
        print(f"\n⚠️  交易 #{tx_idx+1}: 0个输入, 偏移可能错位！offset={offset}")
        break

    inputs = []
    is_coinbase = False

    for i in range(in_count):
        prev_tx = block_data[offset:offset+32]
        offset += 32
        prev_vout = int.from_bytes(block_data[offset:offset+4], 'little')
        offset += 4

        script_len, vlen = read_varint(block_data, offset)
        offset += vlen
        in_script = block_data[offset:offset+script_len]
        offset += script_len

        sequence = int.from_bytes(block_data[offset:offset+4], 'little')
        offset += 4

        if prev_tx == bytes(32) and prev_vout == 0xffffffff:
            is_coinbase = True
            coinbase_count += 1

        inputs.append({
            'txid': prev_tx[::-1].hex(),
            'vout': prev_vout,
            'script': in_script,
            'sequence': sequence,
            'is_coinbase': is_coinbase,
        })

    # --- 输出 ---
    out_count, vlen = read_varint(block_data, offset)
    offset += vlen
    outputs = []

    for i in range(out_count):
        amount = int.from_bytes(block_data[offset:offset+8], 'little')
        offset += 8

        script_len, vlen = read_varint(block_data, offset)
        offset += vlen
        out_script = block_data[offset:offset+script_len]
        offset += script_len

        outputs.append({'amount': amount, 'script': out_script})

    # --- Witness (BIP 144: witness 在 outputs 之后, locktime 之前!) ---
    witnesses = []
    if has_witness:
        for i in range(in_count):
            w_count, vlen = read_varint(block_data, offset)
            offset += vlen
            w_items = []
            for j in range(w_count):
                item_len, vlen = read_varint(block_data, offset)
                offset += vlen
                item = block_data[offset:offset+item_len]
                offset += item_len
                w_items.append(item)
            witnesses.append(w_items)

    # --- Locktime (在 witness 之后) ---
    locktime = int.from_bytes(block_data[offset:offset+4], 'little')
    offset += 4

    tx_end = offset
    tx_bytes = block_data[tx_start:tx_end]

    # --- 计算 TxID (不含 witness 的 SHA256²) ---
    # 对 SegWit: txid = SHA256²(version | inputs | outputs | locktime)
    # 也就是不含 marker/flag 和 witness
    if has_witness:
        # 重建不含 witness 的交易数据
        legacy_parts = [block_data[tx_start:tx_start+4]]  # version
        # 跳过 2 字节 marker+flag — 它们不在 legacy 格式里
        after_version = tx_start + 6  # 4(version) + 2(marker+flag)
        # inputs + outputs + locktime (locktime 在 buffer 的最后4字节)
        # 实际: from after_version to tx_end, 但需要跳过 witness 部分
        # 简化: version + inputs + outputs + locktime
        # 我们需要手动重建
        legacy_data = bytearray()
        legacy_data.extend(block_data[tx_start:tx_start+4])  # version

        # inputs
        in_buf_offset = tx_start + 6  # skip version + segwit marker
        in_count2, vlen2 = read_varint(block_data, in_buf_offset)
        legacy_data.extend(block_data[in_buf_offset:in_buf_offset+vlen2])  # input count varint
        in_buf_offset += vlen2
        for _ in range(in_count2):
            legacy_data.extend(block_data[in_buf_offset:in_buf_offset+32])  # txid
            in_buf_offset += 32
            legacy_data.extend(block_data[in_buf_offset:in_buf_offset+4])  # vout
            in_buf_offset += 4
            slen, svlen = read_varint(block_data, in_buf_offset)
            legacy_data.extend(block_data[in_buf_offset:in_buf_offset+svlen+slen])  # script_len + script
            in_buf_offset += svlen + slen
            legacy_data.extend(block_data[in_buf_offset:in_buf_offset+4])  # sequence
            in_buf_offset += 4

        # outputs
        out_count2, ovlen = read_varint(block_data, in_buf_offset)
        legacy_data.extend(block_data[in_buf_offset:in_buf_offset+ovlen])
        in_buf_offset += ovlen
        for _ in range(out_count2):
            legacy_data.extend(block_data[in_buf_offset:in_buf_offset+8])  # amount
            in_buf_offset += 8
            slen, svlen = read_varint(block_data, in_buf_offset)
            legacy_data.extend(block_data[in_buf_offset:in_buf_offset+svlen+slen])
            in_buf_offset += svlen + slen

        # locktime is the last 4 bytes of the tx
        legacy_data.extend(block_data[tx_end-4:tx_end])

        tx_hash = hashlib.sha256(hashlib.sha256(bytes(legacy_data)).digest()).digest()
    else:
        tx_hash = hashlib.sha256(hashlib.sha256(tx_bytes).digest()).digest()

    txid = tx_hash[::-1].hex()

    # --- 检查是否匹配目标 TxID ---
    if txid == TARGET_TXID and found_tx is None:
        found_tx = {
            'idx': tx_idx,
            'version': tx_version,
            'inputs': inputs,
            'outputs': outputs,
            'witnesses': witnesses,
            'locktime': locktime,
            'size': tx_end - tx_start,
            'is_coinbase': is_coinbase,
            'has_witness': has_witness,
            'txid': txid,
        }

    # ================================================================
    # 打印交易详情（仅前 2 笔）
    # ================================================================
    if tx_idx < 2:
        tag = "COINBASE" if is_coinbase else ""
        seg_tag = " [SegWit]" if has_witness else ""
        print(f"\n{'─'*65}")
        print(f" 交易 #{tx_idx+1}  {tag}{seg_tag}  ({tx_end - tx_start} bytes)")
        print(f"{'─'*65}")
        print(f"  版本: {tx_version}")

        # 输入
        for i, inp in enumerate(inputs):
            if inp['is_coinbase']:
                print(f"\n    输入 #{i+1}: ⚡ COINBASE — 新币生成")
                print(f"     脚本: {parse_coinbase_script(inp['script'])}")
            else:
                print(f"\n   输入 #{i+1}:")
                print(f"     前一笔 TxID:  {inp['txid']}")
                print(f"     前一笔 vout:  {inp['vout']}")
                s = inp['script'].hex()
                if len(s) <= 100:
                    print(f"     解锁脚本:     {s}")
                else:
                    print(f"     解锁脚本:     {s[:80]}...")
            print(f"     Sequence:     0x{inp['sequence']:08x}")

        # 输出
        total_out = 0
        for i, out in enumerate(outputs):
            total_out += out['amount']
            btc = out['amount'] / 100_000_000
            print(f"\n   输出 #{i+1}: {out['amount']:>15,} sats  =  {btc:.8f} tBTC")
            s = out['script'].hex()
            if len(s) <= 100:
                print(f"     锁定脚本:     {s}")
            else:
                print(f"     锁定脚本:     {s[:80]}...")
            print(f"     类型:         {parse_script_type(out['script'])}")

        # Witness
        if witnesses:
            for i, w_items in enumerate(witnesses):
                print(f"\n   Witness #{i+1}: {len(w_items)} 个元素")
                for j, item in enumerate(w_items):
                    if len(item) <= 64:
                        print(f"     [{j}] ({len(item)}B) {item.hex()}")
                    else:
                        print(f"     [{j}] ({len(item)}B) {item[:20].hex()}...{item[-20:].hex()}")

        print(f"\n  ────────────────────────────")
        print(f"  锁定时间:     {locktime}")
        print(f"  输出合计:     {total_out:,} sats")
        print(f"   TxID:      {txid}")

    total_inputs += in_count
    total_outputs += out_count

# ===================================================================
# 目标 TxID 搜索结果
# ===================================================================
print(f"\n{'='*65}")
print(f" 目 标 TxID 搜 索")
print(f"{'='*65}")
print(f"  搜索 TxID: {TARGET_TXID}")

if found_tx:
    tx = found_tx
    tag = "COINBASE" if tx['is_coinbase'] else ""
    seg_tag = " [SegWit]" if tx['has_witness'] else ""
    print(f"   找到!  位于交易 #{tx['idx']+1}  {tag}{seg_tag}  ({tx['size']} bytes)")
    print(f"\n{'─'*65}")
    print(f" 交易 #{tx['idx']+1}  详情")
    print(f"{'─'*65}")
    print(f"  版本: {tx['version']}")

    for i, inp in enumerate(tx['inputs']):
        if inp['is_coinbase']:
            print(f"\n    输入 #{i+1}:  COINBASE — 新币生成")
            print(f"     脚本: {parse_coinbase_script(inp['script'])}")
        else:
            print(f"\n   输入 #{i+1}:")
            print(f"     前一笔 TxID:  {inp['txid']}")
            print(f"     前一笔 vout:  {inp['vout']}")
            s = inp['script'].hex()
            if len(s) <= 100:
                print(f"     解锁脚本:     {s}")
            else:
                print(f"     解锁脚本:     {s[:80]}...")
        print(f"     Sequence:     0x{inp['sequence']:08x}")

    total_out = 0
    for i, out in enumerate(tx['outputs']):
        total_out += out['amount']
        btc = out['amount'] / 100_000_000
        print(f"\n   输出 #{i+1}: {out['amount']:>15,} sats  =  {btc:.8f} tBTC")
        s = out['script'].hex()
        if len(s) <= 100:
            print(f"     锁定脚本:     {s}")
        else:
            print(f"     锁定脚本:     {s[:80]}...")
        print(f"     类型:         {parse_script_type(out['script'])}")

    if tx['witnesses']:
        for i, w_items in enumerate(tx['witnesses']):
            print(f"\n    Witness #{i+1}: {len(w_items)} 个元素")
            for j, item in enumerate(w_items):
                if len(item) <= 64:
                    print(f"     [{j}] ({len(item)}B) {item.hex()}")
                else:
                    print(f"     [{j}] ({len(item)}B) {item[:20].hex()}...{item[-20:].hex()}")

    print(f"\n  ────────────────────────────")
    print(f"  锁定时间:     {tx['locktime']}")
    print(f"  输出合计:     {total_out:,} sats")
    print(f"   TxID:      {tx['txid']}")
else:
    print(f"  ❌ 未找到该 TxID 对应的交易")

# ===================================================================
# 总结
# ===================================================================
print(f"\n{'='*65}")
print(f" 解 析 总 结")
print(f"{'='*65}")
print(f"  区块哈希:       {block_hash}")
print(f"  时间戳:         {datetime.fromtimestamp(timestamp)}")
print(f"  交易总数:       {tx_count}")
print(f"  其中 Coinbase:  {coinbase_count}")
print(f"  其中 SegWit:    {segwit_count}")
print(f"  总输入数:       {total_inputs}")
print(f"  总输出数:       {total_outputs}")
print(f"  区块大小:       {len(block_data):,} bytes")
print(f"  解析到偏移:     {offset} / {len(block_data)}")
if offset == len(block_data):
    print(f"   完全解析, 无剩余字节")
elif offset < len(block_data):
    print(f"   剩余 {len(block_data) - offset} 字节")
print(f"{'='*65}")
