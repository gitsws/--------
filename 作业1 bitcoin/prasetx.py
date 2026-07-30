import hashlib

def read_varint(data, offset):
    first = data[offset]
    if first < 0xfd:
        return first, 1
    elif first == 0xfd:
        return int.from_bytes(data[offset+1:offset+3], 'little'), 3
    elif first == 0xfe:
        return int.from_bytes(data[offset+1:offset+5], 'little'), 5
    else:
        return int.from_bytes(data[offset+1:offset+9], 'little'), 9

def parse_tx(raw_hex):
    data = bytes.fromhex(raw_hex)
    offset = 0
    
    print("="*60)
    print(" 交易原始数据解析")
    print("="*60)
    print(f"原始数据: {raw_hex[:80]}...")
    print(f"总字节数: {len(data)}")
    
    # 1. 版本号
    version = int.from_bytes(data[offset:offset+4], 'little')
    print(f"\n 版本号: {version}")
    offset += 4
    
    # 2. 检测 SegWit 标记
    has_witness = False
    if data[offset] == 0x00 and data[offset+1] == 0x01:
        has_witness = True
        offset += 2
        print(f" SegWit:  是 (标记 0x00 0x01)")
    else:
        print(f" SegWit:  否")
    
    # 3. 输入数量
    in_count, vlen = read_varint(data, offset)
    offset += vlen
    print(f" 输入数量: {in_count}")
    
    inputs = []
    for i in range(in_count):
        txid = data[offset:offset+32][::-1].hex()
        offset += 32
        vout = int.from_bytes(data[offset:offset+4], 'little')
        offset += 4
        script_len, vlen = read_varint(data, offset)
        offset += vlen
        script = data[offset:offset+script_len]
        offset += script_len
        seq = int.from_bytes(data[offset:offset+4], 'little')
        offset += 4
        
        print(f"\n   输入 #{i+1}")
        print(f"     前一笔 TxID: {txid}")
        print(f"     前一笔 vout: {vout}")
        print(f"     解锁脚本长度: {script_len}")
        print(f"     解锁脚本: {script.hex() if script_len > 0 else '(空)'}")
        print(f"     Sequence: 0x{seq:08x}")
        inputs.append({'txid': txid, 'vout': vout, 'script': script, 'seq': seq})
    
    # 4. 输出数量
    out_count, vlen = read_varint(data, offset)
    offset += vlen
    print(f"\n 输出数量: {out_count}")
    
    outputs = []
    total_out = 0
    for i in range(out_count):
        amount = int.from_bytes(data[offset:offset+8], 'little')
        offset += 8
        total_out += amount
        script_len, vlen = read_varint(data, offset)
        offset += vlen
        script = data[offset:offset+script_len]
        offset += script_len
        
        print(f"\n   输出 #{i+1}")
        print(f"     金额: {amount:,} sats ({amount/100000000:.8f} tBTC)")
        print(f"     锁定脚本长度: {script_len}")
        print(f"     锁定脚本: {script.hex()}")
        if len(script) == 22 and script[0] == 0x00 and script[1] == 0x14:
            print(f"     类型: P2WPKH, 公钥哈希: {script[2:].hex()}")
        elif len(script) == 25 and script[0] == 0x76:
            print(f"     类型: P2PKH")
        elif len(script) == 23 and script[0] == 0xa9:
            print(f"     类型: P2SH")
        elif script[0] == 0x6a:
            print(f"     类型: OP_RETURN")
        outputs.append({'amount': amount, 'script': script})
    
    # 5. Witness (如果有)
    if has_witness:
        print(f"\n  Witness 数据:")
        for i in range(in_count):
            w_count, vlen = read_varint(data, offset)
            offset += vlen
            print(f"  输入 #{i+1}: {w_count} 个 Witness 项")
            for j in range(w_count):
                item_len, vlen = read_varint(data, offset)
                offset += vlen
                item = data[offset:offset+item_len]
                offset += item_len
                print(f"    [{j}] 长度 {item_len}B, 数据: {item.hex()[:60]}{'...' if item_len > 60 else ''}")
    
    # 6. 锁定时间
    locktime = int.from_bytes(data[offset:offset+4], 'little')
    print(f"\n 锁定时间: {locktime}")
    offset += 4
    
    # 7. 计算 TxID (不含 Witness)
    if has_witness:
        # 重建不含 Witness 的交易数据用于计算 TxID
        legacy = bytearray(data[:4])  # version
        # 跳过 marker+flag，从输入数量开始
        tmp = 6
        in_count2, vlen2 = read_varint(data, tmp)
        legacy.extend(data[tmp:tmp+vlen2])
        tmp += vlen2
        for _ in range(in_count2):
            legacy.extend(data[tmp:tmp+32])  # txid
            tmp += 32
            legacy.extend(data[tmp:tmp+4])   # vout
            tmp += 4
            slen, svlen = read_varint(data, tmp)
            legacy.extend(data[tmp:tmp+svlen+slen])
            tmp += svlen + slen
            legacy.extend(data[tmp:tmp+4])   # sequence
            tmp += 4
        out_count2, ovlen = read_varint(data, tmp)
        legacy.extend(data[tmp:tmp+ovlen])
        tmp += ovlen
        for _ in range(out_count2):
            legacy.extend(data[tmp:tmp+8])   # amount
            tmp += 8
            slen, svlen = read_varint(data, tmp)
            legacy.extend(data[tmp:tmp+svlen+slen])
            tmp += svlen + slen
        legacy.extend(data[offset-4:offset])  # locktime
        tx_hash = hashlib.sha256(hashlib.sha256(legacy).digest()).digest()
    else:
        tx_hash = hashlib.sha256(hashlib.sha256(data).digest()).digest()
    
    print(f" TxID: {tx_hash[::-1].hex()}")
    print(f"输出合计: {total_out:,} sats")
    print("="*60)


# ============================================================
# 🔧 在这里填入你的交易原始数据
# ============================================================
raw_tx = "01000000000101fde004141092c6b3bd88a8b453a4e7def626219b56778796228c89f09679a1770100000000feffffff0297e2420000000000160014dd6353e39c007ee340203a5b0acdcce48e123791f401000000000000160014c8c43f9b09e2aadeb3fc1d200da042443bfd3b900247304402205793b132f276ead86c842130db979809db4706e8a94207964641ade705f2b336022065d106b1a9cc569827472e65ab3c26bc7b4731a17e36c877672ec65da88e07da012102e94eeefe85b772333b075dad6d9744a2868ada3aea57e666c2c9d08a1b42034466cf0400"

parse_tx(raw_tx)