from bitcoinlib.wallets import Wallet
import requests
import time

# 1. 打开钱包
w = Wallet('my_signet_wallet')

# 2. 确认余额
balance = w.balance()
print(f"余额: {balance} sats")

# 3. 发送参数
to = "tb1qerzrlxcfu24davlur5sqmgzzgsal6wusda40er"
amount = 500
fee = 30000

print(f"发送 {amount} sats 到 {to}")
print(f"矿工费: {fee} sats")

# 4. 创建交易（不自动广播）
tx = w.send_to(to, amount, fee=fee, broadcast=False)

print(f"\n✅ 交易已创建")
print(f"   TxID: {tx.txid}")
print(f"   原始数据长度: {len(tx.raw_hex()) // 2} 字节")

# 5. 直接用 HTTP POST 广播（mempool）
print("\n正在广播到 mempool...")
url = "https://mempool.space/signet/api/tx"
try:
    response = requests.post(url, data=tx.raw_hex(), timeout=10)
    print(f"   状态码: {response.status_code}")
    if response.status_code == 200:
        print(f"   ✅ 广播成功！TxID: {response.text}")
    else:
        print(f"   ❌ 广播失败: {response.text}")
except Exception as e:
    print(f"   ❌ 请求异常: {e}")

# 6. 再试 blockstream（备用）
print("\n正在广播到 blockstream...")
url2 = "https://blockstream.info/signet/api/tx"
try:
    response = requests.post(url2, data=tx.raw_hex(), timeout=10)
    print(f"   状态码: {response.status_code}")
    if response.status_code == 200:
        print(f"   ✅ 广播成功！TxID: {response.text}")
    else:
        print(f"   ❌ 广播失败: {response.text}")
except Exception as e:
    print(f"   ❌ 请求异常: {e}")

print(f"\n查看: https://mempool.space/signet/tx/{tx.txid}")