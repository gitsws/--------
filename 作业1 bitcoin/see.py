from bitcoinlib.wallets import Wallet

# 打开钱包
w = Wallet('my_signet_wallet')
w.scan()
# 查看余额
balance = w.balance()
print(f"余额: {balance} sats ({balance/100000000:.8f} BTC)")
print(f"钱包信息: {w.get_key().address}")


# 4. 查看交易历史
txs = w.transactions()
print(f"\n交易数量: {len(txs)}")
for tx in txs:
    print(f"  {tx}")

# 2. 检查UTXO
utxos = w.utxos()
print(f"UTXO数量: {len(utxos)}")

