from bitcoinlib.wallets import Wallet

# 创建或打开一个名为 'my_signet_wallet' 的 Signet 钱包
w = Wallet.create('my_signet_wallet', network='signet')

# 生成一个新地址
new_address = w.get_key().address
print(f"生成的 Signet 地址: {new_address}")
print(f"钱包信息: {w.info()}")
print(f"钱包密钥: {w.get_key().wif}")