#!/usr/bin/env node
// eth_signer.js – Ký Ethereum transaction EIP-155 bằng ethers.js
// Input: đọc từ stdin (JSON) để tránh vấn đề escape trên Windows
// Output JSON: { rawTx } hoặc { error }

const { ethers } = require('ethers');

(async () => {
  try {
    // Đọc từ stdin thay vì argv để tránh lỗi JSON escape trên Windows
    let raw = '';
    process.stdin.setEncoding('utf8');

    await new Promise((resolve, reject) => {
      process.stdin.on('data', chunk => raw += chunk);
      process.stdin.on('end', resolve);
      process.stdin.on('error', reject);
      // Timeout nếu không có stdin
      setTimeout(resolve, 3000);
    });

    // Fallback: thử argv[2] nếu stdin rỗng
    if (!raw.trim() && process.argv[2]) {
      raw = process.argv[2];
    }

    if (!raw.trim()) {
      process.stdout.write(JSON.stringify({ error: 'Không nhận được input JSON' }));
      process.exit(1);
    }

    const input = JSON.parse(raw.trim());
    const { nonce, gasPrice, gasLimit, to, data, chainId, privateKey } = input;

    if (!privateKey || !to || !data) {
      process.stdout.write(JSON.stringify({ error: 'Thiếu tham số: privateKey, to, data' }));
      process.exit(1);
    }

    const wallet = new ethers.Wallet(
      privateKey.startsWith('0x') ? privateKey : '0x' + privateKey
    );

    const tx = {
      nonce:    Number(nonce || 0),
      gasPrice: BigInt(gasPrice || 20000000000),
      gasLimit: BigInt(gasLimit || 300000),
      to:       to,
      value:    BigInt(0),
      data:     data,
      chainId:  Number(chainId || 11155111),
      type:     0, // Legacy transaction (không dùng EIP-1559)
    };

    const signedTx = await wallet.signTransaction(tx);
    process.stdout.write(JSON.stringify({ rawTx: signedTx }));
    process.exit(0);

  } catch (e) {
    process.stdout.write(JSON.stringify({ error: e.message }));
    process.exit(1);
  }
})();