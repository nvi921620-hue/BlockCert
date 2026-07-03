require('dotenv').config();
const HDWalletProvider = require('@truffle/hdwallet-provider');
const https = require('https'); // Thêm thư viện https của Node.js

module.exports = {
  networks: {
    sepolia: {
      provider: () => {
        const privateKey = process.env.ETH_PRIVATE_KEY;
        // Sử dụng một link RPC khác để tránh bị trùng lặp lỗi cũ
        const rpcUrl = "https://ethereum-sepolia-rpc.publicnode.com";

        if (!privateKey) {
          throw new Error("LỖI: Chưa nạp được ETH_PRIVATE_KEY từ file .env!");
        }

        // CẤU HÌNH QUAN TRỌNG: Buộc không sử dụng Proxy
        const agent = new https.Agent({
          keepAlive: true,
          rejectUnauthorized: false // Bỏ qua kiểm tra chứng chỉ nếu mạng bị chặn
        });

        return new HDWalletProvider({
          privateKeys: [privateKey],
          providerOrUrl: rpcUrl,
          // Ép HDWalletProvider dùng Agent sạch không Proxy
          providerOptions: {
            agent: agent
          },
          networkCheckTimeout: 1000000,
        });
      },
      network_id: 11155111,
      gas: 5500000,
      gasPrice: 20000000000, // 20 gwei
      confirmations: 0,      // Không chờ xác nhận để tránh treo Polling
      timeoutBlocks: 1000,   // Tăng thời gian chờ tối đa
      skipDryRun: true,
      disableConfirmationListener: true // Tắt bộ lắng nghe để tránh lỗi PollingBlockTracker
    },

    development: {
      host: '127.0.0.1',
      port: 7545,
      network_id: '*',
    },
  },

  compilers: {
    solc: {
      version: '0.8.20',
      settings: { 
        optimizer: { enabled: true, runs: 200 },
        evmVersion: 'paris'
      }
    }
  }
};