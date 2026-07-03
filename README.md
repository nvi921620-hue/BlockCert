# BlockCert – Hệ thống xác thực văn bằng Blockchain

**Đề tài tốt nghiệp** · Trường Đại học Kiên Giang · Khoa TTTT  
**Sinh viên:** Nguyễn Thúy Vi · MSSV: 22082006173

---

## Kiến trúc Hybrid On-chain & Off-chain

```
Off-chain (MySQL + IPFS)          On-chain (Sepolia)
────────────────────               ──────────────────
Thông tin sinh viên     SHA-256   Hash bất biến
Bảng điểm chi tiết  ──────────►  IPFS CID
File PDF văn bằng                 Lịch sử giao dịch
```

## Stack kỹ thuật

| Thành phần | Công nghệ |
|---|---|
| Blockchain | Ethereum **Sepolia Testnet** |
| Smart Contract | **Solidity** 0.8.20 |
| Ký số | **MetaMask** (Private Key) |
| Off-chain DB | **MySQL** 8.0 |
| Off-chain Files | **IPFS** qua Pinata |
| Backend API | **PHP** 8.1+ (không framework) |
| Frontend | HTML5 · Vanilla JS · CSS |

## Cấu trúc thư mục

```
blockcert/
├── contracts/CertRegistry.sol     ← Smart Contract Solidity
├── migrations/                     ← Truffle deploy scripts
├── truffle-config.js               ← Config deploy Sepolia
├── database.sql                    ← MySQL schema
├── backend/
│   ├── index.php                   ← PHP Router
│   ├── .env                        ← Cấu hình (KHÔNG commit!)
│   ├── .env.example
│   ├── .htaccess
│   ├── config/app.php + database.php
│   ├── helpers/jwt.php + ethereum.php + ipfs.php
│   └── api/auth.php + certs.php
└── frontend/
    ├── index.html                  ← Trang chủ
    ├── nha-truong.html             ← Admin portal
    ├── sinh-vien.html              ← Student portal
    ├── nha-tuyen-dung.html         ← Verifier (public)
    └── js/api.js                   ← Shared API client
```

## Hướng dẫn cài đặt

### Bước 1: MySQL
```bash
mysql -u root -p < database.sql
```

### Bước 2: Cấu hình .env
```bash
cd backend
cp .env.example .env
# Điền DB_USER, DB_PASS
```

### Bước 3: Lấy Sepolia ETH (miễn phí)
- Tạo ví MetaMask
- Lấy test ETH: https://sepoliafaucet.com hoặc https://faucet.sepolia.dev

### Bước 4: Deploy Smart Contract lên Sepolia
```bash
npm install -g truffle
npm install @truffle/hdwallet-provider
truffle migrate --network sepolia
```
Copy địa chỉ contract vào `.env`:
```
ETH_CONTRACT_ADDRESS=0x...
ETH_FROM_ADDRESS=0x...  (địa chỉ MetaMask)
ETH_PRIVATE_KEY=0x...   (private key MetaMask)
```

### Bước 5: Cấu hình IPFS (Pinata)
- Đăng ký: https://pinata.cloud (free 1GB)
- Tạo API Key → lấy JWT Token
- Điền vào `.env`: `IPFS_PINATA_JWT=...`

### Bước 6: Cài Node.js + ethers.js (để ký giao dịch)
```bash
npm install -g ethers
# Kiểm tra: node -e "require('ethers')"
```

### Bước 7: Chạy PHP server
```bash
# Dùng XAMPP: copy vào htdocs/blockcert/
# Truy cập: http://localhost/blockcert/frontend/

# Hoặc PHP built-in:
cd backend && php -S localhost:8000 index.php
```

## Tài khoản mặc định

| Vai trò | Username | Password |
|---|---|---|
| Nhà trường (Admin) | admin | 123456 |
| Sinh viên 1 | 22082006173 | 123456 |
| Sinh viên 2 | 22082006024 | 123456 |

## Quy trình Hybrid cốt lõi

1. Admin điền thông tin + bảng điểm → lưu **MySQL** (Off-chain)
2. Backend tính **SHA-256** hash của snapshot JSON
3. Backend tải metadata lên **IPFS** qua Pinata → nhận CID
4. Backend ký giao dịch bằng **MetaMask private key**
5. Giao dịch ghi **hash + CID** lên **Sepolia Blockchain** (On-chain)
6. Nhà tuyển dụng nhập ID → backend lấy data MySQL, tính lại hash, **so khớp với hash on-chain**
7. Nếu khớp: ✅ HỢP LỆ · Nếu không khớp: ⚠ CÓ THỂ BỊ CAN THIỆP

## API Endpoints

| Method | Path | Mô tả | Auth |
|---|---|---|---|
| POST | /auth/login | Đăng nhập | ✗ |
| POST | /auth/change-password | Đổi mật khẩu | ✓ |
| GET | /certs | Danh sách | ✓ |
| POST | /certs | Cấp bằng mới | Admin |
| GET | /certs/:id | Chi tiết | ✓ |
| PUT | /certs/:id | Cập nhật | Admin |
| PATCH | /certs/:id/revoke | Thu hồi | Admin |
| PATCH | /certs/:id/restore | Khôi phục | Admin |
| GET | /certs/:id/history | Lịch sử | ✓ |
| GET | /certs/verify/:id | Xác thực công khai | ✗ |
| GET | /certs/admin/stats | Thống kê | Admin |

## Lưu ý bảo mật

- ❌ KHÔNG commit file `.env` lên Git
- ❌ KHÔNG dùng private key ví thật (chỉ dùng ví test)
- ✅ Đổi `JWT_SECRET` thành chuỗi random 64 ký tự
- ✅ Xóa `verify_blockchain.php` và `test_*.php` sau khi test
