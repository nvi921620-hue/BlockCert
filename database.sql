-- ============================================================
--  BlockCert – MySQL Schema (Hybrid On-chain & Off-chain)
--  Blockchain : Ethereum Sepolia Testnet
--  Off-chain  : MySQL + IPFS (Pinata)
--  Chạy       : mysql -u root -p < database.sql
-- ============================================================

CREATE DATABASE IF NOT EXISTS blockcert_php
  CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
USE blockcert_php;

-- ─── ACCOUNTS ─────────────────────────────────────────────
-- Vai trò: truong (admin ký MetaMask), sinhvien (xem & chia sẻ QR)
-- Nhà tuyển dụng KHÔNG cần đăng nhập – xác thực công khai
CREATE TABLE IF NOT EXISTS accounts (
  id         INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  username   VARCHAR(64)  NOT NULL UNIQUE,
  password   VARCHAR(255) NOT NULL,
  role       ENUM('truong','sinhvien') NOT NULL,
  ho_ten     VARCHAR(128),
  email      VARCHAR(128),
  created_at DATETIME DEFAULT CURRENT_TIMESTAMP
) ENGINE=InnoDB;

-- ─── CERTIFICATES ─────────────────────────────────────────
CREATE TABLE IF NOT EXISTS certificates (
  id           VARCHAR(32)  PRIMARY KEY,
  mssv         VARCHAR(32)  NOT NULL UNIQUE,
  ho_ten       VARCHAR(128) NOT NULL,
  nganh        VARCHAR(128) NOT NULL,
  he           VARCHAR(64)  DEFAULT 'Đại học chính quy',
  xep_loai     VARCHAR(32)  NOT NULL,
  ngay_cap     DATE         NOT NULL,
  dtbtl        DECIMAL(4,2),
  xep_loai_rl  VARCHAR(32),
  tinh_trang   ENUM('hop-le','thu-hoi') DEFAULT 'hop-le',
  -- On-chain (Sepolia)
  tx_hash      VARCHAR(128) NOT NULL DEFAULT '',
  block_number VARCHAR(32)  NOT NULL DEFAULT '0',
  data_hash    VARCHAR(66)  NOT NULL DEFAULT '',
  eth_network  VARCHAR(32)  DEFAULT 'sepolia',
  -- Off-chain IPFS
  ipfs_cid     VARCHAR(128) DEFAULT '',
  ipfs_url     VARCHAR(512) DEFAULT '',
  -- Meta
  created_at   DATETIME DEFAULT CURRENT_TIMESTAMP,
  updated_at   DATETIME DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  account_id   INT UNSIGNED,
  FOREIGN KEY (account_id) REFERENCES accounts(id) ON DELETE SET NULL
) ENGINE=InnoDB;

-- ─── GRADES (Off-chain) ───────────────────────────────────
CREATE TABLE IF NOT EXISTS grades (
  id         INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  cert_id    VARCHAR(32) NOT NULL,
  mon        VARCHAR(128) NOT NULL,
  tin_chi    TINYINT UNSIGNED DEFAULT 3,
  diem_qt    DECIMAL(4,2) DEFAULT 0,
  diem_thi   DECIMAL(4,2) DEFAULT 0,
  diem_tk    DECIMAL(4,2) AS (ROUND(diem_qt * 0.4 + diem_thi * 0.6, 2)) STORED,
  xep_loai   VARCHAR(8),
  sort_order TINYINT UNSIGNED DEFAULT 0,
  FOREIGN KEY (cert_id) REFERENCES certificates(id) ON DELETE CASCADE
) ENGINE=InnoDB;

-- ─── CERT HISTORY (Blockchain Mirror – IMMUTABLE) ─────────
CREATE TABLE IF NOT EXISTS cert_history (
  id             INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  cert_id        VARCHAR(32) NOT NULL,
  tx_hash        VARCHAR(128) NOT NULL,
  block_number   VARCHAR(32)  NOT NULL,
  data_hash      VARCHAR(66)  NOT NULL,
  prev_data_hash VARCHAR(66)  DEFAULT '',
  eth_block_num  VARCHAR(32)  DEFAULT '',
  ipfs_cid       VARCHAR(128) DEFAULT '',
  action         ENUM('CREATE','UPDATE','REVOKE','RESTORE') NOT NULL,
  changed_by     VARCHAR(64),
  change_note    VARCHAR(512),
  snapshot_json  LONGTEXT NOT NULL,
  created_at     DATETIME DEFAULT CURRENT_TIMESTAMP,
  INDEX idx_cert   (cert_id),
  INDEX idx_tx     (tx_hash(64)),
  INDEX idx_hash   (data_hash(66))
) ENGINE=InnoDB;

-- ─── SEED ─────────────────────────────────────────────────
-- Mật khẩu mặc định: 123456
INSERT IGNORE INTO accounts (username, password, role, ho_ten, email) VALUES
('admin',       '$2y$12$92IXUNpkjO0rOQ5byMi.Ye4oKoEa3Ro9llC/.og/at2.uheWG/igi', 'truong',   'Trường Đại học Kiên Giang', 'admin@dhkg.edu.vn'),
('22082006173', '$2y$12$92IXUNpkjO0rOQ5byMi.Ye4oKoEa3Ro9llC/.og/at2.uheWG/igi', 'sinhvien', 'Nguyễn Thúy Vi', NULL),
('22082006024', '$2y$12$92IXUNpkjO0rOQ5byMi.Ye4oKoEa3Ro9llC/.og/at2.uheWG/igi', 'sinhvien', 'Trần Minh Khoa', NULL);
