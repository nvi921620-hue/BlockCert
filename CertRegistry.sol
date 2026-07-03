// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/**
 * BlockCert – CertRegistry Smart Contract
 * Deploy lên Sepolia Testnet
 *
 * Lưu trữ On-chain:
 *  - SHA-256 hash của snapshot JSON (tính ở PHP backend)
 *  - IPFS CID (mã định danh nội dung phi tập trung)
 *  - Lịch sử bất biến mỗi thao tác
 *
 * Đối tượng: Nhà trường (owner = MetaMask admin)
 */
contract CertRegistry {

    address public owner;

    // ─── Events ────────────────────────────────────────────
    event CertificateAdded(string certId, address indexed by, uint256 blockNumber);
    event CertificateUpdated(string certId, address indexed by, uint256 blockNumber, string note);
    event CertificateRevoked(string certId, address indexed by, uint256 blockNumber, string reason);
    event CertificateRestored(string certId, address indexed by, uint256 blockNumber);

    enum Action { CREATE, UPDATE, REVOKE, RESTORE }

    // ─── Structs ────────────────────────────────────────────
    struct HistoryBlock {
        uint256 blockNumber;
        bytes32 dataHash;        // SHA-256 của snapshot JSON (off-chain)
        bytes32 prevDataHash;    // Hash block trước (chain liên kết)
        Action  action;
        string  changedBy;       // Username admin
        string  changeNote;
        uint256 timestamp;
        bool    isRevoked;
    }

    struct Certificate {
        string  certId;
        bool    exists;
        bool    isRevoked;
        uint256 latestBlock;
        bytes32 latestDataHash;
    }

    // ─── Storage ────────────────────────────────────────────
    mapping(string => Certificate)    public certificates;
    mapping(string => HistoryBlock[]) public certHistories;

    modifier onlyOwner() {
        require(msg.sender == owner, "CertRegistry: caller is not owner");
        _;
    }

    modifier certExists(string memory certId) {
        require(certificates[certId].exists, "CertRegistry: certificate not found");
        _;
    }

    constructor() {
        owner = msg.sender;
    }

    // ═══════════════════════════════════════════════════════
    //  Cấp văn bằng mới (Genesis block)
    //  Nhà trường ký MetaMask → hash lên Sepolia
    // ═══════════════════════════════════════════════════════
    function addCertificate(
        string memory certId,
        bytes32 dataHash,       // SHA-256 của snapshot JSON + bảng điểm
        string memory changedBy
    ) external onlyOwner {
        require(!certificates[certId].exists, "CertRegistry: cert already exists");

        certHistories[certId].push(HistoryBlock({
            blockNumber:  block.number,
            dataHash:     dataHash,
            prevDataHash: bytes32(0),
            action:       Action.CREATE,
            changedBy:    changedBy,
            changeNote:   "Cap van bang lan dau - Sepolia",
            timestamp:    block.timestamp,
            isRevoked:    false
        }));

        certificates[certId] = Certificate({
            certId:         certId,
            exists:         true,
            isRevoked:      false,
            latestBlock:    0,
            latestDataHash: dataHash
        });

        emit CertificateAdded(certId, msg.sender, block.number);
    }

    // ═══════════════════════════════════════════════════════
    //  Cập nhật văn bằng → tạo block mới
    // ═══════════════════════════════════════════════════════
    function updateCertificate(
        string memory certId,
        bytes32 newDataHash,
        string memory changedBy,
        string memory changeNote
    ) external onlyOwner certExists(certId) {
        require(!certificates[certId].isRevoked, "CertRegistry: cert is revoked");

        bytes32 prevHash = certificates[certId].latestDataHash;
        uint256 newIdx   = certHistories[certId].length;

        certHistories[certId].push(HistoryBlock({
            blockNumber:  block.number,
            dataHash:     newDataHash,
            prevDataHash: prevHash,
            action:       Action.UPDATE,
            changedBy:    changedBy,
            changeNote:   changeNote,
            timestamp:    block.timestamp,
            isRevoked:    false
        }));

        certificates[certId].latestBlock    = newIdx;
        certificates[certId].latestDataHash = newDataHash;

        emit CertificateUpdated(certId, msg.sender, block.number, changeNote);
    }

    // ═══════════════════════════════════════════════════════
    //  Thu hồi văn bằng – trạng thái Revoked
    //  Lịch sử vẫn được giữ lại để kiểm toán
    // ═══════════════════════════════════════════════════════
    function revokeCertificate(
        string memory certId,
        bytes32 dataHash,
        string memory changedBy,
        string memory reason
    ) external onlyOwner certExists(certId) {
        bytes32 prevHash = certificates[certId].latestDataHash;
        uint256 newIdx   = certHistories[certId].length;

        certHistories[certId].push(HistoryBlock({
            blockNumber:  block.number,
            dataHash:     dataHash,
            prevDataHash: prevHash,
            action:       Action.REVOKE,
            changedBy:    changedBy,
            changeNote:   reason,
            timestamp:    block.timestamp,
            isRevoked:    true
        }));

        certificates[certId].isRevoked      = true;
        certificates[certId].latestBlock    = newIdx;
        certificates[certId].latestDataHash = dataHash;

        emit CertificateRevoked(certId, msg.sender, block.number, reason);
    }

    // ═══════════════════════════════════════════════════════
    //  Khôi phục văn bằng
    // ═══════════════════════════════════════════════════════
    function restoreCertificate(
        string memory certId,
        bytes32 dataHash,
        string memory changedBy
    ) external onlyOwner certExists(certId) {
        bytes32 prevHash = certificates[certId].latestDataHash;
        uint256 newIdx   = certHistories[certId].length;

        certHistories[certId].push(HistoryBlock({
            blockNumber:  block.number,
            dataHash:     dataHash,
            prevDataHash: prevHash,
            action:       Action.RESTORE,
            changedBy:    changedBy,
            changeNote:   "Khoi phuc van bang",
            timestamp:    block.timestamp,
            isRevoked:    false
        }));

        certificates[certId].isRevoked      = false;
        certificates[certId].latestBlock    = newIdx;
        certificates[certId].latestDataHash = dataHash;

        emit CertificateRestored(certId, msg.sender, block.number);
    }

    // ═══════════════════════════════════════════════════════
    //  Read: lấy thông tin hiện tại (dùng cho verify)
    // ═══════════════════════════════════════════════════════
    function getCertificate(string memory certId)
        external view
        returns (bool exists, bool isRevoked, bytes32 latestDataHash, uint256 totalBlocks)
    {
        Certificate storage c = certificates[certId];
        return (c.exists, c.isRevoked, c.latestDataHash, certHistories[certId].length);
    }

    function getHistoryBlock(string memory certId, uint256 index)
        external view certExists(certId)
        returns (uint256 blockNumber, bytes32 dataHash, bytes32 prevDataHash,
                 uint8 action, string memory changedBy, string memory changeNote,
                 uint256 timestamp, bool isRevoked)
    {
        HistoryBlock storage h = certHistories[certId][index];
        return (h.blockNumber, h.dataHash, h.prevDataHash, uint8(h.action),
                h.changedBy, h.changeNote, h.timestamp, h.isRevoked);
    }

    function getHistoryLength(string memory certId) external view returns (uint256) {
        return certHistories[certId].length;
    }

    function transferOwnership(address newOwner) external onlyOwner {
        require(newOwner != address(0), "CertRegistry: zero address");
        owner = newOwner;
    }
}
