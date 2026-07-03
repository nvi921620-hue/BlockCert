<?php
// api/certs.php – Văn bằng | Mô hình Hybrid On-chain + Off-chain
// ═══════════════════════════════════════════════════════════════
//  Off-chain : MySQL  (toàn bộ dữ liệu văn bằng / bảng điểm)
//            + IPFS   (snapshot JSON, BẮT BUỘC – lõi hệ thống)
//  On-chain  : Sepolia Blockchain
//              → Chỉ lưu: SHA-256(snapshot), certId, trạng thái
// ═══════════════════════════════════════════════════════════════

if (!function_exists('requireAuth')) {
    function requireAuth(array $roles = []): array {
        $header = '';
        if (!empty($_SERVER['HTTP_AUTHORIZATION'])) $header = $_SERVER['HTTP_AUTHORIZATION'];
        elseif (function_exists('getallheaders')) $header = getallheaders()['Authorization'] ?? '';
        if (!preg_match('/^Bearer\s+(\S+)$/', $header, $m)) jsonError('Chưa đăng nhập', 401);
        $payload = JWT::decode($m[1]);
        if (!$payload) jsonError('Token không hợp lệ hoặc hết hạn', 401);
        if ($roles && !in_array($payload['role'], $roles, true)) jsonError('Không có quyền', 403);
        return $payload;
    }
}

$eth    = new Ethereum();
$ipfs   = new IPFS();
$certId = $parts[1] ?? null;
$sub    = $parts[2] ?? null;

// ═══════════════════════════════════════════════════════
//  GET /api/certs/admin/stats
// ═══════════════════════════════════════════════════════
if ($method === 'GET' && $certId === 'admin' && $sub === 'stats') {
    requireAuth(['truong']);
    $total  = (int)DB::queryOne('SELECT COUNT(*) AS n FROM certificates')['n'];
    $valid  = (int)DB::queryOne("SELECT COUNT(*) AS n FROM certificates WHERE tinh_trang='hop-le'")['n'];
    $rev    = (int)DB::queryOne("SELECT COUNT(*) AS n FROM certificates WHERE tinh_trang='thu-hoi'")['n'];
    $txCnt  = (int)DB::queryOne('SELECT COUNT(*) AS n FROM cert_history')['n'];
    $ethOk  = $eth->isConnected();
    $ipfsOk = $ipfs->isConfigured();
    jsonResponse([
        'total'             => $total,
        'valid'             => $valid,
        'revoked'           => $rev,
        'transactions'      => $txCnt,
        'ethereumConnected' => $ethOk,
        'ipfsConfigured'    => $ipfsOk,
        'network'           => $eth->getNetwork(),
        'contractAddress'   => $eth->getContractAddress(),
    ]);
}

// ═══════════════════════════════════════════════════════
//  GET /api/certs/verify/:id – Xác thực công khai
//  Không cần đăng nhập – đối soát MySQL/IPFS vs Sepolia
// ═══════════════════════════════════════════════════════
if ($method === 'GET' && $certId === 'verify' && $sub) {
    $id   = strtoupper(urldecode($sub));
    $cert = DB::queryOne('SELECT * FROM certificates WHERE id = ?', [$id]);

    // Fallback: thử tìm theo MSSV nếu không tìm thấy theo cert_id
    if (!$cert) {
        $cert = DB::queryOne('SELECT * FROM certificates WHERE mssv = ? LIMIT 1', [urldecode($sub)]);
        if ($cert) $id = $cert['id']; // cập nhật id để dùng tiếp
    }

    if (!$cert) jsonResponse(['valid' => false, 'reason' => 'NOT_FOUND', 'error' => 'Không tìm thấy văn bằng'], 404);

    $grades  = DB::query('SELECT * FROM grades WHERE cert_id = ? ORDER BY sort_order', [$id]);
    $history = DB::query('SELECT * FROM cert_history WHERE cert_id = ? ORDER BY id ASC', [$id]);

    $chain = array_map(fn($b) => [
        'blockId'      => $b['id'],
        'blockNumber'  => $b['block_number'],
        'txHash'       => $b['tx_hash'],
        'dataHash'     => $b['data_hash'],
        'prevDataHash' => $b['prev_data_hash'],
        'ethBlockNum'  => $b['eth_block_num'],
        'ipfsCid'      => $b['ipfs_cid'],
        'ipfsUrl'      => $b['ipfs_cid'] ? $ipfs->getUrl($b['ipfs_cid']) : '',
        'action'       => $b['action'],
        'changedBy'    => $b['changed_by'],
        'changeNote'   => $b['change_note'],
        'createdAt'    => $b['created_at'],
        'snapshot'     => json_decode($b['snapshot_json'], true),
    ], $history);

    // ★ Đối soát Hybrid: MySQL ↔ Sepolia Blockchain
  // Tính lại hash từ dữ liệu THỰC TẾ hiện tại
  
$snapshot = buildSnapshot($cert, $grades);
$currentHash = Ethereum::dataHash($snapshot);
$blockchainVerify = $eth->verifyDataHash($id, $currentHash);
    $ipfsUrl = $cert['ipfs_url'] ?: ($cert['ipfs_cid'] ? $ipfs->getUrl($cert['ipfs_cid']) : '');

    jsonResponse([
        'valid'       => $cert['tinh_trang'] === 'hop-le',
        'status'      => $cert['tinh_trang'],
        'cert'        => $cert,
        'grades'      => $grades,
        'chain'       => $chain,
        'totalBlocks' => count($chain),
        'ipfsUrl'     => $ipfsUrl,
        'blockchainVerify' => [
            'checked'     => $blockchainVerify['match'] !== null,
            'match'       => $blockchainVerify['match'],
            'reason'      => $blockchainVerify['reason'],
            'onChainHash' => $blockchainVerify['onChain']     ?? null,
            'localHash'   => $blockchainVerify['local']       ?? null,
            'isRevoked'   => $blockchainVerify['isRevoked']   ?? null,
            'totalBlocks' => $blockchainVerify['totalBlocks'] ?? null,
            'network'     => $blockchainVerify['network']     ?? 'Sepolia Testnet',
            'explorer'    => $blockchainVerify['explorer']    ?? '',
        ],
    ]);
}

// ═══════════════════════════════════════════════════════
//  GET /api/certs – Danh sách
// ═══════════════════════════════════════════════════════
if ($method === 'GET' && !$certId) {
    $user = requireAuth();
    if ($user['role'] === 'sinhvien') {
        $rows = DB::query('SELECT * FROM certificates WHERE mssv = ? LIMIT 1', [$user['username']]);
    } else {
        $q      = $_GET['q']      ?? '';
        $status = $_GET['status'] ?? '';
        $sql    = 'SELECT * FROM certificates WHERE 1=1';
        $params = [];
        if ($q) {
            $sql .= ' AND (id LIKE ? OR ho_ten LIKE ? OR mssv LIKE ?)';
            $like = "%$q%"; $params = [$like, $like, $like];
        }
        if ($status) { $sql .= ' AND tinh_trang = ?'; $params[] = $status; }
        $sql .= ' ORDER BY created_at DESC';
        $rows = DB::query($sql, $params);
    }
    jsonResponse($rows);
}

// ═══════════════════════════════════════════════════════
//  GET /api/certs/:id – Chi tiết
// ═══════════════════════════════════════════════════════
if ($method === 'GET' && $certId && !$sub) {
    requireAuth();
    $cert = DB::queryOne('SELECT * FROM certificates WHERE id = ?', [$certId]);
    if (!$cert) jsonError('Không tìm thấy văn bằng', 404);
    $grades  = DB::query('SELECT * FROM grades WHERE cert_id = ? ORDER BY sort_order', [$certId]);
    $ipfsUrl = $cert['ipfs_url'] ?: ($cert['ipfs_cid'] ? $ipfs->getUrl($cert['ipfs_cid']) : '');
    jsonResponse(['cert' => $cert, 'grades' => $grades, 'ipfsUrl' => $ipfsUrl]);
}

// ═══════════════════════════════════════════════════════
//  GET /api/certs/history/all  – Toàn bộ nhật ký blockchain
//  Lấy tất cả cert_history JOIN certificates từ MySQL
//  Query params: ?limit=100&offset=0&action=&cert_id=&q=
// ═══════════════════════════════════════════════════════
if ($method === 'GET' && $certId === 'history' && $sub === 'all') {
    requireAuth(['truong']);

    $where  = ['1=1'];
    $params = [];

    // Lọc theo action (CREATE/UPDATE/REVOKE/RESTORE)
    if (!empty($_GET['action'])) {
        $where[]  = 'h.action = ?';
        $params[] = strtoupper($_GET['action']);
    }
    // Lọc theo cert_id cụ thể
    if (!empty($_GET['cert_id'])) {
        $where[]  = 'h.cert_id = ?';
        $params[] = strtoupper($_GET['cert_id']);
    }
    // Tìm kiếm theo tên/MSSV/certId
    if (!empty($_GET['q'])) {
        $like     = '%' . $_GET['q'] . '%';
        $where[]  = '(h.cert_id LIKE ? OR c.ho_ten LIKE ? OR c.mssv LIKE ?)';
        $params   = array_merge($params, [$like, $like, $like]);
    }
    // Lọc theo khoảng thời gian
    if (!empty($_GET['from'])) { $where[] = 'h.created_at >= ?'; $params[] = $_GET['from']; }
    if (!empty($_GET['to']))   { $where[] = 'h.created_at <= ?'; $params[] = $_GET['to'] . ' 23:59:59'; }

    $limit  = min((int)($_GET['limit']  ?? 100), 500);
    $offset = (int)($_GET['offset'] ?? 0);

    $whereStr = implode(' AND ', $where);

    // Tổng số records (để phân trang)
    $total = (int)(DB::queryOne(
        "SELECT COUNT(*) AS n
         FROM cert_history h
         LEFT JOIN certificates c ON c.id = h.cert_id
         WHERE $whereStr",
        $params
    )['n'] ?? 0);

    // Lấy dữ liệu có JOIN để lấy thêm ho_ten, mssv
    $rows = DB::query(
        "SELECT
            h.id, h.cert_id, h.tx_hash, h.block_number,
            h.data_hash, h.prev_data_hash, h.eth_block_num,
            h.ipfs_cid, h.action, h.changed_by, h.change_note,
            h.created_at,
            COALESCE(c.ho_ten, h.cert_id) AS ho_ten,
            COALESCE(c.mssv,   h.cert_id) AS mssv,
            COALESCE(c.nganh,  '')        AS nganh,
            COALESCE(c.tinh_trang, '')    AS tinh_trang
         FROM cert_history h
         LEFT JOIN certificates c ON c.id = h.cert_id
         WHERE $whereStr
         ORDER BY h.id DESC
         LIMIT $limit OFFSET $offset",
        $params
    );

    jsonResponse([
        'total'  => $total,
        'limit'  => $limit,
        'offset' => $offset,
        'data'   => $rows,
    ]);
}

// ═══════════════════════════════════════════════════════
//  GET /api/certs/:id/history
// ═══════════════════════════════════════════════════════
if ($method === 'GET' && $certId && $sub === 'history') {
    requireAuth();
    $blocks = DB::query('SELECT * FROM cert_history WHERE cert_id = ? ORDER BY id ASC', [$certId]);
    $result = array_map(fn($b) => array_merge($b, ['snapshot' => json_decode($b['snapshot_json'], true)]), $blocks);
    jsonResponse($result);
}

// ═══════════════════════════════════════════════════════
//  POST /api/certs – Cấp văn bằng mới
// ───────────────────────────────────────────────────────
//  Luồng Hybrid bắt buộc:
//  1. Lưu dữ liệu vào MySQL     (Off-chain)
//  2. Pin snapshot JSON lên IPFS (Off-chain, BẮT BUỘC)
//  3. Tính SHA-256(snapshot)     → dataHash
//  4. Ghi certId + dataHash + trạng thái lên Sepolia (On-chain)
// ═══════════════════════════════════════════════════════
if ($method === 'POST' && !$certId) {
    $user = requireAuth(['truong']);
    $body = getBody();

    // Kiểm tra IPFS trước – bắt buộc cho mô hình Hybrid
    if (!$ipfs->isConfigured()) {
        jsonError('IPFS_PINATA_JWT chưa cấu hình. IPFS là bắt buộc trong mô hình Hybrid On-chain + Off-chain. Vui lòng cấu hình biến môi trường IPFS_PINATA_JWT trong file .env', 503);
    }

    foreach (['mssv', 'hoTen', 'nganh', 'xepLoai', 'ngayCap'] as $f) {
        if (empty($body[$f])) jsonError("Thiếu trường bắt buộc: $f");
    }
    if (empty($body['bangDiem'])) jsonError('Phải có ít nhất 1 môn học trong bảng điểm');

    $db  = DB::get();
    $dup = DB::queryOne('SELECT id FROM certificates WHERE mssv = ?', [$body['mssv']]);
    if ($dup) jsonError('MSSV này đã có văn bằng trong hệ thống', 409);

    try {
        $db->beginTransaction();

        // ── Bước 1: Sinh cert ID không trùng với MySQL lẫn Blockchain ──────
        // Vấn đề: MySQL có thể bị reset nhưng Sepolia vẫn còn cert cũ.
        // Giải pháp: tăng số thứ tự cho đến khi tìm được ID chưa tồn tại
        // trên cả MySQL VÀ Blockchain (dùng eth_call – miễn phí, không tốn gas).
        $year    = date('Y');
        $maxRow  = DB::queryOne(
            "SELECT MAX(CAST(SUBSTRING(id, 11) AS UNSIGNED)) AS mx
               FROM certificates
              WHERE id REGEXP '^DHKG-{$year}-[0-9]{5}$'"
        );
        $nextNum = (int)($maxRow['mx'] ?? 0) + 1;
        $id      = 'DHKG-' . $year . '-' . str_pad($nextNum, 5, '0', STR_PAD_LEFT);

        // Kiểm tra trùng on-chain (tối đa 20 lần tránh vòng lặp vô hạn)
        $attempt = 0;
        while ($attempt < 20 && $eth->certExistsOnChain($id)) {
            $nextNum++;
            $id = 'DHKG-' . $year . '-' . str_pad($nextNum, 5, '0', STR_PAD_LEFT);
            $attempt++;
        }
        if ($attempt >= 20) {
            jsonError('Không thể sinh cert ID mới: quá nhiều ID đã tồn tại trên Blockchain. Liên hệ quản trị viên.', 500);
        }

        // Tạo tài khoản sinh viên (mật khẩu mặc định 123456)
        $accPw  = password_hash('123456', PASSWORD_BCRYPT);
        $accEmail = trim($body['email'] ?? '');
        $db->prepare('INSERT IGNORE INTO accounts (username,password,role,ho_ten,email) VALUES (?,?,?,?,?)')->execute([
            $body['mssv'], $accPw, 'sinhvien', $body['hoTen'], $accEmail,
        ]);
        // Nếu tài khoản đã tồn tại (IGNORE), cập nhật email nếu chưa có
        if ($accEmail) {
            $db->prepare('UPDATE accounts SET email = ? WHERE username = ? AND (email IS NULL OR email = \'\')')->execute([
                $accEmail, $body['mssv'],
            ]);
        }
        $accRow = DB::queryOne('SELECT id FROM accounts WHERE username = ?', [$body['mssv']]);

               $db->prepare(
            'INSERT INTO certificates
             (id,mssv,ho_ten,nganh,he,xep_loai,ngay_cap,dtbtl,xep_loai_rl,tinh_trang,tx_hash,block_number,data_hash,eth_network,account_id)
             VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)'
        )->execute([
            $id, $body['mssv'], $body['hoTen'], $body['nganh'],
            $body['he'] ?? 'Đại học chính quy', $body['xepLoai'],
            $body['ngayCap'], $body['dtbtl'] ?? null, $body['xepLoaiRL'] ?? null,
            'hop-le', 'pending', '0', '0x0', 'sepolia', $accRow['id'] ?? null,
        ]);

        foreach ($body['bangDiem'] as $i => $g) {
            if (empty($g['mon'])) continue;
            $db->prepare(
                'INSERT INTO grades (cert_id,mon,tin_chi,diem_qt,diem_thi,xep_loai,sort_order) VALUES (?,?,?,?,?,?,?)'
            )->execute([$id, $g['mon'], $g['tinChi'] ?? 3, $g['diemQt'] ?? 0, $g['diemThi'] ?? 0, $g['xepLoai'] ?? 'A', $i]);
        }
        $cert     = DB::queryOne('SELECT * FROM certificates WHERE id = ?', [$id]);
        $grades   = DB::query('SELECT * FROM grades WHERE cert_id = ? ORDER BY sort_order', [$id]);
        $snapshot = buildSnapshot($cert, $grades);
        try {
            $ipfsData = $ipfs->pinJson(json_decode($snapshot, true), "BlockCert-{$id}");
            $ipfsCid  = $ipfsData['cid'];
            $ipfsUrl  = $ipfsData['url'];
        } catch (Throwable $e) {
            $db->rollBack();
            jsonError('Lỗi IPFS: Không thể pin dữ liệu lên IPFS. ' . $e->getMessage() . '. Vui lòng kiểm tra IPFS_PINATA_JWT.', 502);
        }
        $dataHash = Ethereum::dataHash($snapshot);
        $txHash   = 'pending'; $blockNum = '0'; $ethBlockNum = '0x0';
        try {
            $ethResult   = $eth->issueCertificate($id, $snapshot, $user['username'], 'Cấp văn bằng – Hybrid On-chain+IPFS');
            $txHash      = $ethResult['txHash'];
            $blockNum    = (string)$ethResult['blockNumber'];
            $ethBlockNum = $ethResult['ethBlockNum'] ?? '0x0';
        } catch (Throwable $e) {
            $db->rollBack();
            jsonError('Lỗi Blockchain Sepolia: ' . $e->getMessage(), 500);
        }
        $db->prepare(
            'UPDATE certificates SET tx_hash=?,block_number=?,data_hash=?,ipfs_cid=?,ipfs_url=? WHERE id=?'
        )->execute([$txHash, $blockNum, $dataHash, $ipfsCid, $ipfsUrl, $id]);

        writeBlock($db, $id, 'CREATE', $txHash, $blockNum, $dataHash, null, $ethBlockNum, $ipfsCid, $user['username'], 'Cấp văn bằng – Hybrid On-chain+IPFS', $snapshot);

        $db->commit();
        jsonResponse([
            'id'       => $id,
            'txHash'   => $txHash,
            'blockNum' => $blockNum,
            'dataHash' => $dataHash,
            'ipfsCid'  => $ipfsCid,
            'ipfsUrl'  => $ipfsUrl,
            'network'  => 'Sepolia Testnet',
            'explorer' => "https://sepolia.etherscan.io/tx/{$txHash}",
            'message'  => 'Đã cấp văn bằng: Off-chain (MySQL + IPFS) ↔ On-chain (Sepolia)',
        ], 201);

    } catch (Throwable $e) {
        $db->rollBack();
        jsonError('Lỗi hệ thống: ' . $e->getMessage(), 500);
    }
}

// ═══════════════════════════════════════════════════════
//  PUT /api/certs/:id – Cập nhật → tạo block mới
// ───────────────────────────────────────────────────────
//  Luồng: Cập nhật MySQL → Pin IPFS mới → Hash → Sepolia
// ═══════════════════════════════════════════════════════
if ($method === 'PUT' && $certId && !$sub) {
    $user = requireAuth(['truong']);
    $body = getBody();
    $db   = DB::get();

    if (!$ipfs->isConfigured()) {
        jsonError('IPFS_PINATA_JWT chưa cấu hình. IPFS là bắt buộc trong mô hình Hybrid.', 503);
    }

    $cert = DB::queryOne('SELECT * FROM certificates WHERE id = ?', [$certId]);
    if (!$cert) jsonError('Không tìm thấy', 404);

    try {
        $db->beginTransaction();

        // Cập nhật dữ liệu Off-chain (MySQL)
        $db->prepare(
            'UPDATE certificates SET ho_ten=?,nganh=?,he=?,xep_loai=?,ngay_cap=?,dtbtl=?,xep_loai_rl=?,updated_at=NOW() WHERE id=?'
        )->execute([
            $body['hoTen']     ?? $cert['ho_ten'],
            $body['nganh']     ?? $cert['nganh'],
            $body['he']        ?? $cert['he'],
            $body['xepLoai']   ?? $cert['xep_loai'],
            $body['ngayCap']   ?? $cert['ngay_cap'],
            $body['dtbtl']     ?? $cert['dtbtl'],
            $body['xepLoaiRL'] ?? $cert['xep_loai_rl'],
            $certId,
        ]);

        if (!empty($body['bangDiem'])) {
            $db->prepare('DELETE FROM grades WHERE cert_id = ?')->execute([$certId]);
            foreach ($body['bangDiem'] as $i => $g) {
                if (empty($g['mon'])) continue;
                $db->prepare(
                    'INSERT INTO grades (cert_id,mon,tin_chi,diem_qt,diem_thi,xep_loai,sort_order) VALUES (?,?,?,?,?,?,?)'
                )->execute([$certId, $g['mon'], $g['tinChi'] ?? 3, $g['diemQt'] ?? 0, $g['diemThi'] ?? 0, $g['xepLoai'] ?? 'A', $i]);
            }
        }

        $updated  = DB::queryOne('SELECT * FROM certificates WHERE id = ?', [$certId]);
        $grades   = DB::query('SELECT * FROM grades WHERE cert_id = ? ORDER BY sort_order', [$certId]);
        $snapshot = buildSnapshot($updated, $grades);
        $note     = $body['changeNote'] ?? 'Cập nhật thông tin văn bằng';

        // Pin snapshot mới lên IPFS (bắt buộc)
        try {
            $ipfsResult = $ipfs->pinJson(json_decode($snapshot, true), "BlockCert-{$certId}-update");
            $ipfsCid    = $ipfsResult['cid'];
            $ipfsUrl    = $ipfsResult['url'];
        } catch (Throwable $e) {
            $db->rollBack();
            jsonError('Lỗi IPFS: ' . $e->getMessage(), 502);
        }

        // Tính SHA-256(snapshot) – hash duy nhất cho block mới
        $dataHash = Ethereum::dataHash($snapshot);
        $txHash = 'pending'; $blockNum = '0'; $ethBlockNum = '0x0';

        // Ghi block mới lên Sepolia
        try {
            $r = $eth->updateCertificate($certId, $snapshot, $user['username'], $note);
            $txHash = $r['txHash']; $blockNum = (string)$r['blockNumber'];
            $ethBlockNum = $r['ethBlockNum'] ?? '0x0';
        } catch (Throwable $e) {
            $db->rollBack();
            jsonError('Lỗi Blockchain: ' . $e->getMessage(), 500);
        }

        $prevHash = $cert['data_hash'];
        $db->prepare(
            'UPDATE certificates SET tx_hash=?,block_number=?,data_hash=?,ipfs_cid=?,ipfs_url=?,updated_at=NOW() WHERE id=?'
        )->execute([$txHash, $blockNum, $dataHash, $ipfsCid, $ipfsUrl, $certId]);
        writeBlock($db, $certId, 'UPDATE', $txHash, $blockNum, $dataHash, $prevHash, $ethBlockNum, $ipfsCid, $user['username'], $note, $snapshot);

        $db->commit();
        jsonResponse([
            'txHash'   => $txHash,
            'blockNum' => $blockNum,
            'dataHash' => $dataHash,
            'ipfsCid'  => $ipfsCid,
            'ipfsUrl'  => $ipfsUrl,
            'network'  => 'Sepolia Testnet',
            'explorer' => "https://sepolia.etherscan.io/tx/{$txHash}",
            'message'  => 'Đã cập nhật và ghi block mới lên Sepolia',
        ]);

    } catch (Throwable $e) { $db->rollBack(); jsonError($e->getMessage(), 500); }
}

// ═══════════════════════════════════════════════════════
//  PATCH /api/certs/:id/revoke – Thu hồi văn bằng
// ═══════════════════════════════════════════════════════
if ($method === 'PATCH' && $certId && $sub === 'revoke') {
    $user = requireAuth(['truong']);
    $body = getBody();
    $db   = DB::get();

    if (!$ipfs->isConfigured()) {
        jsonError('IPFS_PINATA_JWT chưa cấu hình. IPFS là bắt buộc trong mô hình Hybrid.', 503);
    }

    $cert = DB::queryOne('SELECT * FROM certificates WHERE id = ?', [$certId]);
    if (!$cert) jsonError('Không tìm thấy', 404);
    if ($cert['tinh_trang'] === 'thu-hoi') jsonError('Văn bằng đã bị thu hồi trước đó', 400);

    try {
        $db->beginTransaction();
        $db->prepare("UPDATE certificates SET tinh_trang='thu-hoi' WHERE id=?")->execute([$certId]);

        $updated  = DB::queryOne('SELECT * FROM certificates WHERE id = ?', [$certId]);
        $grades   = DB::query('SELECT * FROM grades WHERE cert_id = ? ORDER BY sort_order', [$certId]);
        $snapshot = buildSnapshot($updated, $grades);
        $reason   = $body['reason'] ?? 'Thu hồi văn bằng';

        // Pin snapshot trạng thái thu-hồi lên IPFS (bắt buộc)
        try {
            $ipfsResult = $ipfs->pinJson(json_decode($snapshot, true), "BlockCert-{$certId}-revoke");
            $ipfsCid    = $ipfsResult['cid'];
            $ipfsUrl    = $ipfsResult['url'];
        } catch (Throwable $e) {
            $db->rollBack();
            jsonError('Lỗi IPFS: ' . $e->getMessage(), 502);
        }

        // SHA-256(snapshot) – hash bao gồm trạng thái 'thu-hoi'
        $dataHash = Ethereum::dataHash($snapshot);
        $txHash = 'pending'; $blockNum = '0'; $ethBlockNum = '0x0';

        try {
            $r = $eth->revokeCertificate($certId, $snapshot, $user['username'], $reason);
            $txHash = $r['txHash']; $blockNum = (string)$r['blockNumber']; $ethBlockNum = $r['ethBlockNum'] ?? '0x0';
        } catch (Throwable $e) { $db->rollBack(); jsonError('Lỗi Blockchain: ' . $e->getMessage(), 500); }

        $prevHash = $cert['data_hash'];
        $db->prepare(
            'UPDATE certificates SET tx_hash=?,block_number=?,data_hash=?,ipfs_cid=?,ipfs_url=? WHERE id=?'
        )->execute([$txHash, $blockNum, $dataHash, $ipfsCid, $ipfsUrl, $certId]);
        writeBlock($db, $certId, 'REVOKE', $txHash, $blockNum, $dataHash, $prevHash, $ethBlockNum, $ipfsCid, $user['username'], $reason, $snapshot);

        $db->commit();
        jsonResponse([
            'txHash'   => $txHash,
            'blockNum' => $blockNum,
            'ipfsCid'  => $ipfsCid,
            'network'  => 'Sepolia Testnet',
            'explorer' => "https://sepolia.etherscan.io/tx/{$txHash}",
            'message'  => 'Đã thu hồi và ghi lên Sepolia Blockchain',
        ]);

    } catch (Throwable $e) { $db->rollBack(); jsonError($e->getMessage(), 500); }
}

// ═══════════════════════════════════════════════════════
//  PATCH /api/certs/:id/restore – Khôi phục văn bằng
// ═══════════════════════════════════════════════════════
if ($method === 'PATCH' && $certId && $sub === 'restore') {
    $user = requireAuth(['truong']);
    $db   = DB::get();

    if (!$ipfs->isConfigured()) {
        jsonError('IPFS_PINATA_JWT chưa cấu hình. IPFS là bắt buộc trong mô hình Hybrid.', 503);
    }

    $cert = DB::queryOne('SELECT * FROM certificates WHERE id = ?', [$certId]);
    if (!$cert) jsonError('Không tìm thấy', 404);

    try {
        $db->beginTransaction();
        $db->prepare("UPDATE certificates SET tinh_trang='hop-le' WHERE id=?")->execute([$certId]);

        $updated  = DB::queryOne('SELECT * FROM certificates WHERE id = ?', [$certId]);
        $grades   = DB::query('SELECT * FROM grades WHERE cert_id = ? ORDER BY sort_order', [$certId]);
        $snapshot = buildSnapshot($updated, $grades);

        // Pin snapshot trạng thái khôi-phục lên IPFS (bắt buộc)
        try {
            $ipfsResult = $ipfs->pinJson(json_decode($snapshot, true), "BlockCert-{$certId}-restore");
            $ipfsCid    = $ipfsResult['cid'];
            $ipfsUrl    = $ipfsResult['url'];
        } catch (Throwable $e) {
            $db->rollBack();
            jsonError('Lỗi IPFS: ' . $e->getMessage(), 502);
        }

        // SHA-256(snapshot) – hash bao gồm trạng thái 'hop-le' mới
        $dataHash = Ethereum::dataHash($snapshot);
        $txHash = 'pending'; $blockNum = '0'; $ethBlockNum = '0x0';

        try {
            $r = $eth->restoreCertificate($certId, $snapshot, $user['username']);
            $txHash = $r['txHash']; $blockNum = (string)$r['blockNumber']; $ethBlockNum = $r['ethBlockNum'] ?? '0x0';
        } catch (Throwable $e) { $db->rollBack(); jsonError('Lỗi Blockchain: ' . $e->getMessage(), 500); }

        $prevHash = $cert['data_hash'];
        $db->prepare(
            'UPDATE certificates SET tx_hash=?,block_number=?,data_hash=?,ipfs_cid=?,ipfs_url=? WHERE id=?'
        )->execute([$txHash, $blockNum, $dataHash, $ipfsCid, $ipfsUrl, $certId]);
        writeBlock($db, $certId, 'RESTORE', $txHash, $blockNum, $dataHash, $prevHash, $ethBlockNum, $ipfsCid, $user['username'], 'Khôi phục văn bằng', $snapshot);

        $db->commit();
        jsonResponse([
            'txHash'   => $txHash,
            'blockNum' => $blockNum,
            'ipfsCid'  => $ipfsCid,
            'network'  => 'Sepolia Testnet',
            'message'  => 'Đã khôi phục và ghi lên Sepolia Blockchain',
        ]);

    } catch (Throwable $e) { $db->rollBack(); jsonError($e->getMessage(), 500); }
}

// ═══════════════════════════════════════════════════════
//  GET /api/certs/debug/:id – Debug raw RPC call (chỉ admin)
// ═══════════════════════════════════════════════════════
if ($method === 'GET' && $certId === 'debug' && $sub) {
    requireAuth(['truong']);
    $debugId = strtoupper(urldecode($sub));
    $selectors = $eth->debugSelectors();

    // Gọi eth_call thủ công và trả về raw result
    $rawResult = null;
    $rawError  = null;
    try {
        $ref = new ReflectionClass($eth);

        // Lấy keccak4 cho getCertificate
        $selector = $eth->keccak4('getCertificate(string)');

        // Gọi thẳng qua verifyDataHash để lấy full result
        $vr = $eth->verifyDataHash($debugId, '0x0');
        $rawResult = $vr;
    } catch (Throwable $e) {
        $rawError = $e->getMessage();
    }

    $cert = DB::queryOne('SELECT id, data_hash, tx_hash, block_number FROM certificates WHERE id = ?', [$debugId]);

    jsonResponse([
        'certId'          => $debugId,
        'mysqlExists'     => (bool)$cert,
        'mysqlDataHash'   => $cert['data_hash'] ?? null,
        'mysqlTxHash'     => $cert['tx_hash']   ?? null,
        'mysqlBlockNum'   => $cert['block_number'] ?? null,
        'ethConnected'    => $eth->isConnected(),
        'ethConfigured'   => $eth->isConfigured(),
        'network'         => $eth->getNetwork(),
        'contractAddress' => $eth->getContractAddress(),
        'abiSelectors'    => $selectors,
        'verifyResult'    => $rawResult,
        'error'           => $rawError,
    ]);
}

jsonError('Cert route not found', 404);

// ═══════════════════════════════════════════════════════
//  Helpers
// ═══════════════════════════════════════════════════════

/**
 * Build snapshot JSON chuẩn – nguồn dữ liệu duy nhất để tính SHA-256.
 * Snapshot này được lưu trên IPFS (Off-chain) và hash của nó lưu trên
 * Blockchain (On-chain). Hai bên phải luôn đồng bộ.
 */
function buildSnapshot(array $cert, array $grades): string {
    return json_encode([
        'id'        => $cert['id'],
        'mssv'      => $cert['mssv'],
        'hoTen'     => $cert['ho_ten'],
        'nganh'     => $cert['nganh'],
        'he'        => $cert['he'],
        'xepLoai'   => $cert['xep_loai'],
        'ngayCap'   => $cert['ngay_cap'],
        'dtbtl'     => $cert['dtbtl'],
        'xepLoaiRL' => $cert['xep_loai_rl'],
        'tinhTrang' => $cert['tinh_trang'],
        'bangDiem'  => array_map(fn($g) => [
            'mon'     => $g['mon'],
            'tinChi'  => $g['tin_chi'],
            'diemQt'  => $g['diem_qt'],
            'diemThi' => $g['diem_thi'],
            'diemTk'  => $g['diem_tk'],
            'xepLoai' => $g['xep_loai'],
        ], $grades),
    ], JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
}

/**
 * Ghi một block bất biến vào cert_history (blockchain mirror trong MySQL).
 * Mỗi thay đổi tạo ra một block mới – không bao giờ xóa hay sửa.
 */
function writeBlock(
    PDO $db, string $certId, string $action,
    string $txHash, string $blockNum, string $dataHash,
    ?string $prevHash, string $ethBlockNum, string $ipfsCid,
    string $changedBy, string $note, string $snapshot
): void {
    $db->prepare(
        'INSERT INTO cert_history
         (cert_id,tx_hash,block_number,data_hash,prev_data_hash,eth_block_num,ipfs_cid,action,changed_by,change_note,snapshot_json)
         VALUES (?,?,?,?,?,?,?,?,?,?,?)'
    )->execute([$certId, $txHash, $blockNum, $dataHash, $prevHash ?? '', $ethBlockNum, $ipfsCid, $action, $changedBy, $note, $snapshot]);
}

$cert     = DB::queryOne('SELECT * FROM certificates WHERE id = ?', [$id]);
$snapshot = buildSnapshot($cert, $grades);
$currentHash = Ethereum::dataHash($snapshot);
$blockchainVerify = $eth->verifyDataHash($id, $currentHash);
//sau đó so sánh onchain là hash đã lưu ở block cố định và localHash là hash tính dữ liệu mysql thời điểm hiện tại
//(ethereum)
$match = strtolower(str_pad(ltrim($onChain,'0x'),64,'0',STR_PAD_LEFT))
                  === strtolower(str_pad(ltrim($localHash,'0x'),64,'0',STR_PAD_LEFT));
//sau đó trả kết quả so sánh
 return [
                'match'       => $match,
                'reason'      => $match
                    ? ($isRevoked ? 'Hash khớp nhưng văn bằng đã bị thu hồi' : 'Hash khớp – Văn bằng hợp lệ')
                    : 'Hash không khớp – Dữ liệu có thể bị can thiệp',
                'onChain'     => $onChain,
                'local'       => $localHash,
                'isRevoked'   => $isRevoked,
                'totalBlocks' => $totalBlks,
                'network'     => $this->getNetwork(),
                'explorer'    => "https://sepolia.etherscan.io/address/{$this->contractAddress}",
            ];
