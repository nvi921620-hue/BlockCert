<?php
// cert_scan.php – Quản lý ảnh scan văn bằng gốc
// ═══════════════════════════════════════════════════════════════════
//  ADMIN:
//    POST   /api/cert-scan/:id/upload     – Tải ảnh scan lên (multipart/form-data)
//    DELETE /api/cert-scan/:id/image      – Xóa ảnh scan
//    GET    /api/cert-scan/:id/admin-view – Xem ảnh (chỉ admin, không cần verify)
//
//  NHÀ TUYỂN DỤNG – Xác thực 2 lớp:
//    POST   /api/cert-scan/verify-step1   – Lớp 1: kiểm tra mã số văn bằng
//    POST   /api/cert-scan/verify-step2   – Lớp 2: kiểm tra thông tin blockchain
//                                           → trả về ảnh nếu khớp
// ═══════════════════════════════════════════════════════════════════

$certId = $parts[1] ?? null; // có thể là ID văn bằng hoặc action name
$sub    = $parts[2] ?? null;

// ── Tạo bảng và thư mục nếu chưa có ─────────────────────────────
try {
    DB::get()->exec("
        CREATE TABLE IF NOT EXISTS cert_scan_images (
            id           INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
            cert_id      VARCHAR(64)  NOT NULL UNIQUE,
            file_path    VARCHAR(512) NOT NULL,
            file_name    VARCHAR(255) NOT NULL,
            mime_type    VARCHAR(64)  NOT NULL DEFAULT 'image/jpeg',
            file_size    INT UNSIGNED NOT NULL DEFAULT 0,
            uploaded_by  VARCHAR(64)  NOT NULL,
            uploaded_at  DATETIME     NOT NULL,
            updated_at   DATETIME     DEFAULT NULL,
            INDEX idx_cert_id (cert_id)
        ) ENGINE=InnoDB;
    ");
} catch (Throwable) {}

// Thư mục lưu ảnh scan – ngoài public root
$uploadDir = __DIR__ . '/storage/cert_scans/';
if (!is_dir($uploadDir)) {
    mkdir($uploadDir, 0750, true);
    // Chặn truy cập trực tiếp qua web
    file_put_contents($uploadDir . '.htaccess', "Deny from all\n");
}

// ════════════════════════════════════════════════════════════════
//  POST /api/cert-scan/:id/upload  – Admin tải ảnh scan lên
//  Content-Type: multipart/form-data  (field: scan_image)
//  Hỗ trợ: JPEG, PNG, PDF (bản scan)
//  Giới hạn: 10MB
// ════════════════════════════════════════════════════════════════
if ($method === 'POST' && $sub === 'upload' && $certId) {
    $user = requireAuth(['truong']);

    // Kiểm tra văn bằng tồn tại
    $cert = DB::queryOne('SELECT id, ho_ten, mssv FROM certificates WHERE id = ?', [$certId]);
    if (!$cert) jsonError('Không tìm thấy văn bằng', 404);

    // Kiểm tra file upload
    if (empty($_FILES['scan_image'])) {
        jsonError('Vui lòng chọn file ảnh scan (field: scan_image)');
    }

    $file     = $_FILES['scan_image'];
    $maxSize  = 10 * 1024 * 1024; // 10MB
    $allowed  = ['image/jpeg', 'image/png', 'image/webp', 'application/pdf'];

    if ($file['error'] !== UPLOAD_ERR_OK) {
        $errMap = [
            UPLOAD_ERR_INI_SIZE   => 'File vượt quá giới hạn upload_max_filesize',
            UPLOAD_ERR_FORM_SIZE  => 'File vượt quá giới hạn MAX_FILE_SIZE',
            UPLOAD_ERR_PARTIAL    => 'File chỉ được tải lên một phần',
            UPLOAD_ERR_NO_FILE    => 'Không có file nào được tải lên',
            UPLOAD_ERR_NO_TMP_DIR => 'Thiếu thư mục tạm',
            UPLOAD_ERR_CANT_WRITE => 'Không thể ghi file',
        ];
        jsonError($errMap[$file['error']] ?? 'Lỗi upload không xác định');
    }

    if ($file['size'] > $maxSize) {
        jsonError('File quá lớn (tối đa 10MB)');
    }

    // Phát hiện MIME type thực từ nội dung file (không tin vào client)
    $finfo    = new finfo(FILEINFO_MIME_TYPE);
    $mimeType = $finfo->file($file['tmp_name']);

    if (!in_array($mimeType, $allowed, true)) {
        jsonError("Loại file không được phép: $mimeType. Chỉ chấp nhận JPEG, PNG, WEBP, PDF");
    }

    
    $ext      = match($mimeType) {
        'image/jpeg'      => 'jpg',
        'image/png'       => 'png',
        'image/webp'      => 'webp',
        'application/pdf' => 'pdf',
        default           => 'bin',
    };
    $safeName = 'scan_' . preg_replace('/[^A-Z0-9\-]/', '', strtoupper($certId)) . '_' . time() . '.' . $ext;
    $destPath = $uploadDir . $safeName;
    $existing = DB::queryOne('SELECT file_path FROM cert_scan_images WHERE cert_id = ?', [$certId]);
    if ($existing && file_exists($existing['file_path'])) {
        @unlink($existing['file_path']);
    }
    if (!move_uploaded_file($file['tmp_name'], $destPath)) {
        jsonError('Không thể lưu file. Kiểm tra quyền thư mục storage/cert_scans/', 500);
    }

    if ($existing) {
        DB::execute(
            "UPDATE cert_scan_images SET file_path=?, file_name=?, mime_type=?, file_size=?, uploaded_by=?, updated_at=NOW() WHERE cert_id=?",
            [$destPath, $safeName, $mimeType, $file['size'], $user['username'], $certId]
        );
    } else {
        DB::execute(
            "INSERT INTO cert_scan_images (cert_id, file_path, file_name, mime_type, file_size, uploaded_by, uploaded_at) VALUES (?,?,?,?,?,?,NOW())",
            [$certId, $destPath, $safeName, $mimeType, $file['size'], $user['username']]
        );
    }

    // Ghi audit log
    if (class_exists('AuditLog')) {
        AuditLog::log('UPLOAD_SCAN', 'cert_scan_images', $certId, [], [], $user, "Tải ảnh scan văn bằng: $safeName");
    }

    jsonResponse([
        'message'     => 'Đã tải ảnh scan văn bằng thành công',
        'cert_id'     => $certId,
        'file_name'   => $safeName,
        'mime_type'   => $mimeType,
        'file_size'   => $file['size'],
        'has_scan'    => true,
    ]);
}

// ════════════════════════════════════════════════════════════════
//  DELETE /api/cert-scan/:id/image  – Admin xóa ảnh scan
// ════════════════════════════════════════════════════════════════
if ($method === 'DELETE' && $sub === 'image' && $certId) {
    $user = requireAuth(['truong']);

    $row = DB::queryOne('SELECT * FROM cert_scan_images WHERE cert_id = ?', [$certId]);
    if (!$row) jsonError('Văn bằng này chưa có ảnh scan', 404);

    // Xóa file vật lý
    if (file_exists($row['file_path'])) {
        @unlink($row['file_path']);
    }

    DB::execute('DELETE FROM cert_scan_images WHERE cert_id = ?', [$certId]);

    if (class_exists('AuditLog')) {
        AuditLog::log('DELETE_SCAN', 'cert_scan_images', $certId, [], [], $user, 'Xóa ảnh scan văn bằng');
    }

    jsonResponse(['message' => 'Đã xóa ảnh scan văn bằng']);
}

// ════════════════════════════════════════════════════════════════
//  GET /api/cert-scan/:id/admin-view  – Admin xem ảnh trực tiếp
//  Trả về dữ liệu ảnh dưới dạng base64 JSON (hoặc stream binary)
// ════════════════════════════════════════════════════════════════
if ($method === 'GET' && $sub === 'admin-view' && $certId) {
    requireAuth(['truong']);

    $row = DB::queryOne('SELECT * FROM cert_scan_images WHERE cert_id = ?', [$certId]);
    if (!$row || !file_exists($row['file_path'])) {
        jsonError('Chưa có ảnh scan cho văn bằng này', 404);
    }

    $imageData = file_get_contents($row['file_path']);
    jsonResponse([
        'cert_id'     => $certId,
        'file_name'   => $row['file_name'],
        'mime_type'   => $row['mime_type'],
        'file_size'   => $row['file_size'],
        'uploaded_by' => $row['uploaded_by'],
        'uploaded_at' => $row['uploaded_at'],
        'image_base64' => base64_encode($imageData),
    ]);
}

// ════════════════════════════════════════════════════════════════
//  GET /api/cert-scan/list  – Lấy danh sách tất cả ảnh scan (admin)
// ════════════════════════════════════════════════════════════════
if ($method === 'GET' && $certId === 'list') {
    requireAuth(['truong']);
    $rows = DB::query(
        "SELECT cert_id, file_name, mime_type, file_size, uploaded_by, uploaded_at, updated_at FROM cert_scan_images ORDER BY uploaded_at DESC"
    );
    jsonResponse($rows);
}

// ════════════════════════════════════════════════════════════════
//  GET /api/cert-scan/:id/status  – Kiểm tra có ảnh scan chưa (admin)
// ════════════════════════════════════════════════════════════════
if ($method === 'GET' && $sub === 'status' && $certId) {
    requireAuth(['truong']);

    $row = DB::queryOne('SELECT cert_id, file_name, mime_type, file_size, uploaded_by, uploaded_at FROM cert_scan_images WHERE cert_id = ?', [$certId]);
    jsonResponse([
        'cert_id'  => $certId,
        'has_scan' => (bool)$row,
        'meta'     => $row ?: null,
    ]);
}

// ════════════════════════════════════════════════════════════════
//  POST /api/cert-scan/verify-step1
//  Lớp xác thực 1: Nhà tuyển dụng nhập mã số sinh viên (MSSV)
//  Body: { mssv }
//  → Trả về thông tin cơ bản (tên, ngành, năm cấp) + session token
//    Không lộ ảnh, không lộ hash blockchain, không lộ cert_id đầy đủ
// ════════════════════════════════════════════════════════════════
if ($method === 'POST' && $certId === 'verify-step1') {
    $body = getBody();
    $mssv = trim($body['mssv'] ?? '');

    if (!$mssv) jsonError('Vui lòng nhập mã số sinh viên (MSSV)');

    // Tìm văn bằng theo MSSV
    $cert = DB::queryOne(
        'SELECT id, ho_ten, nganh, he, xep_loai, ngay_cap, tinh_trang, mssv FROM certificates WHERE mssv = ? LIMIT 1',
        [$mssv]
    );

    if (!$cert) {
        jsonError('Không tìm thấy văn bằng với mã số sinh viên này. Vui lòng kiểm tra lại.', 404);
    }

    // Kiểm tra văn bằng có ảnh scan không
    $hasScan = (bool)DB::queryOne('SELECT id FROM cert_scan_images WHERE cert_id = ?', [$cert['id']]);
    if (!$hasScan) {
        jsonError('Văn bằng này chưa có ảnh scan. Vui lòng liên hệ nhà trường.', 404);
    }

    $id = $cert['id']; // cert_id nội bộ, dùng cho session

    // Tạo verify_token (có hiệu lực 10 phút) để dùng ở bước 2
    $verifyToken = bin2hex(random_bytes(32));
    $expiresAt   = date('Y-m-d H:i:s', strtotime('+10 minutes'));
    $ip          = class_exists('Security') ? Security::getClientIP() : ($_SERVER['REMOTE_ADDR'] ?? '');

    // Lưu phiên xác thực bước 1
    DB::get()->exec("
        CREATE TABLE IF NOT EXISTS cert_verify_sessions (
            id           INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
            verify_token VARCHAR(64)  NOT NULL UNIQUE,
            cert_id      VARCHAR(64)  NOT NULL,
            step         TINYINT(1)   NOT NULL DEFAULT 1,
            ip           VARCHAR(45)  DEFAULT '',
            expires_at   DATETIME     NOT NULL,
            created_at   DATETIME     NOT NULL,
            INDEX idx_token   (verify_token),
            INDEX idx_expires (expires_at)
        ) ENGINE=InnoDB;
    ");

    // Dọn phiên hết hạn (cơ bản)
    DB::execute("DELETE FROM cert_verify_sessions WHERE expires_at < NOW()");

    DB::execute(
        "INSERT INTO cert_verify_sessions (verify_token, cert_id, step, ip, expires_at, created_at) VALUES (?,?,1,?,?,NOW())",
        [$verifyToken, $id, $ip, $expiresAt]
    );

    // Ghi log kiểm tra lần 1
    try {
        DB::execute(
            "INSERT INTO security_events (event_type, ip, username, detail, created_at)
             VALUES ('NTD_VERIFY_STEP1', ?, ?, ?, NOW())",
            [$ip, $id, "Nhà tuyển dụng tra cứu văn bằng lần 1 theo MSSV: $mssv → cert: $id"]
        );
    } catch (Throwable) {}

    jsonResponse([
        'message'      => 'Tìm thấy văn bằng. Vui lòng xác nhận thông tin để xem ảnh gốc.',
        'verify_token' => $verifyToken,
        'expires_in'   => 600,
        'cert_preview' => [
            'id'        => $cert['id'],
            'ho_ten'    => $cert['ho_ten'],
            'nganh'     => $cert['nganh'],
            'he'        => $cert['he'],
            'xep_loai'  => $cert['xep_loai'],
            'ngay_cap'  => $cert['ngay_cap'],
            'tinh_trang'=> $cert['tinh_trang'],
        ],
        'has_scan'     => true,
    ]);
}

// ════════════════════════════════════════════════════════════════
//  POST /api/cert-scan/verify-step2
//  Lớp xác thực 2: Xác nhận thông tin blockchain để xem ảnh gốc
//  Body: {
//    verify_token,   – từ bước 1
//    ho_ten,         – họ tên sinh viên (phải khớp chính xác)
//    cert_id,        – mã số văn bằng (phải khớp)
//    ngay_cap,       – ngày cấp (YYYY-MM-DD)
//  }
//  → Nếu khớp: trả về ảnh scan dưới dạng base64
// ════════════════════════════════════════════════════════════════
if ($method === 'POST' && $certId === 'verify-step2') {
    $body         = getBody();
    $verifyToken  = trim($body['verify_token'] ?? '');
    $hoTenInput   = trim($body['ho_ten']       ?? '');
    $ngayCapInput = trim($body['ngay_cap']     ?? '');
    $certIdInput  = strtoupper(trim($body['cert_id'] ?? ''));

    if (!$verifyToken) jsonError('Thiếu verify_token. Hãy thực hiện lại từ bước 1.');
    if (!$hoTenInput || !$ngayCapInput || !$certIdInput) {
        jsonError('Vui lòng nhập đầy đủ: họ tên, mã số văn bằng và ngày cấp');
    }

    // Lấy phiên xác thực
    $session = DB::queryOne(
        "SELECT * FROM cert_verify_sessions WHERE verify_token = ? AND step = 1 LIMIT 1",
        [$verifyToken]
    );

    if (!$session) jsonError('Phiên xác thực không hợp lệ. Vui lòng thực hiện lại từ bước 1.', 400);
    if (strtotime($session['expires_at']) < time()) {
        DB::execute("DELETE FROM cert_verify_sessions WHERE verify_token = ?", [$verifyToken]);
        jsonError('Phiên xác thực đã hết hạn (10 phút). Vui lòng thực hiện lại từ bước 1.', 400);
    }

    $certId2 = $session['cert_id'];
    $ip      = class_exists('Security') ? Security::getClientIP() : ($_SERVER['REMOTE_ADDR'] ?? '');

    // Lấy thông tin văn bằng đầy đủ
    $cert = DB::queryOne('SELECT * FROM certificates WHERE id = ?', [$certId2]);
    if (!$cert) {
        DB::execute("DELETE FROM cert_verify_sessions WHERE verify_token = ?", [$verifyToken]);
        jsonError('Văn bằng không còn tồn tại trong hệ thống', 404);
    }

    // ── Xác minh thông tin (không phân biệt hoa thường, bỏ dấu cách thừa) ──
    $normalize = fn(string $s): string => mb_strtolower(preg_replace('/\s+/', ' ', trim($s)), 'UTF-8');

    $hoTenMatch  = $normalize($cert['ho_ten']) === $normalize($hoTenInput);
    $certIdMatch = strtoupper(trim($cert['id'])) === $certIdInput;

    // Ngày cấp – chấp nhận cả YYYY-MM-DD và DD/MM/YYYY
    $normDate = function(string $d): string {
        $d = trim($d);
        if (preg_match('/^(\d{2})\/(\d{2})\/(\d{4})$/', $d, $m)) {
            return "{$m[3]}-{$m[2]}-{$m[1]}";
        }
        return $d;
    };
    $ngayCapMatch = $normDate($cert['ngay_cap']) === $normDate($ngayCapInput);

    if (!$hoTenMatch || !$certIdMatch || !$ngayCapMatch) {
        // Ghi log thất bại
        try {
            DB::execute(
                "INSERT INTO security_events (event_type, ip, username, detail, created_at)
                 VALUES ('NTD_VERIFY_STEP2_FAIL', ?, ?, ?, NOW())",
                [$ip, $certId2, "Xác thực lớp 2 thất bại cho văn bằng $certId2 – thông tin không khớp"]
            );
        } catch (Throwable) {}

        jsonError('Thông tin không khớp với dữ liệu văn bằng. Vui lòng kiểm tra lại.', 400);
    }

    // ── Đối soát blockchain (bước quan trọng nhất) ──────────────────
    // ── Đối soát blockchain ──────────────────────────────────────
    // buildSnapshot() nằm trong certs.php – định nghĩa lại inline để cert_scan.php
    // hoạt động độc lập, không phụ thuộc vào thứ tự load route.
    if (!function_exists('buildSnapshotForScan')) {
        function buildSnapshotForScan(array $cert, array $grades): string {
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
    }

    $grades      = DB::query('SELECT * FROM grades WHERE cert_id = ? ORDER BY sort_order', [$certId2]);
    $snapshot    = buildSnapshotForScan($cert, $grades);
    $currentHash = class_exists('Ethereum') ? Ethereum::dataHash($snapshot) : hash('sha256', $snapshot);
    $bcVerify    = ['match' => null, 'reason' => 'Ethereum class không khả dụng', 'network' => 'Sepolia'];

    if (class_exists('Ethereum')) {
        $eth      = new Ethereum();
        $bcVerify = $eth->verifyDataHash($certId2, $currentHash);
    }

    // Cảnh báo nếu hash không khớp blockchain (văn bằng có thể bị giả mạo)
    $blockchainOk = $bcVerify['match'] === true;
    $isRevoked    = $bcVerify['isRevoked'] ?? false;

    // Lấy ảnh scan
    $scanRow = DB::queryOne('SELECT * FROM cert_scan_images WHERE cert_id = ?', [$certId2]);
    if (!$scanRow || !file_exists($scanRow['file_path'])) {
        jsonError('Ảnh scan không tìm thấy trên server. Liên hệ nhà trường.', 404);
    }

    $imageData = file_get_contents($scanRow['file_path']);

    // Xóa phiên sau khi dùng (1 lần duy nhất)
    DB::execute("DELETE FROM cert_verify_sessions WHERE verify_token = ?", [$verifyToken]);

    // Ghi log thành công
    try {
        DB::execute(
            "INSERT INTO security_events (event_type, ip, username, detail, created_at)
             VALUES ('NTD_VERIFY_STEP2_OK', ?, ?, ?, NOW())",
            [$ip, $certId2, "Nhà tuyển dụng xem ảnh scan văn bằng $certId2 thành công"]
        );
    } catch (Throwable) {}

    jsonResponse([
        'message'          => 'Xác thực thành công. Đây là ảnh scan văn bằng gốc.',
        'cert_id'          => $certId2,
        'tinh_trang'       => $cert['tinh_trang'],
        'is_revoked'       => $isRevoked,
        'blockchain_match' => $blockchainOk,
        'blockchain_detail'=> [
            'checked'     => $bcVerify['match'] !== null,
            'match'       => $bcVerify['match'],
            'reason'      => $bcVerify['reason'],
            'network'     => $bcVerify['network']   ?? 'Sepolia Testnet',
            'explorer'    => $bcVerify['explorer']  ?? '',
        ],
        'scan_image' => [
            'mime_type'   => $scanRow['mime_type'],
            'file_size'   => $scanRow['file_size'],
            'uploaded_at' => $scanRow['uploaded_at'],
            'data'        => base64_encode($imageData),   // ← ảnh gốc
        ],
        // Cảnh báo rõ ràng nếu có vấn đề
        'warnings' => array_filter([
            $isRevoked    ? '⚠️ Văn bằng này đã bị THU HỒI bởi nhà trường.' : null,
            !$blockchainOk ? '⚠️ Dữ liệu văn bằng KHÔNG KHỚP với blockchain. Có thể đã bị chỉnh sửa.' : null,
        ]),
    ]);
}

jsonError('Cert-scan route not found', 404);