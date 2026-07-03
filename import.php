<?php
// import.php – Nhập hàng loạt văn bằng từ file Excel (.xlsx / .xls / .csv)
// ══════════════════════════════════════════════════════════════════════════
//  POST /api/import/preview   – Parse file → trả về danh sách xem trước
//  POST /api/import/execute   – Thực thi cấp văn bằng hàng loạt
//  GET  /api/import/template  – Tải file Excel mẫu
// ══════════════════════════════════════════════════════════════════════════

declare(strict_types=1);

// ── Đảm bảo các helper function tồn tại (phòng khi index.php chưa load) ──

if (!function_exists('jsonResponse')) {
    function jsonResponse(mixed $data, int $code = 200): never {
        http_response_code($code);
        header('Content-Type: application/json');
        echo json_encode($data, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
        exit;
    }
}

if (!function_exists('jsonError')) {
    function jsonError(string $msg, int $code = 400): never {
        jsonResponse(['error' => $msg], $code);
    }
}

if (!function_exists('getBody')) {
    function getBody(): array {
        $raw = file_get_contents('php://input');
        return json_decode($raw ?: '{}', true) ?? [];
    }
}

if (!function_exists('requireAuth')) {
    function requireAuth(array $roles = []): array {
        $header = '';
        if (!empty($_SERVER['HTTP_AUTHORIZATION'])) {
            $header = $_SERVER['HTTP_AUTHORIZATION'];
        } elseif (function_exists('getallheaders')) {
            $header = getallheaders()['Authorization'] ?? '';
        }
        if (!preg_match('/^Bearer\s+(\S+)$/', $header, $m)) {
            jsonError('Chưa đăng nhập', 401);
        }
        if (!class_exists('JWT')) {
            jsonError('Lỗi server: class JWT chưa được load', 500);
        }
        $payload = JWT::decode($m[1]);
        if (!$payload) jsonError('Token không hợp lệ hoặc hết hạn', 401);
        if ($roles && !in_array($payload['role'], $roles, true)) {
            jsonError('Không có quyền thực hiện thao tác này', 403);
        }
        return $payload;
    }
}

// ── Sub-route: /api/import/{sub} → $parts[1] ─────────────────────────────
// Lưu ý: trong index.php, $route = $parts[0] = 'import'
//         nên sub-action nằm ở $parts[1], KHÔNG phải $parts[2]
$importSub = $parts[1] ?? null; // 'preview' | 'execute' | 'template'

// ── Autoload PhpSpreadsheet (cài qua composer) ────────────────────────────
// Nếu chưa có: composer require phpoffice/phpspreadsheet
$autoload = __DIR__ . '/vendor/autoload.php';
if (!file_exists($autoload)) {
    jsonError(
        'Thư viện PhpSpreadsheet chưa được cài. Chạy: composer require phpoffice/phpspreadsheet',
        500
    );
}
require_once $autoload;

use PhpOffice\PhpSpreadsheet\IOFactory;
use PhpOffice\PhpSpreadsheet\Spreadsheet;
use PhpOffice\PhpSpreadsheet\Writer\Xlsx as XlsxWriter;
use PhpOffice\PhpSpreadsheet\Style\{Fill, Border, Alignment};

// ── Khởi tạo $eth và $ipfs (cần thiết cho execute) ───────────────────────────
// Các class này đã được load bởi index.php (ethereum.php, ipfs.php)
if (!isset($eth)) {
    $eth = class_exists('Ethereum') ? new Ethereum() : null;
}
if (!isset($ipfs)) {
    $ipfs = class_exists('IPFS') ? new IPFS() : null;
}

// ── Cột header bắt buộc trong sheet "Sinh Vien" ───────────────────────────
// Thứ tự: A  B      C        D       E      F       G       H
//         MSSV HoTen Nganh   He    XepLoai NgayCap DtbTL  XepLoaiRL
const REQUIRED_COLS = ['mssv', 'hoTen', 'nganh', 'xepLoai', 'ngayCap'];

// ── Cột header bắt buộc trong sheet "Bang Diem" ───────────────────────────
// MSSV | Mon | TinChi | DiemQt | DiemThi | XepLoai
const GRADE_REQUIRED = ['mssv', 'mon', 'tinChi', 'diemQt', 'diemThi', 'xepLoai'];

// ═══════════════════════════════════════════════════════
//  GET /api/import/template – Tải file Excel mẫu
// ═══════════════════════════════════════════════════════
if ($method === 'GET' && $importSub === 'template') {
    requireAuth(['truong']);
    sendExcelTemplate();
    exit;
}

// ═══════════════════════════════════════════════════════
//  POST /api/import/preview – Parse & xác thực, KHÔNG ghi DB
// ═══════════════════════════════════════════════════════
if ($method === 'POST' && $importSub === 'preview') {
    requireAuth(['truong']);

    $uploadResult = handleUpload();
    $tmpPath      = $uploadResult['path'];
    $ext          = $uploadResult['ext'];

    try {
        [$students, $gradeMap] = parseExcel($tmpPath, $ext);
        $preview = buildPreview($students, $gradeMap);
        @unlink($tmpPath);
        jsonResponse([
            'total'    => count($preview['valid']),
            'errors'   => count($preview['errors']),
            'valid'    => $preview['valid'],
            'invalid'  => $preview['errors'],
        ]);
    } catch (Throwable $e) {
        @unlink($tmpPath);
        jsonError('Không thể đọc file Excel: ' . $e->getMessage(), 422);
    }
}

// ═══════════════════════════════════════════════════════
//  POST /api/import/execute – Cấp hàng loạt văn bằng
// ═══════════════════════════════════════════════════════
if ($method === 'POST' && $importSub === 'execute') {
    $user = requireAuth(['truong']);

    if (!$ipfs || !$ipfs->isConfigured()) {
        jsonError('IPFS_PINATA_JWT chưa cấu hình. IPFS là bắt buộc trong mô hình Hybrid.', 503);
    }

    $uploadResult = handleUpload();
    $tmpPath      = $uploadResult['path'];
    $ext          = $uploadResult['ext'];

    try {
        [$students, $gradeMap] = parseExcel($tmpPath, $ext);
        $preview = buildPreview($students, $gradeMap);
        @unlink($tmpPath);
    } catch (Throwable $e) {
        @unlink($tmpPath);
        jsonError('Không thể đọc file Excel: ' . $e->getMessage(), 422);
    }

    if (empty($preview['valid'])) {
        jsonError('Không có sinh viên hợp lệ nào trong file Excel. Kiểm tra lại dữ liệu.', 422);
    }

    $results   = [];
    $succeeded = 0;
    $failed    = 0;

    // ── Quản lý nonce thủ công để tránh nonce trùng khi gửi nhiều TX liên tiếp ──
    // Lấy nonce một lần duy nhất trước vòng lặp, rồi tăng dần sau mỗi TX thành công.
    $currentNonce = null;
    if ($eth && $eth->isConfigured()) {
        try {
            $currentNonce = $eth->getCurrentNonce();
            $eth->setNonce($currentNonce);
        } catch (Throwable $e) {
            $currentNonce = null;
        }
    }

    foreach ($preview['valid'] as $sv) {
        $result = issueSingleCert($sv, $user['username'], $eth, $ipfs);
        if ($result['success']) {
            $succeeded++;
            // Tăng nonce sau TX thành công để TX tiếp theo dùng nonce đúng
            if ($currentNonce !== null && $eth) {
                $currentNonce++;
                $eth->setNonce($currentNonce);
            }
        } else {
            $failed++;
            // Nếu TX lỗi, reset nonce từ blockchain để tránh ảnh hưởng dây chuyền
            if ($currentNonce !== null && $eth) {
                try {
                    $eth->clearNonce();
                    $currentNonce = $eth->getCurrentNonce();
                    $eth->setNonce($currentNonce);
                } catch (Throwable $e) {
                    $currentNonce = null;
                    $eth->clearNonce();
                }
            }
        }
        $results[] = $result;
    }

    // Dọn dẹp nonce override sau khi xong
    if ($eth) $eth->clearNonce();

    jsonResponse([
        'total'     => count($preview['valid']),
        'succeeded' => $succeeded,
        'failed'    => $failed,
        'results'   => $results,
    ], $failed === 0 ? 201 : 207); // 207 Multi-Status nếu có lỗi một phần
}

jsonError('Import route not found', 404);

// ══════════════════════════════════════════════════════════════════════════
//  HELPER FUNCTIONS
// ══════════════════════════════════════════════════════════════════════════

/**
 * Nhận file upload, kiểm tra type, lưu tạm, trả về path + ext.
 */
function handleUpload(): array {
    if (empty($_FILES['file'])) {
        jsonError('Vui lòng upload file Excel (.xlsx, .xls, .csv)', 400);
    }
    $file = $_FILES['file'];
    if ($file['error'] !== UPLOAD_ERR_OK) {
        jsonError('Lỗi upload file: code ' . $file['error'], 400);
    }

    $origName = strtolower($file['name']);
    $ext = pathinfo($origName, PATHINFO_EXTENSION);
    if (!in_array($ext, ['xlsx', 'xls', 'csv'], true)) {
        jsonError("Định dạng file không hỗ trợ: .$ext. Chỉ chấp nhận .xlsx, .xls, .csv", 415);
    }

    $maxSize = 10 * 1024 * 1024; // 10 MB
    if ($file['size'] > $maxSize) {
        jsonError('File quá lớn (tối đa 10 MB)', 413);
    }

    $tmpPath = sys_get_temp_dir() . '/blockcert_import_' . uniqid() . '.' . $ext;
    if (!move_uploaded_file($file['tmp_name'], $tmpPath)) {
        jsonError('Không thể lưu file tạm', 500);
    }
    return ['path' => $tmpPath, 'ext' => $ext];
}

/**
 * Parse file Excel / CSV → trả về [$students[], $gradeMap[mssv => grades[]]]
 *
 * Hỗ trợ 2 cấu trúc file:
 *   A) 1 sheet "Sinh Vien" + 1 sheet "Bang Diem"
 *   B) 1 sheet duy nhất với cột ghép (MSSV | HoTen | ... | Mon1 | TinChi1 | ... | MonN | ...)
 *
 * Khuyến nghị dùng cấu trúc A (2 sheet riêng biệt) để dễ nhập nhiều môn.
 */
function parseExcel(string $path, string $ext): array {
    if ($ext === 'csv') {
        return parseCsv($path);
    }

    $reader      = IOFactory::createReaderForFile($path);
    $reader->setReadDataOnly(true);
    $spreadsheet = $reader->load($path);

    $sheetNames = $spreadsheet->getSheetNames();

    // ── Cấu trúc A: 2 sheet ──────────────────────────────────────────
    $svSheet = null;
    $bdSheet = null;
    foreach ($sheetNames as $name) {
        $normalized = mb_strtolower(trim($name));
        if (in_array($normalized, ['sinh vien', 'sinhvien', 'sinh_vien', 'students', 'sv'], true)) {
            $svSheet = $spreadsheet->getSheetByName($name);
        }
        if (in_array($normalized, ['bang diem', 'bangdiem', 'bang_diem', 'grades', 'bd'], true)) {
            $bdSheet = $spreadsheet->getSheetByName($name);
        }
    }

    if ($svSheet) {
        // Cấu trúc A
        $students = sheetToRows($svSheet, ['mssv','hoTen','nganh','he','xepLoai','ngayCap','dtbtl','xepLoaiRL']);
        $gradeMap = [];
        if ($bdSheet) {
            $gradeRows = sheetToRows($bdSheet, ['mssv','mon','tinChi','diemQt','diemThi','diemTk','xepLoai']);
            foreach ($gradeRows as $row) {
                $mssv = trim($row['mssv'] ?? '');
                if ($mssv === '') continue;
                $gradeMap[$mssv][] = [
                    'mon'     => trim($row['mon']     ?? ''),
                    'tinChi'  => (int)($row['tinChi']  ?? 3),
                    'diemQt'  => (float)($row['diemQt']  ?? 0),
                    'diemThi' => (float)($row['diemThi'] ?? 0),
                    'diemTk'  => (float)($row['diemTk']  ?? 0),
                    'xepLoai' => trim($row['xepLoai'] ?? 'A'),
                ];
            }
        }
        return [$students, $gradeMap];
    }

    // ── Cấu trúc B: 1 sheet duy nhất ─────────────────────────────────
    $sheet    = $spreadsheet->getActiveSheet();
    $students = sheetToRows($sheet, ['mssv','hoTen','nganh','he','xepLoai','ngayCap','dtbtl','xepLoaiRL']);
    // Không có bảng điểm riêng → bangDiem rỗng, sẽ báo lỗi validation sau
    return [$students, []];
}

/**
 * Đọc sheet thành mảng associative dùng hàng đầu tiên làm header.
 * Tên cột được normalize (thường hóa, bỏ dấu cách thừa).
 */
function sheetToRows(\PhpOffice\PhpSpreadsheet\Worksheet\Worksheet $sheet, array $colKeys): array {
    $rows     = $sheet->toArray(null, true, true, false);
    $header   = array_shift($rows); // hàng 1 = tiêu đề
    if (!$header) return [];

    // Build mapping header → index (tìm cột theo tên không phân biệt hoa thường)
    $colMap = [];
    foreach ($header as $idx => $cell) {
        $norm = normalizeHeader((string)$cell);
        foreach ($colKeys as $key) {
            if ($norm === normalizeHeader($key) || $norm === normalizeHeader(colAlias($key))) {
                $colMap[$key] = $idx;
            }
        }
    }

    $result = [];
    foreach ($rows as $row) {
        // Bỏ qua hàng hoàn toàn trống
        $nonEmpty = array_filter($row, fn($v) => trim((string)$v) !== '');
        if (empty($nonEmpty)) continue;

        $mapped = [];
        foreach ($colKeys as $key) {
            $idx = $colMap[$key] ?? null;
            $mapped[$key] = $idx !== null ? trim((string)($row[$idx] ?? '')) : '';
        }
        $result[] = $mapped;
    }
    return $result;
}

/**
 * Parse CSV thuần (sheet đơn giản, không có bảng điểm riêng).
 */
function parseCsv(string $path): array {
    $handle = fopen($path, 'r');
    if (!$handle) jsonError('Không thể đọc file CSV', 500);

    $header   = fgetcsv($handle, 0, ',');
    $header   = array_map(fn($h) => normalizeHeader((string)$h), $header ?? []);
    $colKeys  = ['mssv','hoTen','nganh','he','xepLoai','ngayCap','dtbtl','xepLoaiRL'];
    $colMap   = [];
    foreach ($header as $i => $h) {
        foreach ($colKeys as $k) {
            if ($h === normalizeHeader($k) || $h === normalizeHeader(colAlias($k))) {
                $colMap[$k] = $i;
            }
        }
    }

    $students = [];
    while (($row = fgetcsv($handle, 0, ',')) !== false) {
        $nonEmpty = array_filter($row, fn($v) => trim($v) !== '');
        if (empty($nonEmpty)) continue;
        $mapped = [];
        foreach ($colKeys as $key) {
            $idx = $colMap[$key] ?? null;
            $mapped[$key] = $idx !== null ? trim($row[$idx] ?? '') : '';
        }
        $students[] = $mapped;
    }
    fclose($handle);
    return [$students, []]; // CSV không hỗ trợ bảng điểm riêng
}

/**
 * Các alias tên cột phổ biến (tiếng Việt không dấu → key chuẩn).
 */
function colAlias(string $key): string {
    return match ($key) {
        'mssv'      => 'Ma So Sinh Vien',
        'hoTen'     => 'Ho Ten',
        'nganh'     => 'Nganh',
        'he'        => 'He Dao Tao',
        'xepLoai'   => 'Xep Loai',
        'ngayCap'   => 'Ngay Cap',
        'dtbtl'     => 'Diem Trung Binh',
        'xepLoaiRL' => 'Xep Loai Ren Luyen',
        'mon'       => 'Mon Hoc',
        'tinChi'    => 'Tin Chi',
        'diemQt'    => 'Diem Qua Trinh',
        'diemThi'   => 'Diem Thi',
        'diemTk'    => 'Diem Tong Ket',
        default     => $key,
    };
}

/**
 * Normalize header: thường hóa, bỏ khoảng trắng, bỏ dấu tiếng Việt.
 */
function normalizeHeader(string $h): string {
    $h = mb_strtolower(trim($h));
    // Bỏ dấu tiếng Việt
    $h = iconv('UTF-8', 'ASCII//TRANSLIT//IGNORE', $h) ?: $h;
    // Bỏ ký tự đặc biệt, chỉ giữ chữ số
    $h = preg_replace('/[^a-z0-9]/', '', $h);
    return $h;
}

/**
 * Xác thực và nhóm sinh viên → valid / errors
 */
function buildPreview(array $students, array $gradeMap): array {
    $valid  = [];
    $errors = [];

    $seen = []; // kiểm tra MSSV trùng trong file

    foreach ($students as $i => $sv) {
        $row    = $i + 2; // +2 vì hàng 1 = header
        $errs   = [];

        foreach (REQUIRED_COLS as $col) {
            if (empty($sv[$col])) {
                $errs[] = "Thiếu cột bắt buộc: $col";
            }
        }

        $mssv = strtoupper(trim($sv['mssv'] ?? ''));
        if ($mssv === '') {
            $errs[] = 'MSSV không được để trống';
        } else {
            // Kiểm tra trùng trong file
            if (isset($seen[$mssv])) {
                $errs[] = "MSSV $mssv bị trùng trong file (hàng {$seen[$mssv]})";
            } else {
                $seen[$mssv] = $row;
            }
            // Kiểm tra đã tồn tại trong DB
            $dup = DB::queryOne('SELECT id FROM certificates WHERE mssv = ?', [$mssv]);
            if ($dup) {
                $errs[] = "MSSV $mssv đã có văn bằng trong hệ thống (ID: {$dup['id']})";
            }
        }

        // Kiểm tra bảng điểm
        $bangDiem = $gradeMap[$mssv] ?? $gradeMap[strtolower($mssv)] ?? [];
        if (empty($bangDiem)) {
            $errs[] = 'Không tìm thấy bảng điểm cho MSSV này trong sheet "Bang Diem"';
        } else {
            foreach ($bangDiem as $j => $g) {
                if (empty($g['mon'])) {
                    $errs[] = "Bảng điểm dòng " . ($j + 1) . ": Tên môn học không được để trống";
                }
            }
        }

        // Validate ngày cấp (chấp nhận d/m/Y, Y-m-d, d-m-Y)
        if (!empty($sv['ngayCap'])) {
            $parsed = parseDate($sv['ngayCap']);
            if (!$parsed) {
                $errs[] = "ngayCap không hợp lệ: '{$sv['ngayCap']}' (định dạng hợp lệ: DD/MM/YYYY hoặc YYYY-MM-DD)";
            }
        }

        $entry = [
            'row'      => $row,
            'mssv'     => $mssv,
            'hoTen'    => $sv['hoTen']    ?? '',
            'nganh'    => $sv['nganh']    ?? '',
            'he'       => $sv['he']       ?: 'Đại học chính quy',
            'xepLoai'  => $sv['xepLoai']  ?? '',
            'ngayCap'  => parseDate($sv['ngayCap'] ?? '') ?: ($sv['ngayCap'] ?? ''),
            'dtbtl'    => $sv['dtbtl']    !== '' ? (float)$sv['dtbtl'] : null,
            'xepLoaiRL'=> $sv['xepLoaiRL'] ?? null,
            'bangDiem' => $bangDiem,
        ];

        if (!empty($errs)) {
            $entry['errors'] = $errs;
            $errors[]        = $entry;
        } else {
            $valid[] = $entry;
        }
    }

    return ['valid' => $valid, 'errors' => $errors];
}

/**
 * Build snapshot JSON chuẩn – nguồn dữ liệu duy nhất để tính SHA-256.
 * Định nghĩa lại ở đây để import.php hoạt động độc lập không cần certs.php.
 */
function importBuildSnapshot(array $cert, array $grades): string {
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
 * Ghi một block bất biến vào cert_history.
 */
function importWriteBlock(
    PDO $db, string $certId, string $action,
    string $txHash, string $blockNum, string $dataHash,
    ?string $prevHash, string $ethBlockNum, string $ipfsCid,
    string $changedBy, string $note, string $snapshot
): void {
    $db->prepare(
        'INSERT INTO cert_history
         (cert_id,tx_hash,block_number,data_hash,prev_data_hash,eth_block_num,ipfs_cid,action,changed_by,change_note,snapshot_json)
         VALUES (?,?,?,?,?,?,?,?,?,?,?)'
    )->execute([
        $certId, $txHash, $blockNum, $dataHash,
        $prevHash ?? '', $ethBlockNum, $ipfsCid,
        $action, $changedBy, $note, $snapshot,
    ]);
}

/**
 * Cấp 1 văn bằng – tái sử dụng logic từ POST /api/certs
 */
function issueSingleCert(array $sv, string $issuedBy, $eth, $ipfs): array {
    $db = DB::get();

    try {
        $db->beginTransaction();

        // Sinh cert ID
        $year    = date('Y');
        $maxRow  = DB::queryOne(
            "SELECT MAX(CAST(SUBSTRING(id, 11) AS UNSIGNED)) AS mx
               FROM certificates
              WHERE id REGEXP '^DHKG-{$year}-[0-9]{5}$'"
        );
        $nextNum = (int)($maxRow['mx'] ?? 0) + 1;
        $id      = 'DHKG-' . $year . '-' . str_pad((string)$nextNum, 5, '0', STR_PAD_LEFT);

        $attempt = 0;
        while ($attempt < 20 && $eth->certExistsOnChain($id)) {
            $nextNum++;
            $id = 'DHKG-' . $year . '-' . str_pad((string)$nextNum, 5, '0', STR_PAD_LEFT);
            $attempt++;
        }
        if ($attempt >= 20) {
            $db->rollBack();
            return ['success' => false, 'mssv' => $sv['mssv'], 'error' => 'Không thể sinh cert ID mới'];
        }

        // Tạo tài khoản sinh viên
        $accPw = password_hash('123456', PASSWORD_BCRYPT);
        $db->prepare('INSERT IGNORE INTO accounts (username,password,role,ho_ten) VALUES (?,?,?,?)')->execute([
            $sv['mssv'], $accPw, 'sinhvien', $sv['hoTen'],
        ]);
        $accRow = DB::queryOne('SELECT id FROM accounts WHERE username = ?', [$sv['mssv']]);

        // Lưu MySQL
        $db->prepare(
            'INSERT INTO certificates
             (id,mssv,ho_ten,nganh,he,xep_loai,ngay_cap,dtbtl,xep_loai_rl,tinh_trang,tx_hash,block_number,data_hash,eth_network,account_id)
             VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)'
        )->execute([
            $id, $sv['mssv'], $sv['hoTen'], $sv['nganh'],
            $sv['he'], $sv['xepLoai'], $sv['ngayCap'],
            $sv['dtbtl'], $sv['xepLoaiRL'] ?: null,
            'hop-le', 'pending', '0', '0x0', 'sepolia', $accRow['id'] ?? null,
        ]);

        foreach ($sv['bangDiem'] as $i => $g) {
            if (empty($g['mon'])) continue;
            $db->prepare(
                'INSERT INTO grades (cert_id,mon,tin_chi,diem_qt,diem_thi,xep_loai,sort_order) VALUES (?,?,?,?,?,?,?)'
            )->execute([$id, $g['mon'], $g['tinChi'] ?? 3, $g['diemQt'] ?? 0, $g['diemThi'] ?? 0, $g['xepLoai'] ?? 'A', $i]);
        }

        $cert     = DB::queryOne('SELECT * FROM certificates WHERE id = ?', [$id]);
        $grades   = DB::query('SELECT * FROM grades WHERE cert_id = ? ORDER BY sort_order', [$id]);
        $snapshot = importBuildSnapshot($cert, $grades);

        // Pin IPFS
        try {
            $ipfsData = $ipfs->pinJson(json_decode($snapshot, true), "BlockCert-{$id}");
            $ipfsCid  = $ipfsData['cid'];
            $ipfsUrl  = $ipfsData['url'];
        } catch (Throwable $e) {
            $db->rollBack();
            return ['success' => false, 'mssv' => $sv['mssv'], 'error' => 'Lỗi IPFS: ' . $e->getMessage()];
        }

        $dataHash = Ethereum::dataHash($snapshot);
        $txHash   = 'pending'; $blockNum = '0'; $ethBlockNum = '0x0';

        // Ghi Blockchain
        try {
            $ethResult   = $eth->issueCertificate($id, $snapshot, $issuedBy, 'Cấp hàng loạt qua Excel – Hybrid');
            $txHash      = $ethResult['txHash'];
            $blockNum    = (string)$ethResult['blockNumber'];
            $ethBlockNum = $ethResult['ethBlockNum'] ?? '0x0';
        } catch (Throwable $e) {
            $db->rollBack();
            return ['success' => false, 'mssv' => $sv['mssv'], 'error' => 'Lỗi Blockchain: ' . $e->getMessage()];
        }

        $db->prepare(
            'UPDATE certificates SET tx_hash=?,block_number=?,data_hash=?,ipfs_cid=?,ipfs_url=? WHERE id=?'
        )->execute([$txHash, $blockNum, $dataHash, $ipfsCid, $ipfsUrl, $id]);

        importWriteBlock($db, $id, 'CREATE', $txHash, $blockNum, $dataHash, null, $ethBlockNum, $ipfsCid, $issuedBy, 'Cấp hàng loạt qua Excel – Hybrid', $snapshot);

        $db->commit();

        return [
            'success'  => true,
            'mssv'     => $sv['mssv'],
            'hoTen'    => $sv['hoTen'],
            'certId'   => $id,
            'txHash'   => $txHash,
            'ipfsCid'  => $ipfsCid,
            'explorer' => "https://sepolia.etherscan.io/tx/{$txHash}",
        ];

    } catch (Throwable $e) {
        $db->rollBack();
        return ['success' => false, 'mssv' => $sv['mssv'] ?? '?', 'error' => $e->getMessage()];
    }
}

/**
 * Parse ngày: chấp nhận DD/MM/YYYY, YYYY-MM-DD, DD-MM-YYYY
 * Trả về YYYY-MM-DD (chuẩn MySQL) hoặc null nếu không parse được.
 */
function parseDate(string $s): ?string {
    $s = trim($s);
    // YYYY-MM-DD
    if (preg_match('/^(\d{4})-(\d{2})-(\d{2})$/', $s, $m)) {
        return checkdate((int)$m[2], (int)$m[3], (int)$m[1]) ? $s : null;
    }
    // DD/MM/YYYY hoặc DD-MM-YYYY
    if (preg_match('/^(\d{1,2})[\/\-](\d{1,2})[\/\-](\d{4})$/', $s, $m)) {
        return checkdate((int)$m[2], (int)$m[1], (int)$m[3])
            ? sprintf('%04d-%02d-%02d', $m[3], $m[2], $m[1])
            : null;
    }
    // Số serial Excel (số nguyên)
    if (is_numeric($s)) {
        $ts = \PhpOffice\PhpSpreadsheet\Shared\Date::excelToTimestamp((float)$s);
        return date('Y-m-d', $ts);
    }
    return null;
}

/**
 * Tạo file Excel mẫu và gửi về client.
 */
function sendExcelTemplate(): void {
    $spreadsheet = new Spreadsheet();

    // ── Sheet 1: Sinh Vien ───────────────────────────────────────────────
    $svSheet = $spreadsheet->getActiveSheet();
    $svSheet->setTitle('Sinh Vien');

    $svHeaders = [
        'A1' => 'MSSV',
        'B1' => 'HoTen',
        'C1' => 'Nganh',
        'D1' => 'He',
        'E1' => 'XepLoai',
        'F1' => 'NgayCap',
        'G1' => 'DtbTL',
        'H1' => 'XepLoaiRL',
    ];
    foreach ($svHeaders as $cell => $val) {
        $svSheet->setCellValue($cell, $val);
    }

    // Dữ liệu mẫu – 2 sinh viên
    $svData = [
        ['SV001', 'Nguyễn Văn An', 'Công nghệ thông tin', 'Đại học chính quy', 'Giỏi', '15/06/2024', 3.50, 'Tốt'],
        ['SV002', 'Trần Thị Bình', 'Kế toán',             'Đại học chính quy', 'Khá',  '15/06/2024', 3.10, 'Khá'],
    ];
    $svSheet->fromArray($svData, null, 'A2');

    // Style header
    styleHeader($svSheet, 'A1:H1');
    foreach (['A','B','C','D','E','F','G','H'] as $col) {
        $svSheet->getColumnDimension($col)->setAutoSize(true);
    }

    // ── Sheet 2: Bang Diem ───────────────────────────────────────────────
    $bdSheet = $spreadsheet->createSheet();
    $bdSheet->setTitle('Bang Diem');

    $bdHeaders = [
        'A1' => 'MSSV',
        'B1' => 'Mon',
        'C1' => 'TinChi',
        'D1' => 'DiemQt',
        'E1' => 'DiemThi',
        'F1' => 'DiemTk',
        'G1' => 'XepLoai',
    ];
    foreach ($bdHeaders as $cell => $val) {
        $bdSheet->setCellValue($cell, $val);
    }

    // Dữ liệu mẫu bảng điểm
    $bdData = [
        ['SV001', 'Toán cao cấp',          3, 8.5, 9.0, 8.8, 'A'],
        ['SV001', 'Lập trình hướng đối tượng', 4, 9.0, 8.5, 8.7, 'A'],
        ['SV001', 'Cơ sở dữ liệu',         3, 7.5, 8.0, 7.8, 'B'],
        ['SV002', 'Kinh tế vi mô',          3, 7.0, 7.5, 7.3, 'B'],
        ['SV002', 'Nguyên lý kế toán',      3, 8.0, 8.5, 8.3, 'A'],
    ];
    $bdSheet->fromArray($bdData, null, 'A2');

    styleHeader($bdSheet, 'A1:G1');
    foreach (['A','B','C','D','E','F','G'] as $col) {
        $bdSheet->getColumnDimension($col)->setAutoSize(true);
    }

    // Thêm sheet hướng dẫn
    $guideSheet = $spreadsheet->createSheet();
    $guideSheet->setTitle('Huong Dan');
    $guide = [
        ['HƯỚNG DẪN NHẬP DỮ LIỆU VĂN BẰNG HÀ LOẠT'],
        [''],
        ['Sheet "Sinh Vien":'],
        ['  MSSV       – Mã số sinh viên (bắt buộc, không trùng)'],
        ['  HoTen      – Họ và tên đầy đủ (bắt buộc)'],
        ['  Nganh      – Ngành học (bắt buộc)'],
        ['  He         – Hệ đào tạo (mặc định: Đại học chính quy)'],
        ['  XepLoai    – Xếp loại tốt nghiệp: Xuất sắc / Giỏi / Khá / Trung bình (bắt buộc)'],
        ['  NgayCap    – Ngày cấp bằng định dạng DD/MM/YYYY (bắt buộc)'],
        ['  DtbTL      – Điểm trung bình tích lũy (tùy chọn)'],
        ['  XepLoaiRL  – Xếp loại rèn luyện (tùy chọn)'],
        [''],
        ['Sheet "Bang Diem":'],
        ['  MSSV       – Phải khớp với MSSV trong sheet "Sinh Vien"'],
        ['  Mon        – Tên môn học (bắt buộc)'],
        ['  TinChi     – Số tín chỉ (mặc định: 3)'],
        ['  DiemQt     – Điểm quá trình'],
        ['  DiemThi    – Điểm thi'],
        ['  DiemTk     – Điểm tổng kết'],
        ['  XepLoai    – A / B / C / D'],
        [''],
        ['Lưu ý:'],
        ['  • Mỗi sinh viên trong sheet "Bang Diem" có thể có nhiều hàng (nhiều môn học)'],
        ['  • Không để trống MSSV hoặc bất kỳ cột bắt buộc nào'],
        ['  • Mỗi MSSV chỉ được cấp 1 văn bằng'],
    ];
    foreach ($guide as $i => $row) {
        $guideSheet->fromArray($row, null, 'A' . ($i + 1));
    }
    $guideSheet->getColumnDimension('A')->setWidth(70);
    $guideSheet->getStyle('A1')->getFont()->setBold(true)->setSize(14);
    $guideSheet->getStyle('A3')->getFont()->setBold(true);
    $guideSheet->getStyle('A13')->getFont()->setBold(true);
    $guideSheet->getStyle('A22')->getFont()->setBold(true);

    // Chuyển về sheet đầu
    $spreadsheet->setActiveSheetIndex(0);

    // Xuất file
    header('Content-Type: application/vnd.openxmlformats-officedocument.spreadsheetml.sheet');
    header('Content-Disposition: attachment; filename="mau-nhap-van-bang.xlsx"');
    header('Cache-Control: max-age=0');

    $writer = new XlsxWriter($spreadsheet);
    $writer->save('php://output');
    exit;
}

function styleHeader(\PhpOffice\PhpSpreadsheet\Worksheet\Worksheet $sheet, string $range): void {
    $sheet->getStyle($range)->applyFromArray([
        'font'      => ['bold' => true, 'color' => ['argb' => 'FFFFFFFF']],
        'fill'      => ['fillType' => Fill::FILL_SOLID, 'startColor' => ['argb' => 'FF1E3A5F']],
        'alignment' => ['horizontal' => Alignment::HORIZONTAL_CENTER],
        'borders'   => ['allBorders' => ['borderStyle' => Border::BORDER_THIN]],
    ]);
}