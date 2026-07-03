<?php
// index.php – API Entry Point
declare(strict_types=1);

set_exception_handler(function (Throwable $e) {
    if (!headers_sent()) { header('Content-Type: application/json'); http_response_code(500); }
    echo json_encode(['error'=>$e->getMessage(),'file'=>basename($e->getFile()),'line'=>$e->getLine()]);
    exit;
});
set_error_handler(function (int $errno, string $errstr, string $errfile, int $errline) {
    if (!headers_sent()) { header('Content-Type: application/json'); http_response_code(500); }
    echo json_encode(['error'=>"PHP Error [$errno]: $errstr",'file'=>basename($errfile),'line'=>$errline]);
    exit;
});

// ══════════════════════════════════════════════════════════════════════
//  1. REQUIRE – THỨ TỰ QUAN TRỌNG
//     app.php      → loadEnv, setCorsHeaders, jsonResponse, jsonError, getBody
//     database.php → class DB
//     jwt.php      → class JWT
//     helpers.php  → requireAuth()   ← PHẢI SAU jwt.php
//     security.php → class Security  ← PHẢI SAU helpers.php
//     audit_log.php→ class AuditLog  ← PHẢI SAU security.php
// ══════════════════════════════════════════════════════════════════════
if (file_exists(__DIR__ . '/app.php'))        require_once __DIR__ . '/app.php';
if (file_exists(__DIR__ . '/database.php'))   require_once __DIR__ . '/database.php';
if (file_exists(__DIR__ . '/jwt.php'))        require_once __DIR__ . '/jwt.php';
if (file_exists(__DIR__ . '/helpers.php'))    require_once __DIR__ . '/helpers.php';
if (file_exists(__DIR__ . '/security.php'))   require_once __DIR__ . '/security.php';
if (file_exists(__DIR__ . '/audit_log.php'))  require_once __DIR__ . '/audit_log.php';
if (file_exists(__DIR__ . '/ethereum.php'))   require_once __DIR__ . '/ethereum.php';
if (file_exists(__DIR__ . '/ipfs.php'))       require_once __DIR__ . '/ipfs.php';

// ══════════════════════════════════════════════════════════════════════
//  2. CORS
// ══════════════════════════════════════════════════════════════════════
if (function_exists('setCorsHeaders')) {
    setCorsHeaders();
} else {
    header("Access-Control-Allow-Origin: *");
    header("Access-Control-Allow-Methods: GET, POST, OPTIONS, PUT, DELETE, PATCH");
    header("Access-Control-Allow-Headers: Content-Type, Authorization, X-Requested-With");
    if ($_SERVER['REQUEST_METHOD'] === 'OPTIONS') { http_response_code(204); exit; }
}

// ══════════════════════════════════════════════════════════════════════
//  3. Parse URL
// ══════════════════════════════════════════════════════════════════════
$uri = '';
if (!empty($_SERVER['PATH_INFO'])) {
    $uri = $_SERVER['PATH_INFO'];
} else {
    $full       = parse_url($_SERVER['REQUEST_URI'] ?? '/', PHP_URL_PATH) ?: '/';
    $scriptName = $_SERVER['SCRIPT_NAME'] ?? '/index.php';
    if (strpos($full, $scriptName) === 0) {
        $uri = substr($full, strlen($scriptName));
    } else {
        $baseDir = rtrim(dirname($scriptName), '/');
        if ($baseDir && strpos($full, $baseDir) === 0) {
            $uri = substr($full, strlen($baseDir));
        } else {
            $uri = $full;
        }
    }
}
$uri    = trim($uri, '/');
$uri    = preg_replace('#^api/#', '', $uri);
$parts  = explode('/', strlen($uri) ? $uri : ['']);
$route  = $parts[0] ?? '';
$method = $_SERVER['REQUEST_METHOD'];

header('Content-Type: application/json');

// ══════════════════════════════════════════════════════════════════════
//  4. Routing
// ══════════════════════════════════════════════════════════════════════
switch ($route) {

    case '':
    case 'health':
        echo json_encode(['status'=>'ok','message'=>'Backend BlockCert đang hoạt động!','time'=>date('c')]);
        break;

    case 'auth':
        if (file_exists(__DIR__ . '/auth.php')) require_once __DIR__ . '/auth.php';
        else { http_response_code(500); echo json_encode(['error'=>'Không tìm thấy auth.php']); }
        break;

    case 'certs':
        if (file_exists(__DIR__ . '/certs.php')) require_once __DIR__ . '/certs.php';
        else { http_response_code(500); echo json_encode(['error'=>'Không tìm thấy certs.php']); }
        break;

    case 'import':
        if (file_exists(__DIR__ . '/import.php')) require_once __DIR__ . '/import.php';
        else { http_response_code(500); echo json_encode(['error'=>'Không tìm thấy import.php']); }
        break;

    // ── BẢO MẬT ──────────────────────────────────────────────────────
    case 'security':
        if (!class_exists('Security')) { http_response_code(500); echo json_encode(['error'=>'Không tìm thấy security.php']); break; }
        $user   = requireAuth(['truong']);
        $secSub = $parts[1] ?? '';
        if ($method === 'GET' && $secSub === 'stats') {
            echo json_encode(Security::getStats(), JSON_UNESCAPED_UNICODE); break;
        }
        if ($method === 'POST' && $secSub === 'block-ip') {
            $body = getBody();
            if (empty($body['ip'])) { http_response_code(400); echo json_encode(['error'=>'Thiếu ip']); break; }
            Security::blockIP($body['ip'], $body['reason'] ?? 'Chặn thủ công', $body['expires_at'] ?? null);
            echo json_encode(['message'=>'Đã chặn IP '.$body['ip']]); break;
        }
        if ($method === 'POST' && $secSub === 'unblock-ip') {
            $body = getBody();
            if (empty($body['ip'])) { http_response_code(400); echo json_encode(['error'=>'Thiếu ip']); break; }
            Security::unblockIP($body['ip']);
            echo json_encode(['message'=>'Đã gỡ chặn IP '.$body['ip']]); break;
        }
        if ($method === 'POST' && $secSub === 'cleanup') {
            Security::cleanup(30);
            echo json_encode(['message'=>'Đã dọn dẹp dữ liệu cũ hơn 30 ngày']); break;
        }

        // ── GET /security/login-history ─────────────────────────────
        // Lịch sử đăng nhập của 1 tài khoản, dùng cho panel quản lý TK
        // Query params:
        //   username  – bắt buộc
        //   limit     – số bản ghi (mặc định 20, tối đa 100)
        //   offset    – phân trang (mặc định 0)
        //   filter    – 'all' | 'success' | 'fail' (mặc định all)
        //   from      – YYYY-MM-DD (tuỳ chọn)
        //   to        – YYYY-MM-DD (tuỳ chọn)
        if ($method === 'GET' && $secSub === 'login-history') {
            $uname  = trim($_GET['username'] ?? '');
            $limit  = min((int)($_GET['limit']  ?? 20), 100);
            $offset = max((int)($_GET['offset'] ?? 0), 0);
            $filter = $_GET['filter'] ?? 'all';   // 'all' | 'success' | 'fail'
            $from   = $_GET['from']   ?? '';       // YYYY-MM-DD
            $to     = $_GET['to']     ?? '';       // YYYY-MM-DD

            if (!$uname) {
                http_response_code(400);
                echo json_encode(['error' => 'Thiếu tham số username']);
                break;
            }

            // ── Build WHERE ──────────────────────────────────────────
            $where  = ['username = ?'];
            $params = [$uname];

            if ($filter === 'success') { $where[] = 'success = 1'; }
            if ($filter === 'fail')    { $where[] = 'success = 0'; }

            if ($from) {
                $where[]  = 'created_at >= ?';
                $params[] = $from . ' 00:00:00';
            }
            if ($to) {
                $where[]  = 'created_at <= ?';
                $params[] = $to . ' 23:59:59';
            }

            $whereSQL = implode(' AND ', $where);

            // ── Tổng số bản ghi (cho phân trang) ────────────────────
            $countRow = DB::queryOne(
                "SELECT COUNT(*) AS total FROM security_login_attempts WHERE $whereSQL",
                $params
            );
            $total = (int)($countRow['total'] ?? 0);

            // ── Danh sách bản ghi ────────────────────────────────────
            $rows = DB::query(
                "SELECT
                    id,
                    ip,
                    success,
                    user_agent,
                    created_at
                 FROM security_login_attempts
                 WHERE $whereSQL
                 ORDER BY id DESC
                 LIMIT $limit OFFSET $offset",
                $params
            );

            // ── Thống kê tổng hợp cho username này ──────────────────
            $since10m  = date('Y-m-d H:i:s', strtotime('-10 minutes'));
            $since24h  = date('Y-m-d H:i:s', strtotime('-24 hours'));
            $since7d   = date('Y-m-d H:i:s', strtotime('-7 days'));

            $stat10m = DB::queryOne(
                "SELECT
                    SUM(success=0) AS fail,
                    SUM(success=1) AS ok
                 FROM security_login_attempts
                 WHERE username = ? AND created_at >= ?",
                [$uname, $since10m]
            );
            $stat24h = DB::queryOne(
                "SELECT
                    SUM(success=0) AS fail,
                    SUM(success=1) AS ok
                 FROM security_login_attempts
                 WHERE username = ? AND created_at >= ?",
                [$uname, $since24h]
            );
            $stat7d = DB::queryOne(
                "SELECT
                    SUM(success=0) AS fail,
                    SUM(success=1) AS ok
                 FROM security_login_attempts
                 WHERE username = ? AND created_at >= ?",
                [$uname, $since7d]
            );

            // ── IP hay dùng nhất (top 3) ─────────────────────────────
            $topIPs = DB::query(
                "SELECT ip, COUNT(*) AS cnt, SUM(success=0) AS fail, SUM(success=1) AS ok
                 FROM security_login_attempts
                 WHERE username = ? AND created_at >= ?
                 GROUP BY ip
                 ORDER BY cnt DESC
                 LIMIT 3",
                [$uname, $since7d]
            );

            echo json_encode([
                'username' => $uname,
                'total'    => $total,
                'limit'    => $limit,
                'offset'   => $offset,
                'data'     => $rows,
                'stats'    => [
                    '10m' => [
                        'fail' => (int)($stat10m['fail'] ?? 0),
                        'ok'   => (int)($stat10m['ok']   ?? 0),
                    ],
                    '24h' => [
                        'fail' => (int)($stat24h['fail'] ?? 0),
                        'ok'   => (int)($stat24h['ok']   ?? 0),
                    ],
                    '7d'  => [
                        'fail' => (int)($stat7d['fail'] ?? 0),
                        'ok'   => (int)($stat7d['ok']  ?? 0),
                    ],
                ],
                'top_ips'  => $topIPs,
            ], JSON_UNESCAPED_UNICODE);
            break;
        }

        // ── GET /security/fail-counts ────────────────────────────────
        // Số lần đăng nhập sai trong 10 phút gần nhất, nhóm theo username
        if ($method === 'GET' && $secSub === 'fail-counts') {
            $since = date('Y-m-d H:i:s', strtotime('-10 minutes'));
            $rows  = DB::query(
                "SELECT username, COUNT(*) AS fail_count,
                        MAX(created_at) AS last_fail_at,
                        MAX(ip) AS last_ip
                 FROM security_login_attempts
                 WHERE success = 0 AND created_at >= ?
                 GROUP BY username
                 ORDER BY fail_count DESC
                 LIMIT 200",
                [$since]
            );
            echo json_encode(['counts' => $rows], JSON_UNESCAPED_UNICODE);
            break;
        }

        // ── POST /security/reset-fails ───────────────────────────────
        // Xóa lịch sử thất bại của một username để gỡ đếm brute-force
        if ($method === 'POST' && $secSub === 'reset-fails') {
            $body  = getBody();
            $uname = trim($body['username'] ?? '');
            if (!$uname) {
                http_response_code(400);
                echo json_encode(['error' => 'Thiếu username']);
                break;
            }
            $since  = date('Y-m-d H:i:s', strtotime('-10 minutes'));
            $deleted = DB::execute(
                "DELETE FROM security_login_attempts
                 WHERE username = ? AND success = 0 AND created_at >= ?",
                [$uname, $since]
            );
            echo json_encode([
                'message' => "Đã xóa $deleted bản ghi thất bại của $uname",
                'deleted' => $deleted,
            ]); break;
        }

        // ── POST /security/unblock-all ───────────────────────────────
        // Gỡ khóa tất cả IP đang bị block
        if ($method === 'POST' && $secSub === 'unblock-all') {
            $count = (int)(DB::queryOne(
                "SELECT COUNT(*) AS c FROM security_ip_blocks
                 WHERE expires_at IS NULL OR expires_at > NOW()"
            )['c'] ?? 0);
            // Đặt expires_at = NOW() (hết hạn ngay) thay vì DELETE để giữ lịch sử
            DB::execute(
                "UPDATE security_ip_blocks SET expires_at = NOW()
                 WHERE expires_at IS NULL OR expires_at > NOW()"
            );
            echo json_encode([
                'message' => "Đã gỡ khóa $count IP",
                'count'   => $count,
            ]); break;
        }

        // ── GET /security/recovery-count ─────────────────────────────
        // Số lần khôi phục tài khoản thành công hôm nay
        if ($method === 'GET' && $secSub === 'recovery-count') {
            $row = DB::queryOne(
                "SELECT COUNT(*) AS cnt FROM account_recovery_otp
                 WHERE used = 1 AND created_at >= ?",
                [date('Y-m-d 00:00:00')]
            );
            echo json_encode(['count' => (int)($row['cnt'] ?? 0)]);
            break;
        }

        http_response_code(404); echo json_encode(['error'=>'Security route not found']); break;

    // ── THÔNG BÁO ────────────────────────────────────────────────────
    case 'notifications':
        if (!class_exists('AuditLog')) { http_response_code(500); echo json_encode(['error'=>'Không tìm thấy audit_log.php']); break; }
        requireAuth(['truong']);
        $nSub = $parts[1] ?? '';
        if ($method === 'GET') {
            $unread = ($_GET['unread'] ?? '') === '1';
            $limit  = min((int)($_GET['limit'] ?? 30), 100);
            echo json_encode(AuditLog::getNotifications($unread, $limit), JSON_UNESCAPED_UNICODE); break;
        }
        if ($method === 'PATCH' && $nSub === 'read-all') {
            AuditLog::markAllRead();
            echo json_encode(['message'=>'Đã đánh dấu tất cả đã đọc']); break;
        }
        if ($method === 'PATCH' && is_numeric($nSub)) {
            AuditLog::markRead((int)$nSub);
            echo json_encode(['message'=>'Đã đánh dấu đã đọc']); break;
        }
        http_response_code(404); echo json_encode(['error'=>'Notifications route not found']); break;

    // ── AUDIT LOG ────────────────────────────────────────────────────
    case 'audit':
        if (!class_exists('AuditLog')) { http_response_code(500); echo json_encode(['error'=>'Không tìm thấy audit_log.php']); break; }
        requireAuth(['truong']);
        $filter = array_filter([
            'record_id'  => $_GET['cert_id']   ?? '',
            'table'      => $_GET['table']      ?? '',
            'action'     => $_GET['action']     ?? '',
            'changed_by' => $_GET['changed_by'] ?? '',
            'from'       => $_GET['from']       ?? '',
            'to'         => $_GET['to']         ?? '',
        ]);
        $limit  = min((int)($_GET['limit']  ?? 50), 200);
        $offset = (int)($_GET['offset'] ?? 0);
        echo json_encode(AuditLog::getLogs($filter, $limit, $offset), JSON_UNESCAPED_UNICODE); break;

    // ── KHÔI PHỤC TÀI KHOẢN (không cần đăng nhập) ───────────────────
    case 'recover':
        if (file_exists(__DIR__ . '/recover.php')) require_once __DIR__ . '/recover.php';
        else { http_response_code(500); echo json_encode(['error'=>'Không tìm thấy recover.php']); }
        break;

    // ── KHÔI PHỤC NÂNG CAO + ADMIN RESET ────────────────────────────
    //  POST /api/account-recovery/send-otp
    //  POST /api/account-recovery/verify-otp
    //  POST /api/account-recovery/reset-password
    //  POST /api/account-recovery/admin-send-reset   (cần auth truong)
    case 'account-recovery':
        if (file_exists(__DIR__ . '/account_recovery.php')) require_once __DIR__ . '/account_recovery.php';
        else { http_response_code(500); echo json_encode(['error'=>'Không tìm thấy account_recovery.php']); }
        break;

    // ── DANH SÁCH & CHI TIẾT TÀI KHOẢN (admin) ──────────────────────
    //  GET /api/users              – Danh sách tất cả tài khoản
    //  GET /api/users/{username}   – Chi tiết 1 tài khoản
    case 'users':
        requireAuth(['truong']);
        $uSub   = $parts[1] ?? '';
        $uLimit = min((int)($_GET['limit'] ?? 300), 500);
        $uQ     = trim($_GET['q']    ?? '');
        $uRole  = trim($_GET['role'] ?? '');

        if ($method === 'GET' && !$uSub) {
            $sql    = "SELECT id, username, ho_ten, email, role, created_at FROM accounts WHERE 1=1";
            $params = [];
            if ($uQ) {
                $like = "%$uQ%";
                $sql .= " AND (username LIKE ? OR ho_ten LIKE ? OR email LIKE ?)";
                array_push($params, $like, $like, $like);
            }
            if ($uRole) { $sql .= " AND role = ?"; $params[] = $uRole; }
            $sql .= " ORDER BY created_at DESC LIMIT $uLimit";

            $accounts = DB::query($sql, $params);
            foreach ($accounts as &$acc) {
                $last = DB::queryOne(
                    "SELECT created_at, success, ip FROM security_login_attempts
                     WHERE username = ? ORDER BY id DESC LIMIT 1",
                    [$acc['username']]
                );
                $acc['last_login_at'] = $last['created_at'] ?? null;
                $acc['last_login_ip'] = $last['ip']         ?? null;
                $acc['last_login_ok'] = $last ? (bool)$last['success'] : null;
                unset($acc['password']);
            }
            unset($acc);
            echo json_encode($accounts, JSON_UNESCAPED_UNICODE);
            break;
        }

        if ($method === 'GET' && $uSub) {
            $acc = DB::queryOne(
                "SELECT id, username, ho_ten, email, role, created_at
                 FROM accounts WHERE username = ? LIMIT 1",
                [$uSub]
            );
            if (!$acc) { http_response_code(404); echo json_encode(['error'=>'Không tìm thấy']); break; }
            $last = DB::queryOne(
                "SELECT created_at, success, ip FROM security_login_attempts
                 WHERE username = ? ORDER BY id DESC LIMIT 1",
                [$uSub]
            );
            $acc['last_login_at'] = $last['created_at'] ?? null;
            $acc['last_login_ip'] = $last['ip']         ?? null;
            // Fail count trong 10 phút
            $failRow = DB::queryOne(
                "SELECT COUNT(*) AS cnt FROM security_login_attempts
                 WHERE username = ? AND success = 0 AND created_at >= ?",
                [$uSub, date('Y-m-d H:i:s', strtotime('-10 minutes'))]
            );
            $acc['fail_count_10min'] = (int)($failRow['cnt'] ?? 0);
            unset($acc['password']);
            echo json_encode($acc, JSON_UNESCAPED_UNICODE);
            break;
        }
        http_response_code(405); echo json_encode(['error'=>'Method not allowed']); break;

    default:
        http_response_code(404);
        echo json_encode([
            'error'  => 'Route not found',
            'debug'  => ['uri'=>$uri,'route'=>$route,'parts'=>$parts],
            'routes' => ['health','auth','certs','import','security','notifications','audit','recover','account-recovery','users'],
        ]);
        break;
    case 'cert-scan':
    if (file_exists(__DIR__ . '/cert_scan.php')) require_once __DIR__ . '/cert_scan.php';
    else { http_response_code(500); echo json_encode(['error' => 'Không tìm thấy cert_scan.php']); }
    break;
}
exit;