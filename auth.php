<?php
// auth.php – Xử lý đăng nhập và đổi mật khẩu
// requireAuth() đã chuyển sang helpers.php – KHÔNG định nghĩa lại ở đây

$method = $_SERVER['REQUEST_METHOD'];
$action = $parts[1] ?? '';

// ── POST /api/auth/login ─────────────────────────────────────────────
if ($method === 'POST' && $action === 'login') {
    $body     = getBody();
    $username = trim($body['username'] ?? '');
    $password = $body['password'] ?? '';
    if (!$username || !$password) jsonError('Thiếu username hoặc password');

    // ── BẢO MẬT: Kiểm tra brute-force TRƯỚC khi query DB ─────────────
    $clientIp  = class_exists('Security') ? Security::getClientIP() : ($_SERVER['REMOTE_ADDR'] ?? '0.0.0.0');
    $userAgent = $_SERVER['HTTP_USER_AGENT'] ?? '';
    if (class_exists('Security')) {
        Security::checkLogin($username, $clientIp);
    }

    $acc     = DB::queryOne('SELECT * FROM accounts WHERE username = ? LIMIT 1', [$username]);
    $loginOk = $acc && password_verify($password, $acc['password']);

    // ── BẢO MẬT: Ghi kết quả đăng nhập ──────────────────────────────
    if (class_exists('Security')) {
        Security::recordLogin($username, $clientIp, $loginOk, $userAgent);
    }

    if (!$loginOk) {
        jsonError('Tài khoản hoặc mật khẩu không đúng', 401);
    }

    $certId = null;
    if ($acc['role'] === 'sinhvien') {
        $cert   = DB::queryOne('SELECT id FROM certificates WHERE mssv = ? LIMIT 1', [$username]);
        $certId = $cert['id'] ?? null;
    }

    $token = JWT::encode([
        'id'       => $acc['id'],
        'username' => $acc['username'],
        'role'     => $acc['role'],
        'hoTen'    => $acc['ho_ten'],
        'certId'   => $certId,
    ]);

    jsonResponse(['token' => $token, 'role' => $acc['role'], 'hoTen' => $acc['ho_ten'], 'certId' => $certId]);
}

// ── POST /api/auth/change-password ───────────────────────────────────
if ($method === 'POST' && $action === 'change-password') {
    $user    = requireAuth();
    $body    = getBody();
    $oldPass = $body['oldPassword'] ?? '';
    $newPass = $body['newPassword'] ?? '';
    if (!$oldPass || !$newPass || strlen($newPass) < 6) {
        jsonError('Mật khẩu mới phải ít nhất 6 ký tự');
    }

    $acc = DB::queryOne('SELECT * FROM accounts WHERE id = ?', [$user['id']]);
    if (!$acc || !password_verify($oldPass, $acc['password'])) {
        jsonError('Mật khẩu cũ không đúng', 401);
    }

    DB::execute(
        'UPDATE accounts SET password = ? WHERE id = ?',
        [password_hash($newPass, PASSWORD_BCRYPT), $user['id']]
    );

    // Ghi audit log nếu có
    if (class_exists('AuditLog')) {
        AuditLog::log('UPDATE', 'accounts', (string)$user['id'], [], [], $user, 'Đổi mật khẩu');
    }

    jsonResponse(['message' => 'Đổi mật khẩu thành công']);
}

jsonError('Auth route not found', 404);