<?php
// account_recovery.php – Quản lý bảo mật tài khoản & khôi phục mật khẩu
// ══════════════════════════════════════════════════════════════════════
// Routes (KHÔNG cần đăng nhập):
//   POST /api/account-recovery/send-otp         – Gửi OTP qua email
//   POST /api/account-recovery/verify-otp       – Xác minh OTP
//   POST /api/account-recovery/reset-password   – Đặt lại mật khẩu mới
//
// Routes (Admin – cần role 'truong'):
//   GET  /api/account-recovery/admin-send-reset     – Admin gửi email reset cho SV
//   POST /api/account-recovery/admin-send-reset
//
// Routes Security (Admin):
//   GET  /api/security/fail-counts               – Số lần đăng nhập sai theo user
//   GET  /api/security/login-history             – Lịch sử đăng nhập theo user
//   GET  /api/security/recovery-count            – Số lần khôi phục hôm nay
//   POST /api/security/reset-fails               – Xóa lịch sử thất bại của user
//   POST /api/security/unblock-all               – Gỡ khóa tất cả IP
//
// Routes Users (Admin):
//   GET  /api/users                              – Danh sách tài khoản + trạng thái bảo mật
//   GET  /api/users/{username}                   – Chi tiết 1 tài khoản
// ══════════════════════════════════════════════════════════════════════

declare(strict_types=1);

$action = $parts[1] ?? '';
$sub    = $parts[2] ?? '';

// ─── Đảm bảo bảng OTP tồn tại ────────────────────────────────────────
_ar_ensureTable();

// ════════════════════════════════════════════════════════════════════
//  PUBLIC ROUTES – Không cần đăng nhập
// ════════════════════════════════════════════════════════════════════

// ── STEP 1: Gửi OTP ──────────────────────────────────────────────
if ($method === 'POST' && $action === 'send-otp') {
    $body     = getBody();
    $username = trim(strtolower($body['username'] ?? ''));
    $hoTen    = trim($body['ho_ten']   ?? '');
    $email    = trim(strtolower($body['email']    ?? ''));

    if (!$username || !$hoTen || !$email) {
        jsonError('Vui lòng nhập đầy đủ: MSSV, họ tên và email');
    }
    if (!filter_var($email, FILTER_VALIDATE_EMAIL)) {
        jsonError('Địa chỉ email không hợp lệ');
    }

    // Rate limit: tối đa 3 lần / 15 phút
    $ip = class_exists('Security') ? Security::getClientIP() : ($_SERVER['REMOTE_ADDR'] ?? '');
    $recentRow = DB::queryOne(
        "SELECT COUNT(*) AS cnt FROM account_recovery_otp
         WHERE username = ? AND created_at >= ? AND used = 0",
        [$username, date('Y-m-d H:i:s', strtotime('-15 minutes'))]
    );
    if ((int)($recentRow['cnt'] ?? 0) >= 3) {
        jsonError('Bạn đã yêu cầu quá nhiều lần. Vui lòng thử lại sau 15 phút.', 429);
    }

    // Tìm tài khoản
    $acc = DB::queryOne("SELECT * FROM accounts WHERE LOWER(username) = ? LIMIT 1", [$username]);
    if (!$acc) {
        jsonError('Thông tin không khớp. Vui lòng kiểm tra lại.', 400);
    }

    // Kiểm tra họ tên
    $norm = fn(string $s) => mb_strtolower(preg_replace('/\s+/', ' ', trim($s)));
    if ($norm($acc['ho_ten'] ?? '') !== $norm($hoTen)) {
        jsonError('Thông tin không khớp. Vui lòng kiểm tra lại.', 400);
    }

    // Kiểm tra email
    $accEmail = strtolower(trim($acc['email'] ?? ''));
    if (!$accEmail) {
        jsonError('Tài khoản này chưa có email đăng ký. Liên hệ nhà trường để hỗ trợ.', 400);
    }
    if ($accEmail !== $email) {
        jsonError('Thông tin không khớp. Vui lòng kiểm tra lại.', 400);
    }

    // Tạo OTP 6 số + session token
    $otp   = str_pad((string)random_int(0, 999999), 6, '0', STR_PAD_LEFT);
    $token = bin2hex(random_bytes(32));
    $hash  = password_hash($otp, PASSWORD_BCRYPT);
    $exp   = date('Y-m-d H:i:s', strtotime('+10 minutes'));

    // Xóa OTP cũ
    DB::execute("DELETE FROM account_recovery_otp WHERE username = ? AND used = 0", [$username]);

    // Lưu OTP mới
    DB::execute(
        "INSERT INTO account_recovery_otp (username, email, otp_hash, token, expires_at, created_at, ip)
         VALUES (?, ?, ?, ?, ?, NOW(), ?)",
        [$username, $email, $hash, $token, $exp, $ip]
    );

    // Gửi email
    $sent = _ar_sendOtpEmail($email, $acc['ho_ten'], $otp, $username);

    // Ghi log bảo mật
    _ar_logEvent('RECOVERY_OTP_SENT', $ip, $username, 'Gửi OTP khôi phục tài khoản');
    // Ghi notification
    _ar_notify('🔑 YÊU CẦU KHÔI PHỤC TÀI KHOẢN', [
        'username' => $username,
        'ho_ten'   => $acc['ho_ten'],
        'email'    => _ar_maskEmail($email),
        'ip'       => $ip,
        'action'   => 'Sinh viên yêu cầu khôi phục mật khẩu qua email OTP',
    ]);

    jsonResponse([
        'message'      => 'Mã OTP đã gửi đến ' . _ar_maskEmail($email),
        'token'        => $token,
        'masked_email' => _ar_maskEmail($email),
        'expires_in'   => 600,
        'email_sent'   => $sent,
    ]);
}

// ── STEP 2: Xác minh OTP ─────────────────────────────────────────
if ($method === 'POST' && $action === 'verify-otp') {
    $body  = getBody();
    $token = trim($body['token'] ?? '');
    $otp   = trim($body['otp']   ?? '');

    if (!$token || !$otp) jsonError('Thiếu token hoặc mã OTP');

    $row = DB::queryOne(
        "SELECT * FROM account_recovery_otp WHERE token = ? AND used = 0 LIMIT 1",
        [$token]
    );

    if (!$row)                                    jsonError('Yêu cầu không hợp lệ hoặc đã hết hạn', 400);
    if (strtotime($row['expires_at']) < time())   jsonError('Mã OTP đã hết hạn. Hãy yêu cầu mã mới.', 400);
    if (!password_verify($otp, $row['otp_hash'])) jsonError('Mã OTP không đúng', 400);

    // Cấp reset token (5 phút)
    $resetToken = bin2hex(random_bytes(32));
    DB::execute(
        "UPDATE account_recovery_otp SET token = ?, expires_at = ? WHERE id = ?",
        [$resetToken, date('Y-m-d H:i:s', strtotime('+5 minutes')), $row['id']]
    );

    jsonResponse([
        'message'     => 'Xác minh thành công! Hãy đặt mật khẩu mới.',
        'reset_token' => $resetToken,
    ]);
}

// ── STEP 3: Đặt lại mật khẩu ─────────────────────────────────────
if ($method === 'POST' && $action === 'reset-password') {
    $body        = getBody();
    $resetToken  = trim($body['reset_token']  ?? '');
    $newPassword = trim($body['new_password'] ?? '');

    if (!$resetToken || !$newPassword) jsonError('Thiếu reset_token hoặc mật khẩu mới');
    if (strlen($newPassword) < 6)      jsonError('Mật khẩu mới phải ít nhất 6 ký tự');

    $row = DB::queryOne(
        "SELECT * FROM account_recovery_otp WHERE token = ? AND used = 0 LIMIT 1",
        [$resetToken]
    );
    if (!$row)                                 jsonError('Phiên không hợp lệ hoặc đã dùng', 400);
    if (strtotime($row['expires_at']) < time()) jsonError('Phiên đã hết hạn. Hãy bắt đầu lại.', 400);

    $ip = class_exists('Security') ? Security::getClientIP() : ($_SERVER['REMOTE_ADDR'] ?? '');

    // Cập nhật mật khẩu
    DB::execute(
        "UPDATE accounts SET password = ? WHERE username = ?",
        [password_hash($newPassword, PASSWORD_BCRYPT), $row['username']]
    );

    // Đánh dấu token đã dùng
    DB::execute("UPDATE account_recovery_otp SET used = 1 WHERE id = ?", [$row['id']]);

    // Gỡ khóa IP của user (nếu bị block vì brute-force)
    _ar_unblockUserIP($row['username']);

    // Xóa lịch sử fail của username này
    DB::execute(
        "DELETE FROM security_login_attempts WHERE username = ? AND success = 0",
        [$row['username']]
    );

    // Gửi email xác nhận
    _ar_sendPasswordChangedEmail($row['email'], $row['username'], $ip);

    // Ghi log + notification
    _ar_logEvent('ACCOUNT_RECOVERED', $ip, $row['username'], 'Khôi phục mật khẩu thành công');
    _ar_notify('✅ TÀI KHOẢN ĐÃ ĐƯỢC KHÔI PHỤC', [
        'username'   => $row['username'],
        'email'      => $row['email'],
        'ip'         => $ip,
        'thoi_gian'  => date('d/m/Y H:i:s'),
        'action'     => 'Sinh viên đã đặt lại mật khẩu thành công, IP đã được gỡ khóa',
    ]);

    // Ghi audit log nếu có
    if (class_exists('AuditLog')) {
        AuditLog::log('UPDATE', 'accounts', $row['username'], [], [],
            ['username' => 'system', 'role' => 'system', 'hoTen' => 'Hệ thống'],
            'Khôi phục mật khẩu qua OTP email'
        );
    }

    jsonResponse(['message' => 'Mật khẩu đã được cập nhật thành công! Bạn có thể đăng nhập ngay.']);
}

// ════════════════════════════════════════════════════════════════════
//  ADMIN ROUTES – Cần role 'truong'
// ════════════════════════════════════════════════════════════════════

// ── Admin gửi email reset cho sinh viên ──────────────────────────
if (($method === 'POST' || $method === 'GET') && $action === 'admin-send-reset') {
    $admin = requireAuth(['truong']);
    $body  = $method === 'POST' ? getBody() : [];
    $username = trim(($body['username'] ?? $_GET['username'] ?? ''));
    if (!$username) jsonError('Thiếu username');

    $acc = DB::queryOne("SELECT * FROM accounts WHERE username = ? LIMIT 1", [$username]);
    if (!$acc)             jsonError('Không tìm thấy tài khoản', 404);
    if (!($acc['email'] ?? '')) jsonError('Tài khoản này chưa có email đăng ký', 400);

    // Tạo OTP và gửi email (tái sử dụng logic send-otp)
    $otp   = str_pad((string)random_int(0, 999999), 6, '0', STR_PAD_LEFT);
    $token = bin2hex(random_bytes(32));
    $hash  = password_hash($otp, PASSWORD_BCRYPT);
    $exp   = date('Y-m-d H:i:s', strtotime('+15 minutes'));
    $ip    = class_exists('Security') ? Security::getClientIP() : ($_SERVER['REMOTE_ADDR'] ?? '');

    DB::execute("DELETE FROM account_recovery_otp WHERE username = ? AND used = 0", [$username]);
    DB::execute(
        "INSERT INTO account_recovery_otp (username, email, otp_hash, token, expires_at, created_at, ip)
         VALUES (?, ?, ?, ?, ?, NOW(), ?)",
        [$username, $acc['email'], $hash, $token, $exp, $ip]
    );

    $sent = _ar_sendAdminResetEmail($acc['email'], $acc['ho_ten'], $otp, $username, $admin['hoTen'] ?? 'Nhà trường');

    _ar_logEvent('ADMIN_RESET_EMAIL_SENT', $ip, $username,
        "Admin {$admin['username']} gửi email đặt lại mật khẩu cho $username");
    _ar_notify('📧 ADMIN GỬI EMAIL ĐẶT LẠI MẬT KHẨU', [
        'admin'    => $admin['username'],
        'target'   => $username,
        'email'    => $acc['email'],
        'ip_admin' => $ip,
    ]);

    jsonResponse([
        'message'    => "Đã gửi email đặt lại mật khẩu đến {$acc['email']}",
        'email_sent' => $sent,
    ]);
}

// ════════════════════════════════════════════════════════════════════
//  SECURITY SUB-ROUTES (được gọi qua route 'security' ở index.php
//  nhưng cũng handle ở đây nếu route là 'account-recovery')
// ════════════════════════════════════════════════════════════════════
// (Các route /security/* đã xử lý trong index.php switch-case 'security')

jsonError('Account recovery route not found', 404);

// ════════════════════════════════════════════════════════════════════
//  PRIVATE HELPERS
// ════════════════════════════════════════════════════════════════════

function _ar_ensureTable(): void {
    static $done = false;
    if ($done) return;
    $done = true;
    try {
        DB::get()->exec("
            CREATE TABLE IF NOT EXISTS account_recovery_otp (
              id         INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
              username   VARCHAR(64)  NOT NULL,
              email      VARCHAR(128) NOT NULL,
              otp_hash   VARCHAR(255) NOT NULL,
              token      VARCHAR(128) NOT NULL UNIQUE,
              used       TINYINT(1)   DEFAULT 0,
              expires_at DATETIME     NOT NULL,
              created_at DATETIME     NOT NULL,
              ip         VARCHAR(45)  DEFAULT '',
              INDEX idx_username (username),
              INDEX idx_token    (token),
              INDEX idx_expires  (expires_at)
            ) ENGINE=InnoDB;
        ");
    } catch (Throwable) {}
}

function _ar_logEvent(string $type, string $ip, string $username, string $detail): void {
    try {
        DB::execute(
            "INSERT INTO security_events (event_type, ip, username, detail, created_at)
             VALUES (?, ?, ?, ?, NOW())",
            [$type, $ip, $username, $detail]
        );
    } catch (Throwable) {}
}

function _ar_notify(string $title, array $ctx): void {
    try {
        $msg = $title . "\n";
        foreach ($ctx as $k => $v) $msg .= "  $k: $v\n";
        DB::execute(
            "INSERT INTO notifications (type, title, message, context_json, created_at)
             VALUES ('recovery', ?, ?, ?, NOW())",
            [$title, $msg, json_encode($ctx, JSON_UNESCAPED_UNICODE)]
        );
    } catch (Throwable) {}
}

function _ar_unblockUserIP(string $username): void {
    try {
        // Tìm các block có reason chứa username và gỡ bỏ
        $blocks = DB::query(
            "SELECT ip FROM security_ip_blocks WHERE reason LIKE ? AND (expires_at IS NULL OR expires_at > NOW())",
            ["%$username%"]
        );
        foreach ($blocks as $b) {
            DB::execute("DELETE FROM security_ip_blocks WHERE ip = ?", [$b['ip']]);
        }
        // Tìm thêm theo IP gần nhất của user
        $lastAttempt = DB::queryOne(
            "SELECT ip FROM security_login_attempts WHERE username = ? ORDER BY id DESC LIMIT 1",
            [$username]
        );
        if ($lastAttempt) {
            DB::execute("DELETE FROM security_ip_blocks WHERE ip = ?", [$lastAttempt['ip']]);
        }
    } catch (Throwable) {}
}

function _ar_maskEmail(string $email): string {
    [$local, $domain] = explode('@', $email, 2);
    $visible = min(3, strlen($local));
    return substr($local, 0, $visible) . str_repeat('*', max(0, strlen($local) - $visible)) . '@' . $domain;
}

// ── Email gửi OTP cho sinh viên tự yêu cầu ───────────────────────
function _ar_sendOtpEmail(string $to, string $name, string $otp, string $username): bool {
    $siteName = getenv('APP_NAME') ?: 'BlockCert – Đại học Kiên Giang';
    $subject  = "[$siteName] Mã xác nhận khôi phục tài khoản";
    $html = _ar_buildOtpEmailHTML($siteName, $name, $username, $otp, 10, false);
    return _ar_sendMail($to, $subject, $html);
}

// ── Email gửi OTP do Admin kích hoạt ─────────────────────────────
function _ar_sendAdminResetEmail(string $to, string $name, string $otp, string $username, string $adminName): bool {
    $siteName = getenv('APP_NAME') ?: 'BlockCert – Đại học Kiên Giang';
    $subject  = "[$siteName] Nhà trường yêu cầu đặt lại mật khẩu";
    $html = _ar_buildOtpEmailHTML($siteName, $name, $username, $otp, 15, true, $adminName);
    return _ar_sendMail($to, $subject, $html);
}

// ── Email xác nhận đã đổi mật khẩu thành công ────────────────────
function _ar_sendPasswordChangedEmail(string $to, string $username, string $ip): void {
    $siteName = getenv('APP_NAME') ?: 'BlockCert – Đại học Kiên Giang';
    $subject  = "[$siteName] Mật khẩu của bạn đã được thay đổi";
    $time     = date('d/m/Y H:i:s');
    $html = <<<HTML
<!DOCTYPE html><html lang="vi"><head><meta charset="UTF-8"></head>
<body style="margin:0;padding:0;background:#f4f6fb;font-family:'Inter',Arial,sans-serif">
<table width="100%" cellpadding="0" cellspacing="0" style="background:#f4f6fb;padding:40px 20px"><tr><td align="center">
<table width="540" cellpadding="0" cellspacing="0" style="background:#fff;border-radius:18px;overflow:hidden;box-shadow:0 4px 24px rgba(0,0,0,0.08)">
  <tr><td style="background:linear-gradient(135deg,#1e3a5f,#2d5986);padding:28px 36px;text-align:center">
    <span style="font-size:24px;font-weight:800;color:#fff">⛓ $siteName</span>
  </td></tr>
  <tr><td style="background:#f0fff8;border-left:4px solid #00c896;padding:14px 36px">
    <p style="margin:0;font-size:14px;color:#00796b">✅ <strong>Mật khẩu đã được cập nhật thành công</strong></p>
  </td></tr>
  <tr><td style="padding:30px 36px">
    <p style="font-size:14px;color:#4a5568;line-height:1.7;margin:0 0 16px">
      Mật khẩu tài khoản <strong style="color:#1e3a5f">$username</strong> vừa được đặt lại thành công.
    </p>
    <table width="100%" cellpadding="10" cellspacing="0" style="background:#f8f9fa;border-radius:10px;font-size:13px;color:#4a5568;margin-bottom:20px">
      <tr><td width="130" style="font-weight:600;color:#1a2340">Thời gian:</td><td>$time</td></tr>
      <tr><td style="font-weight:600;color:#1a2340">IP thực hiện:</td><td>$ip</td></tr>
    </table>
    <div style="background:#fffbeb;border:1px solid #fde68a;border-radius:10px;padding:14px 18px">
      <p style="margin:0;font-size:13px;color:#92400e">⚠️ Nếu bạn không thực hiện việc này, hãy liên hệ quản trị viên ngay lập tức.</p>
    </div>
  </td></tr>
  <tr><td style="background:#f8faff;border-top:1px solid #eef1f8;padding:18px 36px;text-align:center">
    <p style="margin:0;font-size:12px;color:#adb5bd">© $siteName · Email tự động, vui lòng không trả lời.</p>
  </td></tr>
</table></td></tr></table></body></html>
HTML;
    _ar_sendMail($to, $subject, $html);
}

// ── Build OTP email HTML ──────────────────────────────────────────
function _ar_buildOtpEmailHTML(
    string $siteName, string $name, string $username,
    string $otp, int $expireMin, bool $byAdmin = false, string $adminName = ''
): string {
    $year      = date('Y');
    $adminNote = $byAdmin
        ? "<div style='background:#e8f4fd;border:1px solid #bee3f8;border-radius:10px;padding:13px 16px;margin-bottom:18px;font-size:13px;color:#2b6cb0'>📋 <strong>$adminName</strong> (nhà trường) đã yêu cầu đặt lại mật khẩu cho tài khoản của bạn.</div>"
        : '';
    return <<<HTML
<!DOCTYPE html><html lang="vi"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1"></head>
<body style="margin:0;padding:0;background:#f4f6fb;font-family:'Inter',Arial,sans-serif">
<table width="100%" cellpadding="0" cellspacing="0" style="background:#f4f6fb;padding:40px 20px"><tr><td align="center">
<table width="560" cellpadding="0" cellspacing="0" style="background:#fff;border-radius:20px;overflow:hidden;box-shadow:0 4px 24px rgba(0,0,0,0.08)">
  <tr><td style="background:linear-gradient(135deg,#1e3a5f 0%,#2d5986 100%);padding:32px 40px;text-align:center">
    <span style="font-size:26px;font-weight:800;color:#fff">⛓ $siteName</span>
    <p style="color:rgba(255,255,255,0.6);font-size:13px;margin:6px 0 0">Hệ thống quản lý văn bằng Blockchain</p>
  </td></tr>
  <tr><td style="background:#fff8f0;border-left:4px solid #ff9800;padding:14px 40px">
    <p style="margin:0;font-size:14px;color:#e65100">🔑 <strong>Yêu cầu khôi phục tài khoản</strong></p>
  </td></tr>
  <tr><td style="padding:32px 40px">
    <p style="font-size:15px;color:#1a2340;margin:0 0 6px">Xin chào, <strong>$name</strong>,</p>
    $adminNote
    <p style="font-size:14px;color:#4a5568;line-height:1.6;margin:0 0 22px">
      Chúng tôi nhận được yêu cầu khôi phục mật khẩu cho tài khoản <strong style="color:#1e3a5f">$username</strong>.
      Sử dụng mã bên dưới để xác nhận danh tính:
    </p>
    <!-- OTP Box -->
    <div style="text-align:center;margin:0 0 24px">
      <div style="display:inline-block;background:linear-gradient(135deg,#6c63ff,#4fc3f7);border-radius:16px;padding:24px 48px">
        <div style="font-size:11px;font-weight:700;letter-spacing:.15em;text-transform:uppercase;color:rgba(255,255,255,0.7);margin-bottom:8px">MÃ XÁC NHẬN</div>
        <div style="font-size:40px;font-weight:800;color:#fff;letter-spacing:12px;font-family:'Courier New',monospace">$otp</div>
      </div>
      <p style="font-size:13px;color:#ff6b6b;margin:12px 0 0">⏱ Mã có hiệu lực trong <strong>$expireMin phút</strong></p>
    </div>
    <table width="100%" cellpadding="10" cellspacing="0" style="background:#f8f9fa;border-radius:12px;margin-bottom:24px;font-size:13px">
      <tr><td width="140" style="font-weight:600;color:#1a2340">Tài khoản:</td><td style="color:#4a5568">$username</td></tr>
      <tr><td style="font-weight:600;color:#1a2340">Họ và tên:</td><td style="color:#4a5568">$name</td></tr>
    </table>
    <div style="background:#fff3cd;border:1px solid #ffc107;border-radius:10px;padding:13px 16px">
      <p style="margin:0;font-size:13px;color:#856404">⚠️ Không chia sẻ mã này với bất kỳ ai. Nếu bạn không yêu cầu, hãy bỏ qua email này.</p>
    </div>
  </td></tr>
  <tr><td style="background:#f8faff;border-top:1px solid #eef1f8;padding:20px 40px;text-align:center">
    <p style="margin:0;font-size:12px;color:#adb5bd">© $year $siteName · Email tự động, vui lòng không trả lời.</p>
  </td></tr>
</table></td></tr></table>
</body></html>
HTML;
}

// ── Gửi email (PHPMailer ưu tiên, fallback mail()) ────────────────
function _ar_sendMail(string $to, string $subject, string $htmlBody): bool {
    // PHPMailer
    if (class_exists('PHPMailer\PHPMailer\PHPMailer')) {
        try {
            $mail = new \PHPMailer\PHPMailer\PHPMailer(true);
            $mail->isSMTP();
            $mail->Host       = getenv('MAIL_HOST')    ?: 'smtp.gmail.com';
            $mail->SMTPAuth   = true;
            $mail->Username   = getenv('MAIL_USER')    ?: '';
            $mail->Password   = getenv('MAIL_PASS')    ?: '';
            $mail->SMTPSecure = getenv('MAIL_ENCRYPT') ?: 'tls';
            $mail->Port       = (int)(getenv('MAIL_PORT') ?: 587);
            $mail->CharSet    = 'UTF-8';
            $mail->setFrom(
                getenv('MAIL_FROM')      ?: 'noreply@dhkg.edu.vn',
                getenv('MAIL_FROM_NAME') ?: (getenv('APP_NAME') ?: 'BlockCert')
            );
            $mail->addAddress($to);
            $mail->isHTML(true);
            $mail->Subject = $subject;
            $mail->Body    = $htmlBody;
            $mail->send();
            return true;
        } catch (Throwable) {}
    }
    // Fallback: PHP mail()
    $encodedSubject = '=?UTF-8?B?' . base64_encode($subject) . '?=';
    $fromAddr       = getenv('MAIL_FROM') ?: 'noreply@dhkg.edu.vn';
    $headers  = "MIME-Version: 1.0\r\n";
    $headers .= "Content-Type: text/html; charset=UTF-8\r\n";
    $headers .= "From: $fromAddr\r\n";
    return (bool) @mail($to, $encodedSubject, $htmlBody, $headers);
}