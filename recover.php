<?php
// recover.php – Khôi phục tài khoản qua OTP email
// Routes (không cần đăng nhập):
//   POST /api/recover/send-otp    – Xác minh thông tin + gửi OTP
//   POST /api/recover/verify-otp  – Kiểm tra OTP
//   POST /api/recover/reset       – Đặt mật khẩu mới

$action = $parts[1] ?? '';

// ── Tạo bảng OTP nếu chưa có ─────────────────────────────────────────
try {
    DB::get()->exec("
        CREATE TABLE IF NOT EXISTS account_recovery_otp (
          id         INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
          username   VARCHAR(64)  NOT NULL,
          email      VARCHAR(128) NOT NULL,
          otp_hash   VARCHAR(255) NOT NULL,
          token      VARCHAR(64)  NOT NULL UNIQUE,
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

// ════════════════════════════════════════════════════════════════════
//  STEP 1: POST /api/recover/send-otp
//  Body: { username, ho_ten, email }
//  Kiểm tra thông tin khớp DB → tạo OTP → gửi email
// ════════════════════════════════════════════════════════════════════
if ($method === 'POST' && $action === 'send-otp') {
    $body     = getBody();
    $username = trim(strtolower($body['username'] ?? ''));
    $hoTen    = trim($body['ho_ten']   ?? '');
    $email    = trim(strtolower($body['email'] ?? ''));

    if (!$username || !$hoTen || !$email) {
        jsonError('Vui lòng nhập đầy đủ: tên đăng nhập, họ tên và email');
    }

    // Rate limit: không gửi quá 3 lần trong 15 phút
    $recentCount = DB::queryOne(
        "SELECT COUNT(*) AS cnt FROM account_recovery_otp
         WHERE username = ? AND created_at >= ? AND used = 0",
        [$username, date('Y-m-d H:i:s', strtotime('-15 minutes'))]
    );
    if ((int)($recentCount['cnt'] ?? 0) >= 3) {
        jsonError('Bạn đã yêu cầu quá nhiều lần. Vui lòng thử lại sau 15 phút.', 429);
    }

    // Tìm tài khoản – khớp username + họ tên + email
    $acc = DB::queryOne(
        "SELECT * FROM accounts WHERE LOWER(username) = ? LIMIT 1",
        [$username]
    );

    // Cố tình không tiết lộ lý do cụ thể (bảo mật)
    if (!$acc) {
        jsonError('Thông tin không khớp. Vui lòng kiểm tra lại.', 400);
    }

    // Kiểm tra họ tên (không phân biệt hoa thường, bỏ dấu cách thừa)
    $normalizeStr = fn(string $s) => strtolower(preg_replace('/\s+/', ' ', trim($s)));
    if ($normalizeStr($acc['ho_ten'] ?? '') !== $normalizeStr($hoTen)) {
        jsonError('Thông tin không khớp. Vui lòng kiểm tra lại.', 400);
    }

    // Kiểm tra email
    $accEmail = strtolower(trim($acc['email'] ?? ''));
    if (!$accEmail) {
        jsonError('Tài khoản này chưa đăng ký email. Liên hệ quản trị viên để khôi phục.', 400);
    }
    if ($accEmail !== $email) {
        jsonError('Thông tin không khớp. Vui lòng kiểm tra lại.', 400);
    }

    // Tạo OTP 6 số + token bí mật
    $otp   = str_pad((string)random_int(0, 999999), 6, '0', STR_PAD_LEFT);
    $token = bin2hex(random_bytes(32)); // 64 ký tự hex
    $hash  = password_hash($otp, PASSWORD_BCRYPT);
    $ip    = class_exists('Security') ? Security::getClientIP() : ($_SERVER['REMOTE_ADDR'] ?? '');
    $exp   = date('Y-m-d H:i:s', strtotime('+10 minutes'));

    // Xóa OTP cũ của user này
    DB::execute("DELETE FROM account_recovery_otp WHERE username = ? AND used = 0", [$username]);

    // Lưu OTP mới
    DB::execute(
        "INSERT INTO account_recovery_otp (username, email, otp_hash, token, expires_at, created_at, ip)
         VALUES (?, ?, ?, ?, ?, NOW(), ?)",
        [$username, $email, $hash, $token, $exp, $ip]
    );

    // Gửi email OTP
    $sent = sendOtpEmail($email, $acc['ho_ten'], $otp, $username);

    // Ghi log bảo mật
    if (class_exists('Security')) {
        // Dùng logEvent qua reflection hoặc đơn giản ghi thẳng DB
        try {
            DB::execute(
                "INSERT INTO security_events (event_type, ip, username, detail, created_at)
                 VALUES ('RECOVERY_OTP_SENT', ?, ?, 'Gửi OTP khôi phục tài khoản', NOW())",
                [$ip, $username]
            );
        } catch (Throwable) {}
    }

    // Ẩn bớt email để bảo mật: abc***@gmail.com
    $maskedEmail = maskEmail($email);

    jsonResponse([
        'message'      => "Mã OTP đã được gửi đến $maskedEmail",
        'token'        => $token,   // frontend cần lưu để dùng ở bước verify + reset
        'masked_email' => $maskedEmail,
        'expires_in'   => 600,      // giây
        'email_sent'   => $sent,
    ]);
}

// ════════════════════════════════════════════════════════════════════
//  STEP 2: POST /api/recover/verify-otp
//  Body: { token, otp }
// ════════════════════════════════════════════════════════════════════
if ($method === 'POST' && $action === 'verify-otp') {
    $body  = getBody();
    $token = trim($body['token'] ?? '');
    $otp   = trim($body['otp']   ?? '');

    if (!$token || !$otp) jsonError('Thiếu token hoặc mã OTP');

    $row = DB::queryOne(
        "SELECT * FROM account_recovery_otp WHERE token = ? AND used = 0 LIMIT 1",
        [$token]
    );

    if (!$row) jsonError('Yêu cầu không hợp lệ hoặc đã hết hạn', 400);
    if (strtotime($row['expires_at']) < time()) {
        jsonError('Mã OTP đã hết hạn. Vui lòng yêu cầu mã mới.', 400);
    }
    if (!password_verify($otp, $row['otp_hash'])) {
        jsonError('Mã OTP không đúng', 400);
    }

    // Đánh dấu OTP đã xác minh (chưa dùng – dùng khi reset)
    // Tạo token reset mới an toàn hơn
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

// ════════════════════════════════════════════════════════════════════
//  STEP 3: POST /api/recover/reset
//  Body: { reset_token, new_password }
// ════════════════════════════════════════════════════════════════════
if ($method === 'POST' && $action === 'reset') {
    $body        = getBody();
    $resetToken  = trim($body['reset_token']  ?? '');
    $newPassword = trim($body['new_password'] ?? '');

    if (!$resetToken || !$newPassword) jsonError('Thiếu reset_token hoặc mật khẩu mới');
    if (strlen($newPassword) < 6) jsonError('Mật khẩu mới phải ít nhất 6 ký tự');

    $row = DB::queryOne(
        "SELECT * FROM account_recovery_otp WHERE token = ? AND used = 0 LIMIT 1",
        [$resetToken]
    );

    if (!$row) jsonError('Phiên khôi phục không hợp lệ hoặc đã được dùng', 400);
    if (strtotime($row['expires_at']) < time()) {
        jsonError('Phiên khôi phục đã hết hạn. Vui lòng bắt đầu lại.', 400);
    }

    $newHash = password_hash($newPassword, PASSWORD_BCRYPT);

    // Cập nhật mật khẩu
    DB::execute(
        "UPDATE accounts SET password = ? WHERE username = ?",
        [$newHash, $row['username']]
    );

    // Đánh dấu token đã dùng
    DB::execute("UPDATE account_recovery_otp SET used = 1 WHERE id = ?", [$row['id']]);

    // Gỡ chặn IP nếu bị khóa do brute-force
    $ip = class_exists('Security') ? Security::getClientIP() : ($_SERVER['REMOTE_ADDR'] ?? '');
    if (class_exists('Security')) {
        Security::unblockIP($ip);
    }

    // Ghi log
    try {
        DB::execute(
            "INSERT INTO security_events (event_type, ip, username, detail, created_at)
             VALUES ('ACCOUNT_RECOVERED', ?, ?, 'Tài khoản đã được khôi phục thành công', NOW())",
            [$ip, $row['username']]
        );
    } catch (Throwable) {}

    // Gửi email thông báo đã đổi mật khẩu
    sendPasswordChangedEmail($row['email'], $row['username'], $ip);

    jsonResponse(['message' => 'Mật khẩu đã được cập nhật thành công! Bạn có thể đăng nhập ngay.']);
}

jsonError('Recovery route not found', 404);

// ════════════════════════════════════════════════════════════════════
//  HELPER: Gửi email OTP
// ════════════════════════════════════════════════════════════════════
function sendOtpEmail(string $to, string $name, string $otp, string $username): bool {
    $siteName = getenv('APP_NAME') ?: 'BlockCert – Đại học Kiên Giang';
    $subject  = "=?UTF-8?B?" . base64_encode("[$siteName] Mã xác nhận khôi phục tài khoản") . "?=";

    $body = "Xin chào $name,\n\n"
          . "Chúng tôi nhận được yêu cầu khôi phục tài khoản cho:\n"
          . "  Tên đăng nhập: $username\n\n"
          . "━━━━━━━━━━━━━━━━━━━━━━━━\n"
          . "  MÃ XÁC NHẬN: $otp\n"
          . "━━━━━━━━━━━━━━━━━━━━━━━━\n\n"
          . "Mã có hiệu lực trong 10 phút.\n"
          . "Nếu bạn không yêu cầu điều này, hãy bỏ qua email này.\n\n"
          . "Trân trọng,\n$siteName";

    $headers = implode("\r\n", [
        "From: noreply@dhkg.edu.vn",
        "Reply-To: noreply@dhkg.edu.vn",
        "Content-Type: text/plain; charset=UTF-8",
        "Content-Transfer-Encoding: base64",
        "MIME-Version: 1.0",
    ]);

    // Thử PHPMailer nếu có (vendor)
    if (class_exists('PHPMailer\PHPMailer\PHPMailer')) {
        return sendViaPhpMailer($to, $subject, $body);
    }

    // Fallback: mail() PHP built-in
    return @mail($to, $subject, base64_encode($body), $headers);
}

function sendPasswordChangedEmail(string $to, string $username, string $ip): void {
    $siteName = getenv('APP_NAME') ?: 'BlockCert – Đại học Kiên Giang';
    $subject  = "=?UTF-8?B?" . base64_encode("[$siteName] Mật khẩu của bạn đã thay đổi") . "?=";
    $body     = "Xin chào,\n\n"
              . "Mật khẩu tài khoản '$username' vừa được đặt lại thành công.\n"
              . "Thời gian: " . date('d/m/Y H:i:s') . "\n"
              . "IP: $ip\n\n"
              . "Nếu bạn không thực hiện việc này, hãy liên hệ quản trị viên ngay.\n\n"
              . "Trân trọng,\n$siteName";
    $headers  = "From: noreply@dhkg.edu.vn\r\nContent-Type: text/plain; charset=UTF-8\r\n";
    @mail($to, $subject, $body, $headers);
}

function sendViaPhpMailer(string $to, string $subject, string $body): bool {
    try {
        $mail = new PHPMailer\PHPMailer\PHPMailer(true);
        $mail->isSMTP();
        $mail->Host       = getenv('MAIL_HOST')     ?: 'smtp.gmail.com';
        $mail->SMTPAuth   = true;
        $mail->Username   = getenv('MAIL_USER')     ?: '';
        $mail->Password   = getenv('MAIL_PASS')     ?: '';
        $mail->SMTPSecure = getenv('MAIL_ENCRYPT')  ?: 'tls';
        $mail->Port       = (int)(getenv('MAIL_PORT') ?: 587);
        $mail->CharSet    = 'UTF-8';
        $mail->setFrom(getenv('MAIL_FROM') ?: 'noreply@dhkg.edu.vn', getenv('APP_NAME') ?: 'BlockCert');
        $mail->addAddress($to);
        $mail->Subject = $subject;
        $mail->Body    = $body;
        $mail->send();
        return true;
    } catch (Throwable) {
        return false;
    }
}

function maskEmail(string $email): string {
    [$local, $domain] = explode('@', $email, 2);
    $visible = min(3, strlen($local));
    return substr($local, 0, $visible) . str_repeat('*', max(0, strlen($local) - $visible)) . '@' . $domain;
}