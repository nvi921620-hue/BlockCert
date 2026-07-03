<?php
// ══════════════════════════════════════════════════════════════════════
//  security.php – Bảo mật: Chống brute-force, phát hiện xâm nhập
//  Nhúng vào index.php: require_once __DIR__ . '/security.php';
//  Nhúng vào auth.php:  Security::checkLogin($username, $ip);
// ══════════════════════════════════════════════════════════════════════

class Security {

    // ── Cấu hình ───────────────────────────────────────────────────
    const MAX_LOGIN_ATTEMPTS   = 5;    // Số lần thử tối đa trước khi khóa
    const LOCKOUT_MINUTES      = 30;   // Khóa bao nhiêu phút
    const ATTEMPT_WINDOW_MIN   = 10;   // Cửa sổ thời gian tính số lần thử (phút)
    const SLOW_DOWN_AFTER      = 3;    // Làm chậm sau N lần sai (delay 2s)
    const ALERT_THRESHOLD      = 10;   // Cảnh báo khi có N lần thất bại/giờ từ 1 IP
    const MAX_IPS_PER_HOUR     = 5;    // Cảnh báo nếu 1 user bị thử từ N IP khác nhau/giờ
    const LOG_DIR              = __DIR__ . '/logs';

    // ═══════════════════════════════════════════════════════════════
    //  KIỂM TRA TRƯỚC KHI ĐĂNG NHẬP
    //  Gọi TRƯỚC khi xác thực password
    // ═══════════════════════════════════════════════════════════════
    public static function checkLogin(string $username, string $ip): void {
        self::ensureTable();

        // 1. Kiểm tra IP có đang bị khóa vĩnh viễn không
        $blocked = DB::queryOne(
            "SELECT * FROM security_ip_blocks WHERE ip = ? AND (expires_at IS NULL OR expires_at > NOW())",
            [$ip]
        );
        if ($blocked) {
            self::logEvent('IP_BLOCKED_ATTEMPT', $ip, $username, 'IP bị chặn vĩnh viễn: ' . $blocked['reason']);
            self::respond429("IP của bạn đã bị chặn: {$blocked['reason']}. Liên hệ quản trị viên.");
        }

        // 2. Kiểm tra số lần thất bại trong cửa sổ thời gian
        $windowStart = date('Y-m-d H:i:s', strtotime('-' . self::ATTEMPT_WINDOW_MIN . ' minutes'));
        $attempts = DB::queryOne(
            "SELECT COUNT(*) AS cnt FROM security_login_attempts
             WHERE ip = ? AND username = ? AND success = 0 AND created_at >= ?",
            [$ip, $username, $windowStart]
        );
        $failCount = (int)($attempts['cnt'] ?? 0);

        // 3. Khóa nếu vượt ngưỡng
        if ($failCount >= self::MAX_LOGIN_ATTEMPTS) {
            $lockUntil = date('Y-m-d H:i:s', strtotime('+' . self::LOCKOUT_MINUTES . ' minutes'));
            DB::execute(
                "INSERT INTO security_ip_blocks (ip, reason, expires_at, created_at)
                 VALUES (?, ?, ?, NOW())
                 ON DUPLICATE KEY UPDATE reason=VALUES(reason), expires_at=VALUES(expires_at), updated_at=NOW()",
                [$ip, "Đăng nhập thất bại {$failCount} lần liên tiếp cho tài khoản '{$username}'", $lockUntil]
            );
            self::logEvent('IP_AUTO_BLOCKED', $ip, $username,
                "Tự động khóa IP vì thử đăng nhập {$failCount} lần thất bại. Khóa đến: $lockUntil"
            );
            self::sendSecurityAlert('🔒 IP BỊ TỰ ĐỘNG KHÓA', [
                'ip'         => $ip,
                'username'   => $username,
                'fail_count' => $failCount,
                'locked_until' => $lockUntil,
                'action'     => 'IP tự động bị khóa vì brute-force',
            ]);
            // Gửi email thông báo + hướng dẫn khôi phục tới chính người dùng
            self::sendLockoutEmailToUser($username, $ip, $failCount, $lockUntil);
            self::respond429("Tài khoản bị tạm khóa " . self::LOCKOUT_MINUTES . " phút do đăng nhập sai quá nhiều lần.");
        }

        // 4. Làm chậm phản hồi nếu đã sai >= SLOW_DOWN_AFTER lần (chống tự động hóa)
        if ($failCount >= self::SLOW_DOWN_AFTER) {
            $delay = min(($failCount - self::SLOW_DOWN_AFTER + 1) * 2, 10); // tối đa 10 giây
            sleep($delay);
        }

        // 5. Cảnh báo nếu 1 IP đang thử nhiều username khác nhau (credential stuffing)
        $uniqueUsers = DB::queryOne(
            "SELECT COUNT(DISTINCT username) AS cnt FROM security_login_attempts
             WHERE ip = ? AND success = 0 AND created_at >= ?",
            [$ip, date('Y-m-d H:i:s', strtotime('-1 hour'))]
        );
        if ((int)($uniqueUsers['cnt'] ?? 0) >= 5) {
            self::logEvent('CREDENTIAL_STUFFING', $ip, $username,
                "IP thử {$uniqueUsers['cnt']} username khác nhau trong 1 giờ → Có thể tấn công credential stuffing"
            );
            self::sendSecurityAlert('⚠️ PHÁT HIỆN CREDENTIAL STUFFING', [
                'ip'             => $ip,
                'unique_users'   => $uniqueUsers['cnt'],
                'current_target' => $username,
                'note'           => 'Thử nhiều tài khoản khác nhau từ 1 IP trong 1 giờ',
            ]);
        }
    }

    // ═══════════════════════════════════════════════════════════════
    //  GHI KẾT QUẢ ĐĂNG NHẬP
    //  Gọi SAU khi xác thực password (thành công hoặc thất bại)
    // ═══════════════════════════════════════════════════════════════
    public static function recordLogin(string $username, string $ip, bool $success, string $userAgent = ''): void {
        self::ensureTable();

        DB::execute(
            "INSERT INTO security_login_attempts (username, ip, success, user_agent, created_at)
             VALUES (?, ?, ?, ?, NOW())",
            [$username, $ip, $success ? 1 : 0, substr($userAgent, 0, 512)]
        );

        if ($success) {
            // Xóa bộ đếm thất bại khi đăng nhập thành công
            DB::execute(
                "DELETE FROM security_ip_blocks WHERE ip = ? AND expires_at IS NOT NULL AND expires_at > NOW()",
                [$ip]
            );
            self::logEvent('LOGIN_SUCCESS', $ip, $username, 'Đăng nhập thành công');

            // Kiểm tra: cùng 1 user đăng nhập từ nhiều IP bất thường không?
            $recentIPs = DB::queryOne(
                "SELECT COUNT(DISTINCT ip) AS cnt FROM security_login_attempts
                 WHERE username = ? AND success = 1 AND created_at >= ?",
                [$username, date('Y-m-d H:i:s', strtotime('-24 hours'))]
            );
            if ((int)($recentIPs['cnt'] ?? 0) >= self::MAX_IPS_PER_HOUR) {
                self::logEvent('MULTI_IP_LOGIN', $ip, $username,
                    "Tài khoản đăng nhập từ {$recentIPs['cnt']} IP khác nhau trong 24h"
                );
                self::sendSecurityAlert('🌐 ĐĂNG NHẬP TỪ NHIỀU IP', [
                    'username'  => $username,
                    'ip_count'  => $recentIPs['cnt'],
                    'latest_ip' => $ip,
                    'note'      => 'Có thể tài khoản bị chiếm quyền',
                ]);
            }
        } else {
            self::logEvent('LOGIN_FAIL', $ip, $username, 'Đăng nhập thất bại');

            // Kiểm tra ngưỡng cảnh báo toàn hệ thống (nhiều thất bại từ 1 IP/giờ)
            $hourFails = DB::queryOne(
                "SELECT COUNT(*) AS cnt FROM security_login_attempts
                 WHERE ip = ? AND success = 0 AND created_at >= ?",
                [$ip, date('Y-m-d H:i:s', strtotime('-1 hour'))]
            );
            if ((int)($hourFails['cnt'] ?? 0) === self::ALERT_THRESHOLD) {
                self::sendSecurityAlert('🚨 CẢNH BÁO BRUTE-FORCE', [
                    'ip'         => $ip,
                    'fail_count' => $hourFails['cnt'],
                    'username'   => $username,
                    'note'       => "IP thử đăng nhập thất bại " . self::ALERT_THRESHOLD . " lần trong 1 giờ",
                ]);
            }
        }
    }

    // ═══════════════════════════════════════════════════════════════
    //  LẤY IP THỰC CỦA CLIENT (xử lý proxy, Cloudflare, v.v.)
    // ═══════════════════════════════════════════════════════════════
    public static function getClientIP(): string {
        $keys = ['HTTP_CF_CONNECTING_IP', 'HTTP_X_REAL_IP', 'HTTP_X_FORWARDED_FOR', 'REMOTE_ADDR'];
        foreach ($keys as $k) {
            if (!empty($_SERVER[$k])) {
                $ip = trim(explode(',', $_SERVER[$k])[0]);
                if (filter_var($ip, FILTER_VALIDATE_IP)) return $ip;
            }
        }
        return '0.0.0.0';
    }

    // ═══════════════════════════════════════════════════════════════
    //  XEM THỐNG KÊ BẢO MẬT (dành cho admin)
    // ═══════════════════════════════════════════════════════════════
    public static function getStats(): array {
        self::ensureTable();
        $since24h = date('Y-m-d H:i:s', strtotime('-24 hours'));
        $since1h  = date('Y-m-d H:i:s', strtotime('-1 hour'));

        return [
            'total_fails_24h'   => (int)(DB::queryOne(
                "SELECT COUNT(*) AS n FROM security_login_attempts WHERE success=0 AND created_at >= ?", [$since24h]
            )['n'] ?? 0),
            'total_success_24h' => (int)(DB::queryOne(
                "SELECT COUNT(*) AS n FROM security_login_attempts WHERE success=1 AND created_at >= ?", [$since24h]
            )['n'] ?? 0),
            'blocked_ips'       => DB::query(
                "SELECT ip, reason, expires_at, created_at FROM security_ip_blocks WHERE expires_at IS NULL OR expires_at > NOW() ORDER BY created_at DESC LIMIT 20"
            ),
            'top_attacker_ips'  => DB::query(
                "SELECT ip, COUNT(*) AS attempts, COUNT(DISTINCT username) AS targets
                 FROM security_login_attempts WHERE success=0 AND created_at >= ?
                 GROUP BY ip ORDER BY attempts DESC LIMIT 10",
                [$since24h]
            ),
            'recent_events'     => DB::query(
                "SELECT * FROM security_events ORDER BY created_at DESC LIMIT 50"
            ),
            'fail_by_hour'      => DB::query(
                "SELECT DATE_FORMAT(created_at,'%Y-%m-%d %H:00') AS hour, COUNT(*) AS cnt
                 FROM security_login_attempts WHERE success=0 AND created_at >= ?
                 GROUP BY hour ORDER BY hour DESC LIMIT 24",
                [$since24h]
            ),
        ];
    }

    // ═══════════════════════════════════════════════════════════════
    //  BLOCK / UNBLOCK IP THỦ CÔNG (admin)
    // ═══════════════════════════════════════════════════════════════
    public static function blockIP(string $ip, string $reason, ?string $expiresAt = null): void {
        self::ensureTable();
        DB::execute(
            "INSERT INTO security_ip_blocks (ip, reason, expires_at, created_at)
             VALUES (?, ?, ?, NOW())
             ON DUPLICATE KEY UPDATE reason=VALUES(reason), expires_at=VALUES(expires_at), updated_at=NOW()",
            [$ip, $reason, $expiresAt]
        );
        self::logEvent('MANUAL_BLOCK', $ip, 'admin', "Admin chặn IP: $reason");
    }

    public static function unblockIP(string $ip): void {
        self::ensureTable();
        DB::execute("DELETE FROM security_ip_blocks WHERE ip = ?", [$ip]);
        self::logEvent('MANUAL_UNBLOCK', $ip, 'admin', 'Admin gỡ chặn IP');
    }

    // ─── Private helpers ────────────────────────────────────────────

    private static function logEvent(string $type, string $ip, string $username, string $detail): void {
        try {
            DB::execute(
                "INSERT INTO security_events (event_type, ip, username, detail, created_at) VALUES (?,?,?,?,NOW())",
                [$type, $ip, $username, $detail]
            );
        } catch (Throwable) {}

        // Ghi file log dự phòng
        $dir = self::LOG_DIR;
        if (!is_dir($dir)) @mkdir($dir, 0750, true);
        $line = sprintf("[%s] [%s] IP=%s USER=%s %s\n", date('Y-m-d H:i:s'), $type, $ip, $username, $detail);
        @file_put_contents($dir . '/security-' . date('Y-m-d') . '.log', $line, FILE_APPEND | LOCK_EX);
    }

    private static function sendSecurityAlert(string $title, array $context): void {
        // ── Ghi vào bảng notifications ────────────────────────────
        $message = $title . "\n";
        foreach ($context as $k => $v) {
            $message .= "  $k: $v\n";
        }
        try {
            DB::execute(
                "INSERT INTO notifications (type, title, message, context_json, created_at)
                 VALUES ('security', ?, ?, ?, NOW())",
                [$title, $message, json_encode($context, JSON_UNESCAPED_UNICODE)]
            );
        } catch (Throwable) {}

        // ── Gửi Email (nếu cấu hình ALERT_EMAIL trong .env) ──────
        $email = getenv('ALERT_EMAIL') ?: '';
        if ($email && function_exists('mail')) {
            $subject = "=?UTF-8?B?" . base64_encode("[BlockCert Security] $title") . "?=";
            $body = "BlockCert Security Alert\n"
                  . "========================\n"
                  . "$title\n\n"
                  . "Chi tiết:\n";
            foreach ($context as $k => $v) $body .= "  $k: $v\n";
            $body .= "\nThời gian: " . date('Y-m-d H:i:s') . "\n";
            $body .= "Server: " . ($_SERVER['SERVER_NAME'] ?? 'localhost') . "\n";
            @mail($email, $subject, $body,
                "From: noreply@blockcert.local\r\nContent-Type: text/plain; charset=UTF-8\r\n"
            );
        }

        // ── Gửi Telegram (nếu cấu hình TELEGRAM_BOT_TOKEN + TELEGRAM_CHAT_ID) ──
        self::sendTelegram($title, $context);
    }

    /**
     * Gửi email thông báo khóa tài khoản đến chính người dùng bị khóa
     * kèm hướng dẫn khôi phục tài khoản.
     */
    private static function sendLockoutEmailToUser(string $username, string $ip, int $failCount, string $lockUntil): void {
        try {
            // Lấy email của tài khoản từ DB
            $acc = DB::queryOne(
                'SELECT ho_ten, email FROM accounts WHERE username = ? LIMIT 1',
                [$username]
            );
            if (!$acc || empty($acc['email'])) return;

            $siteName  = getenv('APP_NAME') ?: 'BlockCert';
            $fromAddr  = getenv('MAIL_FROM') ?: ('noreply@' . ($_SERVER['SERVER_NAME'] ?? 'blockcert.local'));
            $fromName  = getenv('MAIL_FROM_NAME') ?: $siteName;
            $appUrl    = rtrim(getenv('APP_URL') ?: ('http://' . ($_SERVER['SERVER_NAME'] ?? 'localhost')), '/');
            $name      = $acc['ho_ten'] ?? $username;
            $lockTime  = date('H:i d/m/Y', strtotime($lockUntil));
            $ipDisplay = htmlspecialchars($ip);

            $subject = "=?UTF-8?B?" . base64_encode("[$siteName] Tài khoản bị tạm khóa – Hướng dẫn khôi phục") . "?=";
            $body    = self::buildLockoutEmailHTML($siteName, $name, $username, $failCount, $lockTime, $ipDisplay, $appUrl);

            $headers  = "MIME-Version: 1.0\r\n";
            $headers .= "Content-Type: text/html; charset=UTF-8\r\n";
            $headers .= "From: =?UTF-8?B?" . base64_encode($fromName) . "?= <$fromAddr>\r\n";
            $headers .= "Reply-To: $fromAddr\r\n";

            // Thử PHPMailer nếu có
            if (class_exists('PHPMailer\PHPMailer\PHPMailer')) {
                try {
                    $mail = new \PHPMailer\PHPMailer\PHPMailer(true);
                    $mail->isSMTP();
                    $mail->Host       = getenv('SMTP_HOST') ?: 'smtp.gmail.com';
                    $mail->SMTPAuth   = true;
                    $mail->Username   = getenv('SMTP_USER') ?: $fromAddr;
                    $mail->Password   = getenv('SMTP_PASS') ?: '';
                    $mail->SMTPSecure = getenv('SMTP_SECURE') ?: 'tls';
                    $mail->Port       = (int)(getenv('SMTP_PORT') ?: 587);
                    $mail->CharSet    = 'UTF-8';
                    $mail->setFrom($fromAddr, $fromName);
                    $mail->addAddress($acc['email'], $name);
                    $mail->isHTML(true);
                    $mail->Subject = "[$siteName] Tài khoản bị tạm khóa – Hướng dẫn khôi phục";
                    $mail->Body    = $body;
                    $mail->send();
                    return;
                } catch (Throwable) {}
            }

            @mail($acc['email'], $subject, $body, $headers);
        } catch (Throwable) {
            // Không để lỗi email làm gián đoạn luồng đăng nhập
        }
    }

    private static function buildLockoutEmailHTML(
        string $siteName, string $name, string $username,
        int $failCount, string $lockTime, string $ip, string $appUrl
    ): string {
        $year = date('Y');
        $lockoutMin = self::LOCKOUT_MINUTES;
        return <<<HTML
<!DOCTYPE html>
<html lang="vi">
<head><meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1"></head>
<body style="margin:0;padding:0;background:#f4f6fb;font-family:'Inter',Arial,sans-serif">
<table width="100%" cellpadding="0" cellspacing="0" style="background:#f4f6fb;padding:40px 20px">
<tr><td align="center">
  <table width="580" cellpadding="0" cellspacing="0" style="background:#fff;border-radius:20px;overflow:hidden;box-shadow:0 4px 24px rgba(0,0,0,0.08)">
    <tr><td style="background:linear-gradient(135deg,#1e3a5f 0%,#2d5986 100%);padding:32px 40px;text-align:center">
      <span style="font-size:28px">⛓</span>
      <span style="font-family:Arial;font-size:22px;font-weight:800;color:#fff;margin-left:8px">$siteName</span>
      <p style="color:rgba(255,255,255,0.65);font-size:13px;margin:6px 0 0">Hệ thống quản lý văn bằng Blockchain</p>
    </td></tr>
    <!-- Red alert -->
    <tr><td style="background:#fff3f3;border-left:4px solid #ff6b6b;padding:16px 40px">
      <p style="margin:0;font-size:14px;color:#c0392b">🔒 <strong>Tài khoản của bạn đã bị tạm khóa {$lockoutMin} phút</strong></p>
    </td></tr>
    <tr><td style="padding:36px 40px">
      <p style="font-size:15px;color:#1a2340;margin:0 0 6px">Xin chào, <strong>$name</strong>,</p>
      <p style="font-size:14px;color:#4a5568;line-height:1.6;margin:0 0 20px">
        Tài khoản <strong style="color:#1e3a5f">$username</strong> đã bị tạm khóa do phát hiện
        <strong>$failCount lần đăng nhập sai mật khẩu</strong> liên tiếp.
      </p>
      <table width="100%" cellpadding="12" cellspacing="0" style="background:#f8f9fa;border-radius:12px;margin-bottom:24px;font-size:13px;color:#4a5568">
        <tr><td width="140" style="font-weight:600;color:#1a2340">Tài khoản:</td><td>$username</td></tr>
        <tr><td style="font-weight:600;color:#1a2340">IP đăng nhập:</td><td>$ip</td></tr>
        <tr><td style="font-weight:600;color:#1a2340">Số lần sai:</td><td><span style="color:#ff6b6b;font-weight:700">$failCount lần</span></td></tr>
        <tr><td style="font-weight:600;color:#1a2340">Tự mở khóa:</td><td>$lockTime</td></tr>
      </table>
      <p style="font-size:14px;color:#1a2340;font-weight:700;margin:0 0 10px">Bạn có thể:</p>
      <p style="font-size:14px;color:#4a5568;margin:0 0 6px">✅ <strong>Chờ {$lockoutMin} phút</strong> để tài khoản tự mở khóa, hoặc</p>
      <p style="font-size:14px;color:#4a5568;margin:0 0 24px">🔑 <strong>Khôi phục ngay</strong> bằng cách xác minh thông tin cá nhân:</p>
      <div style="text-align:center;margin-bottom:28px">
        <a href="{$appUrl}/sinh-vien.html?action=recovery" style="display:inline-block;background:linear-gradient(135deg,#6c63ff,#4fc3f7);color:#fff;text-decoration:none;padding:14px 32px;border-radius:12px;font-weight:700;font-size:14px">🔓 Khôi phục tài khoản ngay</a>
      </div>
      <div style="background:#fffbeb;border:1px solid #fde68a;border-radius:10px;padding:14px 18px;margin-bottom:20px">
        <p style="margin:0;font-size:13px;color:#92400e">
          ⚠️ <strong>Nếu không phải bạn thực hiện các lần đăng nhập này</strong>,
          có thể tài khoản đang bị tấn công. Hãy đổi mật khẩu ngay và liên hệ quản trị viên.
        </p>
      </div>
    </td></tr>
    <tr><td style="background:#f8faff;border-top:1px solid #eef1f8;padding:20px 40px;text-align:center">
      <p style="margin:0;font-size:12px;color:#adb5bd">© $year $siteName · Email tự động, vui lòng không trả lời.</p>
    </td></tr>
  </table>
</td></tr>
</table>
</body></html>
HTML;
    }

    private static function sendTelegram(string $title, array $context): void {
        $token  = getenv('TELEGRAM_BOT_TOKEN') ?: '';
        $chatId = getenv('TELEGRAM_CHAT_ID')   ?: '';
        if (!$token || !$chatId) return;

        $text = "*[BlockCert] $title*\n";
        $text .= "🕐 " . date('d/m/Y H:i:s') . "\n\n";
        foreach ($context as $k => $v) {
            $text .= "`$k`: $v\n";
        }

        $url = "https://api.telegram.org/bot$token/sendMessage";
        $ch  = curl_init($url);
        curl_setopt_array($ch, [
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_POST           => true,
            CURLOPT_POSTFIELDS     => json_encode([
                'chat_id'    => $chatId,
                'text'       => $text,
                'parse_mode' => 'Markdown',
            ]),
            CURLOPT_HTTPHEADER => ['Content-Type: application/json'],
            CURLOPT_TIMEOUT    => 5,
        ]);
        curl_exec($ch);
        curl_close($ch);
    }

    private static function respond429(string $message): never {
        http_response_code(429);
        header('Content-Type: application/json');
        header('Retry-After: ' . (self::LOCKOUT_MINUTES * 60));
        echo json_encode(['error' => $message, 'code' => 'TOO_MANY_ATTEMPTS']);
        exit;
    }

    private static bool $tableChecked = false;
    private static function ensureTable(): void {
        if (self::$tableChecked) return;
        self::$tableChecked = true;
        // Bảng đã được tạo sẵn trong database.sql (xem phần SQL Schema bên dưới)
        // Nếu chưa tạo, tự động tạo
        try {
            DB::get()->exec("SELECT 1 FROM security_login_attempts LIMIT 1");
        } catch (Throwable) {
            // Tạo tự động nếu thiếu
            DB::get()->exec("
                CREATE TABLE IF NOT EXISTS security_login_attempts (
                  id INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
                  username VARCHAR(64) NOT NULL,
                  ip VARCHAR(45) NOT NULL,
                  success TINYINT(1) DEFAULT 0,
                  user_agent VARCHAR(512) DEFAULT '',
                  created_at DATETIME NOT NULL,
                  INDEX idx_ip_time (ip, created_at),
                  INDEX idx_user_time (username, created_at)
                ) ENGINE=InnoDB;

                CREATE TABLE IF NOT EXISTS security_ip_blocks (
                  ip VARCHAR(45) PRIMARY KEY,
                  reason VARCHAR(512) NOT NULL,
                  expires_at DATETIME DEFAULT NULL COMMENT 'NULL = vĩnh viễn',
                  created_at DATETIME NOT NULL,
                  updated_at DATETIME DEFAULT NULL,
                  INDEX idx_expires (expires_at)
                ) ENGINE=InnoDB;

                CREATE TABLE IF NOT EXISTS security_events (
                  id INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
                  event_type VARCHAR(64) NOT NULL,
                  ip VARCHAR(45) NOT NULL,
                  username VARCHAR(64) DEFAULT '',
                  detail TEXT,
                  created_at DATETIME NOT NULL,
                  INDEX idx_type (event_type),
                  INDEX idx_ip (ip),
                  INDEX idx_time (created_at)
                ) ENGINE=InnoDB;
            ");
        }
    }

    // ── Dọn dẹp dữ liệu cũ (chạy định kỳ hoặc gọi qua API admin) ──
    public static function cleanup(int $keepDays = 30): void {
        $cutoff = date('Y-m-d H:i:s', strtotime("-$keepDays days"));
        DB::execute("DELETE FROM security_login_attempts WHERE created_at < ?", [$cutoff]);
        DB::execute("DELETE FROM security_events WHERE created_at < ?", [$cutoff]);
        DB::execute("DELETE FROM security_ip_blocks WHERE expires_at IS NOT NULL AND expires_at < NOW()");
    }
}