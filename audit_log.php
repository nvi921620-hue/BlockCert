<?php
// ══════════════════════════════════════════════════════════════════════
//  audit_log.php – Ghi nhật ký mọi thay đổi dữ liệu sinh viên
//  Tự động phát hiện ai thay đổi, thay đổi gì, lúc nào, từ đâu
//  Nhúng vào index.php: require_once __DIR__ . '/audit_log.php';
// ══════════════════════════════════════════════════════════════════════

class AuditLog {

    const SENSITIVE_FIELDS = [
        // Certificates – trường nhạy cảm cần thông báo đặc biệt
        'ho_ten'     => 'Họ tên',
        'mssv'       => 'Mã số sinh viên',
        'nganh'      => 'Ngành học',
        'he'         => 'Hệ đào tạo',
        'xep_loai'   => 'Xếp loại tốt nghiệp',
        'ngay_cap'   => 'Ngày cấp bằng',
        'dtbtl'      => 'Điểm trung bình tích lũy',
        'xep_loai_rl'=> 'Xếp loại rèn luyện',
        'tinh_trang' => 'Tình trạng văn bằng',
        'tx_hash'    => 'Transaction Hash (blockchain)',
        'data_hash'  => 'Data Hash (blockchain)',
        // Grades – bảng điểm
        'diem_qt'    => 'Điểm quá trình',
        'diem_thi'   => 'Điểm thi',
        'mon'        => 'Tên môn học',
        'tin_chi'    => 'Số tín chỉ',
    ];

    // ═══════════════════════════════════════════════════════════════
    //  GHI THAY ĐỔI VÀO AUDIT LOG
    //  Gọi mỗi khi UPDATE/INSERT/DELETE trong certs.php
    // ═══════════════════════════════════════════════════════════════
    public static function log(
        string  $action,          // CREATE | UPDATE | REVOKE | RESTORE | DELETE | IMPORT
        string  $table,           // certificates | grades | accounts
        string  $recordId,        // certId hoặc ID bản ghi
        array   $oldData,         // Dữ liệu trước khi thay đổi ([] nếu CREATE)
        array   $newData,         // Dữ liệu sau khi thay đổi ([] nếu DELETE)
        array   $changedBy,       // Payload JWT: ['username', 'role', 'hoTen']
        string  $note = ''
    ): void {
        self::ensureTable();

        $ip        = Security::getClientIP();
        $userAgent = substr($_SERVER['HTTP_USER_AGENT'] ?? '', 0, 256);
        $username  = $changedBy['username'] ?? 'unknown';
        $role      = $changedBy['role']     ?? 'unknown';
        $hoTen     = $changedBy['hoTen']    ?? $username;

        // Tính diff – những trường nào thay đổi
        $diff = self::computeDiff($oldData, $newData);

        // Kiểm tra có trường nhạy cảm bị thay đổi không
        $sensitiveChanged = array_intersect_key($diff, self::SENSITIVE_FIELDS);

        $logId = DB::execute(
            "INSERT INTO audit_logs
             (action, table_name, record_id, old_data, new_data, diff_data,
              changed_by, changed_by_role, changed_by_name, ip, user_agent, note, created_at)
             VALUES (?,?,?,?,?,?,?,?,?,?,?,?,NOW())",
            [
                $action, $table, $recordId,
                empty($oldData) ? null : json_encode($oldData, JSON_UNESCAPED_UNICODE),
                empty($newData) ? null : json_encode($newData, JSON_UNESCAPED_UNICODE),
                empty($diff)    ? null : json_encode($diff,    JSON_UNESCAPED_UNICODE),
                $username, $role, $hoTen, $ip, $userAgent, $note,
            ]
        );

        // ── Tạo thông báo trong DB ─────────────────────────────────
        // Chỉ thông báo khi dữ liệu bị SỬA / THU HỒI / XÓA / KHÔI PHỤC
        // KHÔNG thông báo khi thêm mới (CREATE) hoặc import hàng loạt (IMPORT)
        $shouldNotify = match($action) {
            'UPDATE'  => true,
            'REVOKE'  => true,
            'RESTORE' => true,
            'DELETE'  => true,
            'CREATE'  => false,
            'IMPORT'  => false,
            default   => false,
        };
        if ($shouldNotify) {
            $notification = self::buildNotification($action, $table, $recordId, $diff, $sensitiveChanged, $hoTen, $username, $ip, $note);
            self::saveNotification($notification, $logId);
        }

        // ── Gửi alert email/Telegram ─────────────────────────────
        $shouldAlert = match($action) {
            'REVOKE'  => true,
            'RESTORE' => true,
            'DELETE'  => true,
            'CREATE'  => false,
            'UPDATE'  => !empty($sensitiveChanged),
            default   => false,
        };
        if ($shouldAlert) {
            if (!isset($notification)) {
                $notification = self::buildNotification($action, $table, $recordId, $diff, $sensitiveChanged, $hoTen, $username, $ip, $note);
            }
            self::sendAlert($notification, $sensitiveChanged, $recordId, $hoTen, $username, $ip);
        }

        // ── Phát hiện thay đổi bất thường từ ngoài API ────────────
        // (ví dụ: ai đó vào trực tiếp MySQL, data_hash không khớp)
        if ($table === 'certificates' && $action === 'UPDATE') {
            self::detectDirectDBChange($recordId, $oldData, $newData, $username, $ip);
        }
    }

    // ═══════════════════════════════════════════════════════════════
    //  QUÉT PHÁT HIỆN THAY ĐỔI TRỰC TIẾP QUA MYSQL
    //  Gọi từ: GET /api/audit/scan  (admin chạy thủ công)
    //  Hoặc đặt cronjob: php -r "require 'index.php';" mỗi 5 phút
    // ═══════════════════════════════════════════════════════════════
    public static function scanMysqlChanges(): array {
        self::ensureTable();
        $found = [];

        // Lấy cert đã có audit_log với action UPDATE/REVOKE/RESTORE
        // (bỏ qua cert vừa CREATE – snapshot mới hơn DB là bình thường)
        $certs = DB::query(
            "SELECT c.id, c.ho_ten, c.mssv, c.nganh, c.xep_loai,
                    c.ngay_cap, c.dtbtl, c.tinh_trang, c.data_hash,
                    c.tx_hash, c.updated_at,
                    h.snapshot_json AS last_snapshot,
                    h.created_at   AS last_audit_time
             FROM certificates c
             INNER JOIN cert_history h ON h.cert_id = c.id
               AND h.id = (SELECT MAX(id) FROM cert_history WHERE cert_id = c.id AND action != 'CREATE')
             WHERE c.tx_hash != '' AND c.tx_hash != 'pending'
               AND EXISTS (
                   SELECT 1 FROM cert_history
                   WHERE cert_id = c.id AND action IN ('UPDATE','REVOKE','RESTORE')
               )"
        );

        foreach ($certs as $cert) {
            if (empty($cert['last_snapshot'])) continue;

            $snap    = json_decode($cert['last_snapshot'], true);
            $snapCert = $snap['certificate'] ?? $snap ?? [];

            // So sánh các trường nội dung thực sự của văn bằng
            // KHÔNG so sánh data_hash / tx_hash vì chúng thay đổi
            // bình thường mỗi lần cập nhật hợp lệ qua API
            $changed = [];
            $fieldMap = [
                'ho_ten'     => $snapCert['ho_ten']     ?? null,
                'nganh'      => $snapCert['nganh']      ?? null,
                'xep_loai'   => $snapCert['xep_loai']   ?? null,
                'ngay_cap'   => $snapCert['ngay_cap']   ?? null,
                'dtbtl'      => $snapCert['dtbtl']      ?? null,
                'tinh_trang' => $snapCert['tinh_trang'] ?? null,
            ];

            foreach ($fieldMap as $field => $snapVal) {
                $curVal = (string)($cert[$field] ?? '');
                if ($snapVal !== null && trim((string)$snapVal) !== trim($curVal)) {
                    $changed[$field] = [
                        'snapshot' => $snapVal,
                        'current'  => $cert[$field],
                        'label'    => self::SENSITIVE_FIELDS[$field] ?? $field,
                    ];
                }
            }

            if (!empty($changed)) {
                $found[] = [
                    'cert_id'      => $cert['id'],
                    'ho_ten'       => $cert['ho_ten'],
                    'mssv'         => $cert['mssv'],
                    'changed'      => $changed,
                    'updated_at'   => $cert['updated_at'],
                    'last_audit'   => $cert['last_audit_time'],
                    'warning'      => '⚠️ Dữ liệu MySQL khác với snapshot blockchain — có thể bị sửa trực tiếp!',
                ];

                // Tự động tạo thông báo cảnh báo
                self::saveNotification([
                    'type'     => 'tamper_alert',
                    'severity' => 'critical',
                    'title'    => '🚨 PHÁT HIỆN SỬA TRỰC TIẾP MySQL: ' . $cert['id'],
                    'message'  => "Văn bằng {$cert['id']} ({$cert['ho_ten']}, MSSV: {$cert['mssv']}) "
                                . "có dữ liệu khác với snapshot blockchain!

"
                                . "Các trường bị thay đổi:
"
                                . implode("
", array_map(
                                    fn($f,$v) => "  • {$v['label']}: [{$v['snapshot']}] → [{$v['current']}]",
                                    array_keys($changed), $changed
                                  ))
                                . "

Thời gian updated_at MySQL: {$cert['updated_at']}"
                                . "
Lần audit cuối: {$cert['last_audit_time']}",
                ], null);

                // Gửi email + Telegram cảnh báo
                $email = getenv('ALERT_EMAIL') ?: '';
                if ($email) {
                    $subject = "=?UTF-8?B?" . base64_encode("[BlockCert] 🚨 PHÁT HIỆN SỬA TRỰC TIẾP MySQL: {$cert['id']}") . "?=";
                    $body    = "CẢNH BÁO BẢO MẬT

"
                             . "Văn bằng: {$cert['id']} ({$cert['ho_ten']})
"
                             . "MSSV: {$cert['mssv']}

"
                             . "Các trường bị thay đổi (so sánh MySQL vs Blockchain snapshot):
";
                    foreach ($changed as $f => $v) {
                        $body .= "  • {$v['label']}: [{$v['snapshot']}] → [{$v['current']}]
";
                    }
                    $body .= "
Updated_at MySQL: {$cert['updated_at']}
"
                           . "Thời gian phát hiện: " . date('d/m/Y H:i:s') . "
";
                    @mail($email, $subject, $body, "From: noreply@blockcert.local
Content-Type: text/plain; charset=UTF-8
");
                }
                // Telegram
                $token  = getenv('TELEGRAM_BOT_TOKEN') ?: '';
                $chatId = getenv('TELEGRAM_CHAT_ID')   ?: '';
                if ($token && $chatId) {
                    $text = "*🚨 SỬA TRỰC TIẾP MySQL PHÁT HIỆN!*
"
                          . "Cert: `{$cert['id']}` – {$cert['ho_ten']}
";
                    foreach ($changed as $f => $v) {
                        $text .= "• {$v['label']}: `{$v['snapshot']}` → `{$v['current']}`
";
                    }
                    $ch = curl_init("https://api.telegram.org/bot{$token}/sendMessage");
                    curl_setopt_array($ch, [
                        CURLOPT_RETURNTRANSFER => true, CURLOPT_POST => true,
                        CURLOPT_POSTFIELDS => json_encode(['chat_id'=>$chatId,'text'=>$text,'parse_mode'=>'Markdown']),
                        CURLOPT_HTTPHEADER => ['Content-Type: application/json'], CURLOPT_TIMEOUT => 5,
                    ]);
                    curl_exec($ch); curl_close($ch);
                }
            }
        }

        return $found;
    }

    // ═══════════════════════════════════════════════════════════════
    //  PHÁT HIỆN THAY ĐỔI TRỰC TIẾP QUA MYSQL (không qua API)
    //  Khi cronjob chạy, so sánh data_hash hiện tại vs blockchain
    // ═══════════════════════════════════════════════════════════════
    public static function detectTampering(): array {
        self::ensureTable();
        $suspected = [];

        // Lấy tất cả cert có tx_hash (đã ghi blockchain)
        $certs = DB::query(
            "SELECT c.id, c.data_hash, c.ho_ten, c.mssv, c.updated_at,
                    h.data_hash AS last_logged_hash, h.created_at AS last_log_time
             FROM certificates c
             LEFT JOIN audit_logs h ON h.record_id = c.id AND h.table_name = 'certificates'
               AND h.id = (SELECT MAX(id) FROM audit_logs WHERE record_id = c.id AND table_name = 'certificates')
             WHERE c.tx_hash != '' AND c.tx_hash != 'pending'"
        );

        foreach ($certs as $cert) {
            // Nếu data_hash trong MySQL khác với lần cuối ghi audit_log
            // → có ai thay đổi thẳng vào DB mà không qua API
            if ($cert['last_logged_hash'] && $cert['data_hash'] !== $cert['last_logged_hash']) {
                $suspected[] = [
                    'cert_id'      => $cert['id'],
                    'mssv'         => $cert['mssv'],
                    'ho_ten'       => $cert['ho_ten'],
                    'current_hash' => $cert['data_hash'],
                    'last_known'   => $cert['last_logged_hash'],
                    'updated_at'   => $cert['updated_at'],
                    'warning'      => '⚠️ data_hash thay đổi không qua API – Có thể bị chỉnh trực tiếp MySQL!',
                ];

                // Gửi cảnh báo nghiêm trọng
                self::saveNotification([
                    'type'    => 'tamper_alert',
                    'title'   => '🚨 PHÁT HIỆN GIẢI MÃ TRỰC TIẾP VÀO DATABASE!',
                    'message' => "Văn bằng {$cert['id']} ({$cert['ho_ten']}) bị thay đổi thẳng vào MySQL mà không qua API hệ thống!\n"
                               . "Hash hiện tại: {$cert['data_hash']}\n"
                               . "Hash đã biết:  {$cert['last_logged_hash']}\n"
                               . "Updated_at:    {$cert['updated_at']}",
                    'severity' => 'critical',
                ], null);

                Security::blockIP('0.0.0.0', 'DB Tamper detected – investigate manually', null);
            }
        }

        return $suspected;
    }

    // ═══════════════════════════════════════════════════════════════
    //  LẤY NHẬT KÝ (dành cho admin)
    // ═══════════════════════════════════════════════════════════════
    public static function getLogs(array $filter = [], int $limit = 50, int $offset = 0): array {
        self::ensureTable();

        $where  = ['1=1'];
        $params = [];

        if (!empty($filter['record_id'])) {
            $where[] = 'record_id = ?';
            $params[] = $filter['record_id'];
        }
        if (!empty($filter['table'])) {
            $where[] = 'table_name = ?';
            $params[] = $filter['table'];
        }
        if (!empty($filter['action'])) {
            $where[] = 'action = ?';
            $params[] = $filter['action'];
        }
        if (!empty($filter['changed_by'])) {
            $where[] = 'changed_by = ?';
            $params[] = $filter['changed_by'];
        }
        if (!empty($filter['from'])) {
            $where[] = 'created_at >= ?';
            $params[] = $filter['from'];
        }
        if (!empty($filter['to'])) {
            $where[] = 'created_at <= ?';
            $params[] = $filter['to'];
        }

        $sql = "SELECT * FROM audit_logs WHERE " . implode(' AND ', $where)
             . " ORDER BY id DESC LIMIT $limit OFFSET $offset";

        $rows = DB::query($sql, $params);

        return array_map(function($row) {
            $row['old_data']  = $row['old_data']  ? json_decode($row['old_data'],  true) : null;
            $row['new_data']  = $row['new_data']  ? json_decode($row['new_data'],  true) : null;
            $row['diff_data'] = $row['diff_data'] ? json_decode($row['diff_data'], true) : null;
            return $row;
        }, $rows);
    }

    // ═══════════════════════════════════════════════════════════════
    //  LẤY THÔNG BÁO CHƯA ĐỌC (dành cho admin dashboard)
    // ═══════════════════════════════════════════════════════════════
    public static function getNotifications(bool $unreadOnly = false, int $limit = 30): array {
        self::ensureTable();
        $sql    = "SELECT * FROM notifications WHERE 1=1";
        $params = [];
        if ($unreadOnly) { $sql .= " AND is_read = 0"; }
        $sql .= " ORDER BY id DESC LIMIT $limit";
        return DB::query($sql, $params);
    }

    public static function markRead(int $notifId): void {
        DB::execute("UPDATE notifications SET is_read = 1, read_at = NOW() WHERE id = ?", [$notifId]);
    }

    public static function markAllRead(): void {
        DB::execute("UPDATE notifications SET is_read = 1, read_at = NOW() WHERE is_read = 0");
    }

    // ─── Private helpers ────────────────────────────────────────────

    private static function computeDiff(array $old, array $new): array {
        $diff = [];
        $allKeys = array_unique(array_merge(array_keys($old), array_keys($new)));

        foreach ($allKeys as $key) {
            // Bỏ qua các trường meta không quan trọng
            if (in_array($key, ['updated_at', 'created_at', 'account_id'], true)) continue;

            $oldVal = $old[$key] ?? null;
            $newVal = $new[$key] ?? null;

            if ((string)$oldVal !== (string)$newVal) {
                $diff[$key] = [
                    'truoc' => $oldVal,
                    'sau'   => $newVal,
                    'label' => self::SENSITIVE_FIELDS[$key] ?? $key,
                ];
            }
        }
        return $diff;
    }

    private static function buildNotification(
        string $action, string $table, string $recordId,
        array $diff, array $sensitiveChanged,
        string $hoTen, string $username, string $ip, string $note
    ): array {
        $actionLabel = match($action) {
            'CREATE'  => '✅ CẤP MỚI',
            'UPDATE'  => '✏️ CẬP NHẬT',
            'REVOKE'  => '🔴 THU HỒI',
            'RESTORE' => '🟢 KHÔI PHỤC',
            'DELETE'  => '🗑️ XÓA',
            'IMPORT'  => '📥 IMPORT HÀNG LOẠT',
            default   => $action,
        };

        $severity = match(true) {
            $action === 'REVOKE'          => 'high',
            $action === 'DELETE'          => 'high',
            !empty($sensitiveChanged)     => 'medium',
            $action === 'UPDATE'          => 'low',
            default                       => 'info',
        };

        // Tạo mô tả ngắn gọn về thay đổi
        $changeDesc = '';
        if (!empty($diff)) {
            $parts = [];
            foreach ($diff as $field => $v) {
                $label = self::SENSITIVE_FIELDS[$field] ?? $field;
                $parts[] = "$label: [{$v['truoc']}] → [{$v['sau']}]";
            }
            $changeDesc = implode("\n", $parts);
        }

        $tableLabel = match($table) {
            'certificates' => 'Văn bằng',
            'grades'       => 'Bảng điểm',
            'accounts'     => 'Tài khoản',
            default        => $table,
        };

        $message = "{$actionLabel} – {$tableLabel} #{$recordId}\n\n"
                 . "👤 Người thực hiện: {$hoTen} ({$username})\n"
                 . "🌐 IP: {$ip}\n"
                 . "🕐 Thời gian: " . date('d/m/Y H:i:s') . "\n";

        if ($changeDesc) {
            $message .= "\n📝 Nội dung thay đổi:\n" . $changeDesc . "\n";
        }
        if ($note) {
            $message .= "\n💬 Ghi chú: $note\n";
        }

        return [
            'type'     => strtolower($action),
            'severity' => $severity,
            'title'    => "{$actionLabel} {$tableLabel} #{$recordId}",
            'message'  => $message,
        ];
    }

    private static function saveNotification(array $notif, ?int $auditLogId): void {
        try {
            DB::execute(
                "INSERT INTO notifications (type, severity, title, message, audit_log_id, created_at)
                 VALUES (?, ?, ?, ?, ?, NOW())",
                [
                    $notif['type']     ?? 'info',
                    $notif['severity'] ?? 'info',
                    $notif['title']    ?? '',
                    $notif['message']  ?? '',
                    $auditLogId,
                ]
            );
        } catch (Throwable $e) {
            error_log("AuditLog::saveNotification failed: " . $e->getMessage());
        }
    }

    private static function sendAlert(array $notif, array $sensitiveChanged, string $recordId, string $hoTen, string $username, string $ip): void {
        $fields = implode(', ', array_map(
            fn($k) => self::SENSITIVE_FIELDS[$k] ?? $k,
            array_keys($sensitiveChanged)
        ));

        $context = [
            'cert_id'          => $recordId,
            'changed_fields'   => $fields,
            'changed_by'       => "$hoTen ($username)",
            'ip'               => $ip,
            'time'             => date('d/m/Y H:i:s'),
        ];

        // Gửi Email
        $email = getenv('ALERT_EMAIL') ?: '';
        if ($email && function_exists('mail')) {
            $subject = "=?UTF-8?B?" . base64_encode("[BlockCert] {$notif['title']}") . "?=";
            @mail($email, $subject, $notif['message'],
                "From: noreply@blockcert.local\r\nContent-Type: text/plain; charset=UTF-8\r\n"
            );
        }

        // Gửi Telegram
        $token  = getenv('TELEGRAM_BOT_TOKEN') ?: '';
        $chatId = getenv('TELEGRAM_CHAT_ID')   ?: '';
        if ($token && $chatId) {
            $text = "*[BlockCert] {$notif['title']}*\n\n";
            $text .= str_replace(['✅','✏️','🔴','🟢','🗑️','📥'], '', $notif['message']);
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
    }

    private static function detectDirectDBChange(string $certId, array $old, array $new, string $username, string $ip): void {
        // Nếu data_hash thay đổi nhưng không có tx_hash mới → dấu hiệu chỉnh thẳng DB
        if (
            isset($old['data_hash'], $new['data_hash']) &&
            $old['data_hash'] !== $new['data_hash'] &&
            ($new['tx_hash'] ?? '') === ($old['tx_hash'] ?? '')
        ) {
            self::saveNotification([
                'type'     => 'tamper_warning',
                'severity' => 'critical',
                'title'    => '🚨 CẢNH BÁO: data_hash thay đổi không có tx mới!',
                'message'  => "Văn bằng $certId: data_hash bị thay đổi nhưng tx_hash giữ nguyên.\n"
                            . "Có thể bị chỉnh sửa trực tiếp vào MySQL!\n"
                            . "IP: $ip | Người dùng: $username | Lúc: " . date('d/m/Y H:i:s'),
            ], null);
        }
    }

    private static bool $tableChecked = false;
    private static function ensureTable(): void {
        if (self::$tableChecked) return;
        self::$tableChecked = true;
        try {
            DB::get()->exec("SELECT 1 FROM audit_logs LIMIT 1");
        } catch (Throwable) {
            DB::get()->exec("
                CREATE TABLE IF NOT EXISTS audit_logs (
                  id             INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
                  action         VARCHAR(32) NOT NULL,
                  table_name     VARCHAR(64) NOT NULL,
                  record_id      VARCHAR(64) NOT NULL,
                  old_data       LONGTEXT,
                  new_data       LONGTEXT,
                  diff_data      TEXT,
                  changed_by     VARCHAR(64) NOT NULL,
                  changed_by_role VARCHAR(32) DEFAULT '',
                  changed_by_name VARCHAR(128) DEFAULT '',
                  ip             VARCHAR(45) NOT NULL,
                  user_agent     VARCHAR(256) DEFAULT '',
                  note           VARCHAR(512) DEFAULT '',
                  created_at     DATETIME NOT NULL,
                  INDEX idx_record (record_id),
                  INDEX idx_action (action),
                  INDEX idx_user   (changed_by),
                  INDEX idx_time   (created_at)
                ) ENGINE=InnoDB;

                CREATE TABLE IF NOT EXISTS notifications (
                  id           INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
                  type         VARCHAR(32) NOT NULL DEFAULT 'info',
                  severity     ENUM('info','low','medium','high','critical') DEFAULT 'info',
                  title        VARCHAR(256) NOT NULL,
                  message      TEXT NOT NULL,
                  context_json TEXT,
                  audit_log_id INT UNSIGNED DEFAULT NULL,
                  is_read      TINYINT(1) DEFAULT 0,
                  read_at      DATETIME DEFAULT NULL,
                  created_at   DATETIME NOT NULL,
                  INDEX idx_unread (is_read, created_at),
                  INDEX idx_type   (type)
                ) ENGINE=InnoDB;
            ");
        }
    }
}