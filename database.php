<?php
// config/database.php – PDO Singleton

class DB {
    private static ?PDO $instance = null;

    // ──────────────────────────────────────────────────────────────
    //  Kết nối PDO (singleton)
    //  - MYSQL_ATTR_USE_BUFFERED_QUERY : toàn bộ result set được
    //    buffer vào memory → tránh lỗi "unbuffered queries active"
    //  - ATTR_EMULATE_PREPARES false   : dùng prepared statement
    //    thật của MySQL (an toàn hơn với type binding)
    // ──────────────────────────────────────────────────────────────
    public static function get(): PDO {
        if (self::$instance === null) {
            $host = getenv('DB_HOST') ?: '127.0.0.1';
            $port = getenv('DB_PORT') ?: '3306';
            $name = getenv('DB_NAME') ?: 'blockcert';
            $user = getenv('DB_USER') ?: 'root';
            $pass = getenv('DB_PASS') ?: '';
            $dsn  = "mysql:host=$host;port=$port;dbname=$name;charset=utf8mb4";

            self::$instance = new PDO($dsn, $user, $pass, [
                PDO::ATTR_ERRMODE                  => PDO::ERRMODE_EXCEPTION,
                PDO::ATTR_DEFAULT_FETCH_MODE       => PDO::FETCH_ASSOC,
                PDO::ATTR_EMULATE_PREPARES         => false,
                PDO::ATTR_PERSISTENT               => false,
                PDO::MYSQL_ATTR_USE_BUFFERED_QUERY => true,  // ← fix unbuffered
            ]);

            // UTF-8 an toàn
            self::$instance->exec("SET NAMES 'utf8mb4' COLLATE 'utf8mb4_unicode_ci'");

            // ── Auto-migration: đảm bảo cột email tồn tại trong accounts ──
            try {
                self::$instance->exec(
                    "ALTER TABLE accounts ADD COLUMN IF NOT EXISTS email VARCHAR(191) DEFAULT NULL AFTER ho_ten"
                );
            } catch (\PDOException $em) {
                // MySQL < 8.0 không hỗ trợ IF NOT EXISTS trong ALTER – fallback
                try {
                    $col = self::$instance->query(
                        "SELECT COUNT(*) FROM INFORMATION_SCHEMA.COLUMNS
                         WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'accounts' AND COLUMN_NAME = 'email'"
                    )->fetchColumn();
                    if (!$col) {
                        self::$instance->exec(
                            "ALTER TABLE accounts ADD COLUMN email VARCHAR(191) DEFAULT NULL AFTER ho_ten"
                        );
                    }
                } catch (\Throwable) {}
            }
        }

        // ── Tự reconnect nếu connection bị timeout (MySQL wait_timeout) ──
        try {
            self::$instance->query('SELECT 1');
        } catch (PDOException $e) {
            self::$instance = null;
            return self::get();  // đệ quy 1 lần để tạo lại connection
        }

        return self::$instance;
    }

    // ──────────────────────────────────────────────────────────────
    //  Trả về nhiều hàng
    //  fetchAll() + closeCursor() đảm bảo cursor luôn được đóng
    //  trước khi query tiếp theo chạy trên cùng connection.
    // ──────────────────────────────────────────────────────────────
    public static function query(string $sql, array $params = []): array {
        $stmt = self::get()->prepare($sql);
        $stmt->execute($params);
        $rows = $stmt->fetchAll();   // buffer toàn bộ kết quả
        $stmt->closeCursor();        // ← đóng cursor rõ ràng
        return $rows;
    }

    // ──────────────────────────────────────────────────────────────
    //  Trả về đúng 1 hàng (hoặc null)
    //  Dùng query() nội bộ → cursor luôn được đóng đúng cách.
    // ──────────────────────────────────────────────────────────────
    public static function queryOne(string $sql, array $params = []): ?array {
        $rows = self::query($sql, $params);
        return $rows[0] ?? null;
    }

    // ──────────────────────────────────────────────────────────────
    //  INSERT / UPDATE / DELETE
    //  Trả về lastInsertId() cho INSERT, rowCount() cho các lệnh còn lại.
    //  Trước đây chỉ trả lastInsertId() → UPDATE/DELETE luôn trả 0.
    // ──────────────────────────────────────────────────────────────
    public static function execute(string $sql, array $params = []): int {
        $pdo  = self::get();
        $stmt = $pdo->prepare($sql);
        $stmt->execute($params);
        $affected = $stmt->rowCount();
        $stmt->closeCursor();        // ← đóng cursor

        // Với INSERT trả về lastInsertId nếu có (> 0), ngược lại rowCount
        $lastId = (int) $pdo->lastInsertId();
        return $lastId > 0 ? $lastId : $affected;
    }
}