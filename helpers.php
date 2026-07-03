<?php
// helpers.php – Các helper dùng chung toàn hệ thống
// Load trong index.php TRƯỚC tất cả các route file.

// ──────────────────────────────────────────────────────────────────────
//  requireAuth() – Xác thực JWT và kiểm tra role
//  Dùng: $user = requireAuth();             // bất kỳ role nào
//        $user = requireAuth(['truong']);    // chỉ admin
// ──────────────────────────────────────────────────────────────────────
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
        $payload = JWT::decode($m[1]);
        if (!$payload) {
            jsonError('Token không hợp lệ hoặc hết hạn', 401);
        }
        if ($roles && !in_array($payload['role'], $roles, true)) {
            jsonError('Không có quyền truy cập', 403);
        }
        return $payload;
    }
}