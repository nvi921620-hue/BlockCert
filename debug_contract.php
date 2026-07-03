<?php
// debug_contract.php – Kiểm tra lịch sử transaction của contract trên Sepolia
// Chạy: php debug_contract.php
// XÓA SAU KHI DEBUG XONG

header('Content-Type: text/plain; charset=utf-8');

// Load .env
foreach ([__DIR__ . '/.env', __DIR__ . '/../.env'] as $f) {
    if (!file_exists($f)) continue;
    foreach (file($f, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES) as $line) {
        $line = trim($line);
        if (str_starts_with($line, '#') || !str_contains($line, '=')) continue;
        [$k, $v] = explode('=', $line, 2);
        $k = trim($k); $v = trim(trim($v), '"\'');
        if (!array_key_exists($k, $_ENV)) { $_ENV[$k] = $v; putenv("$k=$v"); }
    }
    break;
}

$contract = getenv('ETH_CONTRACT_ADDRESS') ?: '';
$from     = getenv('ETH_FROM_ADDRESS')     ?: '';
$rpc      = getenv('ETH_RPC')              ?: '';

echo "═══════════════════════════════════════════════\n";
echo "  DEBUG CONTRACT – " . date('Y-m-d H:i:s') . "\n";
echo "═══════════════════════════════════════════════\n\n";
echo "Contract : $contract\n";
echo "Wallet   : $from\n\n";

// ── Hàm gọi RPC ──────────────────────────────────────────────
function rpc(string $url, string $method, array $params): array {
    $ch = curl_init($url);
    curl_setopt_array($ch, [
        CURLOPT_RETURNTRANSFER => true, CURLOPT_POST => true,
        CURLOPT_POSTFIELDS => json_encode(['jsonrpc'=>'2.0','id'=>1,'method'=>$method,'params'=>$params]),
        CURLOPT_HTTPHEADER => ['Content-Type: application/json'],
        CURLOPT_TIMEOUT => 15,
    ]);
    $res = curl_exec($ch); curl_close($ch);
    return json_decode($res, true) ?? [];
}

// ── 1. Kiểm tra contract có bytecode không ───────────────────
echo "── [1] Contract bytecode ───────────────────────\n";
$codeRes = rpc($rpc, 'eth_getCode', [$contract, 'latest']);
$code    = $codeRes['result'] ?? '0x';
if ($code === '0x' || $code === '') {
    echo "✗ KHÔNG CÓ BYTECODE tại địa chỉ này!\n";
    echo "  → Đây không phải contract, hoặc contract chưa được deploy.\n";
    echo "  → ETH_CONTRACT_ADDRESS trong .env bị sai.\n\n";
} else {
    $byteLen = (strlen($code) - 2) / 2;
    echo "✓ Có bytecode ($byteLen bytes) → Contract hợp lệ.\n\n";
}

// ── 2. Lấy transaction count của wallet ──────────────────────
echo "── [2] Số tx đã gửi từ ví ─────────────────────\n";
$txCount = rpc($rpc, 'eth_getTransactionCount', [$from, 'latest']);
$count   = hexdec(ltrim($txCount['result'] ?? '0x0', '0x'));
echo "Tổng tx từ ví: $count\n\n";

// ── 3. Etherscan API – lịch sử tx của contract ───────────────
echo "── [3] Lịch sử tx gần nhất của contract (Etherscan) ──\n";
echo "→ Truy cập link này để xem toàn bộ lịch sử:\n";
echo "  https://sepolia.etherscan.io/address/$contract\n\n";

// Thử Etherscan API không cần key (rate limited nhưng đủ dùng)
$apiUrl = "https://api-sepolia.etherscan.io/api?module=account&action=txlist"
        . "&address=$contract&startblock=0&endblock=99999999"
        . "&page=1&offset=10&sort=desc";

$ch = curl_init($apiUrl);
curl_setopt_array($ch, [
    CURLOPT_RETURNTRANSFER => true,
    CURLOPT_TIMEOUT => 10,
    CURLOPT_HTTPHEADER => ['User-Agent: Mozilla/5.0'],
]);
$ethRes  = curl_exec($ch);
$ethData = json_decode($ethRes, true);
curl_close($ch);

if (!empty($ethData['result']) && is_array($ethData['result'])) {
    $txs = $ethData['result'];
    echo "Tìm thấy " . count($txs) . " tx gần nhất:\n\n";
    foreach ($txs as $tx) {
        $time   = date('Y-m-d H:i:s', (int)$tx['timeStamp']);
        $status = $tx['txreceipt_status'] === '1' ? '✓' : '✗';
        $method = substr($tx['input'], 0, 10); // 4-byte selector
        $knownMethods = [
            '0xa306096d' => 'addCertificate',
            '0xba4400fb' => 'updateCertificate',
            '0x9914e603' => 'revokeCertificate',
            '0x7a887984' => 'restoreCertificate',
        ];
        $methodName = $knownMethods[$method] ?? "unknown($method)";
        echo "  $status [$time] $methodName\n";
        echo "     TX: https://sepolia.etherscan.io/tx/{$tx['hash']}\n";
    }
    echo "\n";

    // Tìm addCertificate tx để biết certId nào đã được ghi
    echo "── [4] Các certId đã được ghi (từ addCertificate tx) ──\n";
    $addTxs = array_filter($txs, fn($t) => str_starts_with($t['input'], '0xa306096d'));
    if (empty($addTxs)) {
        echo "Không tìm thấy tx addCertificate nào.\n";
        echo "→ Cert chưa bao giờ được ghi vào contract này.\n";
        echo "→ Lỗi 'cert already exists' đến từ CONTRACT ADDRESS KHÁC!\n\n";
        echo "Kiểm tra: contract address nào đã được dùng trước đây?\n";
        echo "Xem lịch sử tx của ví tại:\n";
        echo "  https://sepolia.etherscan.io/address/$from\n";
    } else {
        foreach ($addTxs as $tx) {
            // Decode certId từ calldata (string ABI encoded)
            $input  = ltrim($tx['input'], '0x');
            $input  = substr($input, 8); // bỏ selector
            // offset của string s1 = slot0
            $off1   = hexdec(substr($input, 0, 64)) * 2;
            $strLen = hexdec(substr($input, $off1, 64));
            $strHex = substr($input, $off1 + 64, $strLen * 2);
            $certId = hex2bin($strHex);
            $status = $tx['txreceipt_status'] === '1' ? '✓ OK' : '✗ FAILED';
            echo "  $status certId = \"$certId\"\n";
            echo "     TX: https://sepolia.etherscan.io/tx/{$tx['hash']}\n";
        }
    }
} else {
    echo "Etherscan API không trả về dữ liệu (có thể rate limit).\n";
    echo "→ Kiểm tra thủ công tại:\n";
    echo "  https://sepolia.etherscan.io/address/$contract\n";
    echo "  https://sepolia.etherscan.io/address/$from\n";
}

echo "\n";

// ── 5. Thử getCertificate với ID format khác ─────────────────
echo "── [5] Thử getCertificate với nhiều format ID ──\n";
$testIds = [];
$year = date('Y');
for ($i = 1; $i <= 5; $i++) {
    $testIds[] = 'DHKG-' . $year . '-' . str_pad($i, 5, '0', STR_PAD_LEFT);
    $testIds[] = 'DHKG-' . ($year-1) . '-' . str_pad($i, 5, '0', STR_PAD_LEFT);
}
// Thêm các format khác có thể đã dùng
$testIds = array_merge($testIds, [
    'DHKG-00001', 'DHKG-00002', 'VB-00001', 'CERT-00001',
]);

foreach ($testIds as $testId) {
    $sel    = 'ed0f2e75';
    $idHex  = bin2hex($testId);
    $idLen  = str_pad(dechex(strlen($testId)), 64, '0', STR_PAD_LEFT);
    $idPad  = $idHex . str_repeat('0', (64 - (strlen($idHex) % 64)) % 64);
    $offset = str_pad('20', 64, '0', STR_PAD_LEFT);
    $data   = '0x' . $sel . $offset . $idLen . $idPad;

    $res    = rpc($rpc, 'eth_call', [['to' => $contract, 'data' => $data], 'latest']);
    $result = $res['result'] ?? '0x';
    $raw    = ltrim($result, '0x');
    $exists = strlen($raw) >= 64 && hexdec(substr($raw, 0, 64)) === 1;

    if ($exists) {
        echo "  ✗ ĐÃ TỒN TẠI: \"$testId\"\n";
    }
}
echo "  (Chỉ in ID đã tồn tại, nếu không có gì → contract rỗng)\n\n";

echo "═══════════════════════════════════════════════\n";
echo "  KẾT LUẬN:\n";
echo "  Nếu [1] = không có bytecode → sửa ETH_CONTRACT_ADDRESS\n";
echo "  Nếu [3] = không có tx addCertificate → cert ghi vào contract khác\n";
echo "  Nếu [5] = không có ID nào tồn tại → contract này hoàn toàn rỗng\n";
echo "  → Xem lịch sử ví để tìm contract address cũ đã dùng:\n";
echo "  https://sepolia.etherscan.io/address/$from\n";
echo "═══════════════════════════════════════════════\n";
echo "  ⚠ XÓA FILE NÀY NGAY SAU KHI DEBUG XONG!\n";
echo "═══════════════════════════════════════════════\n";