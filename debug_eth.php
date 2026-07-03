<?php
// ══════════════════════════════════════════════════════
//  DEBUG FILE – Xoá file này sau khi debug xong!
//  Đặt vào thư mục gốc project (cùng chỗ với index.php)
//  Truy cập: http://localhost/debug_eth.php?id=DHKG-2026-00003
// ══════════════════════════════════════════════════════

// Load config – thử các đường dẫn phổ biến
foreach (['config/app.php', '../config/app.php', 'app.php'] as $p) {
    if (file_exists($p)) { require_once $p; break; }
}
foreach (['config/database.php', '../config/database.php', 'database.php'] as $p) {
    if (file_exists($p)) { require_once $p; break; }
}
foreach (['helpers/ethereum.php', '../helpers/ethereum.php', 'ethereum.php'] as $p) {
    if (file_exists($p)) { require_once $p; break; }
}
foreach (['helpers/Keccak.php', '../helpers/Keccak.php', 'Keccak.php'] as $p) {
    if (file_exists($p)) { require_once $p; break; }
}

header('Content-Type: application/json; charset=utf-8');

$certId = strtoupper($_GET['id'] ?? 'DHKG-2026-00003');

$result = [
    'certId'  => $certId,
    'env'     => [],
    'mysql'   => [],
    'rpc'     => [],
    'verify'  => [],
];

// ── 1. Kiểm tra biến môi trường ──────────────────────
$result['env'] = [
    'ETH_RPC'              => getenv('ETH_RPC')              ?: '❌ CHƯA SET',
    'ETH_CONTRACT_ADDRESS' => getenv('ETH_CONTRACT_ADDRESS') ?: '❌ CHƯA SET',
    'ETH_FROM_ADDRESS'     => getenv('ETH_FROM_ADDRESS')     ?: '❌ CHƯA SET',
    'ETH_PRIVATE_KEY'      => getenv('ETH_PRIVATE_KEY')      ? '✅ Đã set (' . strlen(getenv('ETH_PRIVATE_KEY')) . ' chars)' : '❌ CHƯA SET',
    'ETH_CHAIN_ID'         => getenv('ETH_CHAIN_ID')         ?: '11155111 (default)',
];

// ── 2. Kiểm tra MySQL ────────────────────────────────
try {
    $cert = DB::queryOne('SELECT id, data_hash, tx_hash, block_number, ipfs_cid FROM certificates WHERE id = ?', [$certId]);
    $result['mysql'] = $cert
        ? ['found' => true, 'data' => $cert]
        : ['found' => false, 'error' => 'Không tìm thấy trong MySQL'];
} catch (Throwable $e) {
    $result['mysql'] = ['found' => false, 'error' => $e->getMessage()];
}

// ── 3. Test kết nối RPC trực tiếp ───────────────────
$rpcUrl = getenv('ETH_RPC') ?: '';
if ($rpcUrl) {
    $ch = curl_init($rpcUrl);
    curl_setopt_array($ch, [
        CURLOPT_RETURNTRANSFER => true,
        CURLOPT_POST           => true,
        CURLOPT_POSTFIELDS     => json_encode(['jsonrpc'=>'2.0','id'=>1,'method'=>'eth_blockNumber','params'=>[]]),
        CURLOPT_HTTPHEADER     => ['Content-Type: application/json'],
        CURLOPT_TIMEOUT        => 10,
    ]);
    $raw = curl_exec($ch);
    $err = curl_error($ch);
    $httpCode = curl_getinfo($ch, CURLINFO_HTTP_CODE);
    curl_close($ch);

    if ($raw === false) {
        $result['rpc'] = ['connected' => false, 'error' => "curl lỗi: $err"];
    } else {
        $decoded = json_decode($raw, true);
        $result['rpc'] = [
            'connected'   => isset($decoded['result']),
            'httpCode'    => $httpCode,
            'blockNumber' => isset($decoded['result']) ? hexdec($decoded['result']) : null,
            'rawResponse' => $decoded,
            'error'       => $decoded['error'] ?? null,
        ];
    }
} else {
    $result['rpc'] = ['connected' => false, 'error' => 'ETH_RPC chưa được cấu hình'];
}

// ── 4. Gọi eth_call getCertificate trực tiếp ────────
$contractAddress = getenv('ETH_CONTRACT_ADDRESS') ?: '';
if ($rpcUrl && $contractAddress) {
    // Hardcode selector đã verified: getCertificate(string) = ed0f2e75
    $selector = 'ed0f2e75';
    $hex      = bin2hex($certId);
    $len      = str_pad(dechex(strlen($certId)), 64, '0', STR_PAD_LEFT);
    $rem      = strlen($hex) % 64;
    $padded   = $rem ? $hex . str_repeat('0', 64 - $rem) : $hex;
    $encId    = $len . $padded;
    $offset   = str_pad('20', 64, '0', STR_PAD_LEFT);
    $calldata = '0x' . $selector . $offset . $encId;

    $ch = curl_init($rpcUrl);
    curl_setopt_array($ch, [
        CURLOPT_RETURNTRANSFER => true,
        CURLOPT_POST           => true,
        CURLOPT_POSTFIELDS     => json_encode([
            'jsonrpc' => '2.0', 'id' => 2,
            'method'  => 'eth_call',
            'params'  => [['to' => $contractAddress, 'data' => $calldata], 'latest'],
        ]),
        CURLOPT_HTTPHEADER => ['Content-Type: application/json'],
        CURLOPT_TIMEOUT    => 15,
    ]);
    $raw2 = curl_exec($ch);
    $err2 = curl_error($ch);
    curl_close($ch);

    if ($raw2 === false) {
        $result['verify'] = ['error' => "curl lỗi: $err2"];
    } else {
        $decoded2 = json_decode($raw2, true);
        $rawHex   = $decoded2['result'] ?? '';
        $clean    = ltrim($rawHex, '0x');

        // Parse ABI: (bool exists, bool isRevoked, bytes32 dataHash, uint256 totalBlocks)
        $parsed = null;
        if (strlen($clean) >= 256) { // 4 slots × 64 hex chars
            $parsed = [
                'exists'      => hexdec(substr($clean, 0,   64)) === 1,
                'isRevoked'   => hexdec(substr($clean, 64,  64)) === 1,
                'dataHash'    => '0x' . substr($clean, 128, 64),
                'totalBlocks' => hexdec(substr($clean, 192, 64)),
            ];
        }

        $result['verify'] = [
            'calldata'    => $calldata,
            'rawResponse' => $decoded2,
            'rawHexLen'   => strlen($clean),
            'parsed'      => $parsed,
            'rpcError'    => $decoded2['error'] ?? null,
        ];
    }
}

echo json_encode($result, JSON_PRETTY_PRINT | JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);