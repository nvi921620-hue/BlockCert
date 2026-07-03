<?php
// helpers/ethereum.php – Tích hợp Ethereum Sepolia
// Dùng kornrunner/Keccak chuẩn thay Keccak PHP tự viết

// ── Load Keccak chuẩn ─────────────────────────────────────────────────────
if (file_exists(__DIR__ . '/vendor/kornrunner/Keccak.php')) {
    require_once __DIR__ . '/vendor/kornrunner/Keccak.php';
} elseif (file_exists(__DIR__ . '/Keccak.php')) {
    require_once __DIR__ . '/Keccak.php';
} else {
    throw new RuntimeException('Không tìm thấy Keccak.php. Đặt file vào cùng thư mục với ethereum.php.');
}

class Ethereum {
    private string $rpc;
    private string $privateKey;
    private string $fromAddress;
    private string $contractAddress;
    private int    $chainId;

    public function __construct() {
        $this->rpc             = getenv('ETH_RPC')              ?: '';
        $this->privateKey      = getenv('ETH_PRIVATE_KEY')      ?: '';
        $this->fromAddress     = getenv('ETH_FROM_ADDRESS')     ?: '';
        $this->contractAddress = getenv('ETH_CONTRACT_ADDRESS') ?: '';
        $this->chainId         = (int)(getenv('ETH_CHAIN_ID')   ?: 11155111);
    }

    public function isConnected(): bool {
        if (!$this->rpc || !$this->contractAddress) return false;
        try {
            $res = $this->rpcCall('eth_blockNumber', []);
            return isset($res['result']);
        } catch (Throwable) { return false; }
    }

    public function isConfigured(): bool {
        return !empty($this->rpc) && !empty($this->privateKey)
            && !empty($this->contractAddress) && !empty($this->fromAddress);
    }

    public function getNetwork(): string {
        return $this->chainId === 11155111 ? 'Sepolia Testnet' : "Chain {$this->chainId}";
    }

    public function getContractAddress(): string { return $this->contractAddress; }

    /**
     * Kiểm tra certId đã tồn tại trên Blockchain chưa.
     * Dùng eth_call (miễn phí, không tốn gas) → getCertificate(string).
     * Trả về true nếu slot0 (exists) = 1.
     */
    public function certExistsOnChain(string $certId): bool {
        if (!$this->isConfigured()) return false;
        try {
            $selector = $this->keccak4('getCertificate(string)');
            $encId    = $this->abiEncodeString($certId);
            $offset   = str_pad('20', 64, '0', STR_PAD_LEFT);
            $data     = '0x' . $selector . $offset . $encId;

            // Retry toi da 2 lan
            $res = null;
            for ($attempt = 0; $attempt < 2; $attempt++) {
                try {
                    $res = $this->rpcCall('eth_call', [
                        ['to' => $this->contractAddress, 'data' => $data],
                        'latest',
                    ]);
                    if (!empty($res['result']) && $res['result'] !== '0x') break;
                } catch (Throwable $ex) {}
                if ($attempt < 1) sleep(1);
            }

            if (empty($res['result']) || $res['result'] === '0x') return false;
            // Pad về đúng 64 chars – RPC có thể bỏ leading zero
            $raw = str_pad(ltrim($res['result'], '0x'), 256, '0', STR_PAD_LEFT);
            // slot0 = exists (bool)
            return $this->hexToInt(substr($raw, 0, 64)) === 1;
        } catch (Throwable) {
            return false;
        }
    }

    public static function dataHash(string $json): string {
        return '0x' . str_pad(hash('sha256', $json), 64, '0', STR_PAD_LEFT);
    }

    // ═══════════════════════════════════════════════════════
    //  addCertificate / updateCertificate / revokeCertificate / restoreCertificate
    // ═══════════════════════════════════════════════════════

    public function issueCertificate(string $certId, string $snapshot, string $issuedBy, string $note = ''): array {
        $dataHash = self::dataHash($snapshot);
        $calldata = $this->encode3('addCertificate(string,bytes32,string)', $certId, $dataHash, $issuedBy);
        return $this->sendRaw($calldata, $dataHash, "addCertificate certId=$certId");
    }

    public function updateCertificate(string $certId, string $snapshot, string $actor, string $note): array {
        $dataHash = self::dataHash($snapshot);
        $calldata = $this->encode4('updateCertificate(string,bytes32,string,string)', $certId, $dataHash, $actor, $note);
        return $this->sendRaw($calldata, $dataHash, "updateCertificate certId=$certId");
    }

    public function revokeCertificate(string $certId, string $snapshot, string $actor, string $reason): array {
        $dataHash = self::dataHash($snapshot);
        $calldata = $this->encode4('revokeCertificate(string,bytes32,string,string)', $certId, $dataHash, $actor, $reason);
        return $this->sendRaw($calldata, $dataHash, "revokeCertificate certId=$certId");
    }

    public function restoreCertificate(string $certId, string $snapshot, string $actor, string $note = ''): array {
        $dataHash = self::dataHash($snapshot);
        $calldata = $this->encode3('restoreCertificate(string,bytes32,string)', $certId, $dataHash, $actor);
        return $this->sendRaw($calldata, $dataHash, "restoreCertificate certId=$certId");
    }

    // ═══════════════════════════════════════════════════════
    //  Verify on-chain
    // ═══════════════════════════════════════════════════════
    public function verifyDataHash(string $certId, string $localHash): array {
        if (!$this->isConfigured()) {
            return ['match'=>null,'reason'=>'Blockchain chưa cấu hình (thiếu .env)','onChain'=>null,'local'=>$localHash,
                    'isRevoked'=>null,'totalBlocks'=>null,'network'=>$this->getNetwork(),'explorer'=>''];
        }
        try {
            $selector = $this->keccak4('getCertificate(string)');
            $encId    = $this->abiEncodeString($certId);
            $offset   = str_pad('20', 64, '0', STR_PAD_LEFT);
            $data     = '0x' . $selector . $offset . $encId;

            // Thử gọi RPC tối đa 3 lần để tránh lỗi tạm thời
            $res = null;
            $rpcError = null;
            for ($attempt = 0; $attempt < 3; $attempt++) {
                try {
                    $res = $this->rpcCall('eth_call', [
                        ['to' => $this->contractAddress, 'data' => $data],
                        'latest'
                    ]);
                    if (!empty($res['result'])) break; // Có kết quả → dừng retry
                    if (isset($res['error'])) {
                        $rpcError = $res['error']['message'] ?? json_encode($res['error']);
                        break; // Lỗi RPC cụ thể → không retry
                    }
                } catch (Throwable $e) {
                    $rpcError = $e->getMessage();
                }
                if ($attempt < 2) sleep(2); // Chờ 2 giây trước khi retry
            }

            // RPC lỗi hoặc không trả về gì sau 3 lần
            if ($rpcError !== null) {
                return ['match'=>null,'reason'=>'Lỗi RPC: ' . $rpcError,'onChain'=>null,'local'=>$localHash,
                        'isRevoked'=>null,'totalBlocks'=>null,'network'=>$this->getNetwork(),'explorer'=>''];
            }

            // eth_call trả về '0x' rỗng = certId chưa tồn tại trên contract
            if (empty($res['result']) || $res['result'] === '0x' || $res['result'] === '0x' . str_repeat('0', 256)) {
                return ['match'=>false,'reason'=>'Văn bằng không tồn tại trên Blockchain',
                        'onChain'=>null,'local'=>$localHash,'isRevoked'=>false,
                        'totalBlocks'=>0,'network'=>$this->getNetwork(),'explorer'=>''];
            }

            // Pad về đúng 256 hex chars (4 slots × 64) – một số RPC node
            // bỏ leading zero khiến result ngắn hơn 256 chars
            $raw   = str_pad(ltrim($res['result'], '0x'), 256, '0', STR_PAD_LEFT);
            $slot0 = substr($raw, 0,   64);
            $slot1 = substr($raw, 64,  64);
            $slot2 = substr($raw, 128, 64);
            $slot3 = substr($raw, 192, 64);

            $exists    = $this->hexToInt($slot0) === 1;
            $isRevoked = $this->hexToInt($slot1) === 1;
            $onChain   = '0x' . $slot2;
            $totalBlks = $this->hexToInt($slot3);

            if (!$exists) {
                return ['match'=>false,'reason'=>'Văn bằng không tồn tại trên Blockchain',
                        'onChain'=>null,'local'=>$localHash,'isRevoked'=>null,
                        'totalBlocks'=>0,'network'=>$this->getNetwork(),'explorer'=>''];
            }

            $match = strtolower(str_pad(ltrim($onChain,'0x'),64,'0',STR_PAD_LEFT))
                  === strtolower(str_pad(ltrim($localHash,'0x'),64,'0',STR_PAD_LEFT));

            return [
                'match'       => $match,
                'reason'      => $match
                    ? ($isRevoked ? 'Hash khớp nhưng văn bằng đã bị thu hồi' : 'Hash khớp – Văn bằng hợp lệ')
                    : 'Hash không khớp – Dữ liệu có thể bị can thiệp',
                'onChain'     => $onChain,
                'local'       => $localHash,
                'isRevoked'   => $isRevoked,
                'totalBlocks' => $totalBlks,
                'network'     => $this->getNetwork(),
                'explorer'    => "https://sepolia.etherscan.io/address/{$this->contractAddress}",
            ];
        } catch (Throwable $e) {
            return ['match'=>null,'reason'=>'Lỗi: '.$e->getMessage(),'onChain'=>null,'local'=>$localHash,
                    'isRevoked'=>null,'totalBlocks'=>null,'network'=>$this->getNetwork(),'explorer'=>''];
        }
    }

    // ─── Helper: hex → int an toàn (GMP) ─────────────────
    private function hexToInt(string $hex): int {
        $hex = ltrim($hex, '0x');
        if ($hex === '' || $hex === '0') return 0;
        return (int) gmp_strval(gmp_init($hex, 16));
    }

    // ═══════════════════════════════════════════════════════
    //  ABI Encode helpers
    // ═══════════════════════════════════════════════════════

    private function encode3(string $sig, string $s1, string $b32, string $s2): string {
        $sel   = $this->keccak4($sig);
        $encS1 = $this->abiEncodeString($s1);
        $encS2 = $this->abiEncodeString($s2);
        $encB  = str_pad(ltrim($b32, '0x'), 64, '0', STR_PAD_LEFT);
        $off1  = 96;
        $off3  = $off1 + strlen($encS1) / 2;
        return '0x' . $sel
            . str_pad(dechex($off1), 64, '0', STR_PAD_LEFT)
            . $encB
            . str_pad(dechex($off3), 64, '0', STR_PAD_LEFT)
            . $encS1 . $encS2;
    }

    private function encode4(string $sig, string $s1, string $b32, string $s2, string $s3): string {
        $sel   = $this->keccak4($sig);
        $encS1 = $this->abiEncodeString($s1);
        $encS2 = $this->abiEncodeString($s2);
        $encS3 = $this->abiEncodeString($s3);
        $encB  = str_pad(ltrim($b32, '0x'), 64, '0', STR_PAD_LEFT);
        $off1  = 128;
        $off3  = $off1 + strlen($encS1) / 2;
        $off4  = $off3 + strlen($encS2) / 2;
        return '0x' . $sel
            . str_pad(dechex($off1), 64, '0', STR_PAD_LEFT)
            . $encB
            . str_pad(dechex($off3), 64, '0', STR_PAD_LEFT)
            . str_pad(dechex($off4), 64, '0', STR_PAD_LEFT)
            . $encS1 . $encS2 . $encS3;
    }

    private function abiEncodeString(string $s): string {
        $hex = bin2hex($s);
        $len = str_pad(dechex(strlen($s)), 64, '0', STR_PAD_LEFT);
        $pad = $hex;
        $rem = strlen($hex) % 64;
        if ($rem) $pad .= str_repeat('0', 64 - $rem);
        return $len . $pad;
    }

    // ═══════════════════════════════════════════════════════
    //  Gửi transaction lên Sepolia (EIP-155)
    // ═══════════════════════════════════════════════════════
    /**
     * Lấy nonce hiện tại từ blockchain (trạng thái 'pending').
     * Dùng khi import hàng loạt để quản lý nonce thủ công.
     */
    public function getCurrentNonce(): int {
        $res = $this->rpcCall('eth_getTransactionCount', [$this->fromAddress, 'pending']);
        return $this->hexToInt(ltrim($res['result'] ?? '0x0', '0x'));
    }

    /**
     * Nonce được ghi đè từ bên ngoài (dùng cho import hàng loạt).
     * null = tự động lấy từ blockchain như cũ.
     */
    private ?int $overrideNonce = null;

    public function setNonce(int $nonce): void {
        $this->overrideNonce = $nonce;
    }

    public function clearNonce(): void {
        $this->overrideNonce = null;
    }

    private function sendRaw(string $calldata, string $dataHash, string $debugAction = ''): array {
        if (!$this->isConfigured()) {
            throw new RuntimeException('Ethereum chưa cấu hình đủ trong .env');
        }

        $privKey = ltrim($this->privateKey, '0x');
        if (strlen($privKey) !== 64) {
            throw new RuntimeException('ETH_PRIVATE_KEY không hợp lệ (phải là 64 ký tự hex)');
        }

        // Nonce: dùng override nếu có (import hàng loạt), ngược lại lấy từ blockchain
        if ($this->overrideNonce !== null) {
            $nonce = $this->overrideNonce;
        } else {
            $nonceRes = $this->rpcCall('eth_getTransactionCount', [$this->fromAddress, 'pending']);
            $nonce    = $this->hexToInt(ltrim($nonceRes['result'] ?? '0x0', '0x'));
        }

        // Gas price + 20%
        $gpRes    = $this->rpcCall('eth_gasPrice', []);
        $gpHex    = ltrim($gpRes['result'] ?? '0x77359400', '0x');
        $gasPrice = (int)(gmp_strval(gmp_init($gpHex, 16)) * 1.2);

        // Estimate gas
        $estRes = $this->rpcCall('eth_estimateGas', [[
            'from' => $this->fromAddress,
            'to'   => $this->contractAddress,
            'data' => $calldata,
        ]]);

        if (isset($estRes['error'])) {
            $errMsg  = $estRes['error']['message'] ?? 'unknown error';
            $errData = $estRes['error']['data'] ?? '';
            if (is_string($errData) && strlen($errData) > 10) {
                $hex = ltrim($errData, '0x');
                if (str_starts_with($hex, '08c379a0')) {
                    // ABI layout của Error(string):
                    //   [0..7]   = selector  (4 bytes = 8 hex)
                    //   [8..71]  = offset pointer  (32 bytes = 64 hex), luôn = 0x20
                    //   [72..135]= string length   (32 bytes = 64 hex)
                    //   [136..]  = string data      (length bytes, padded 32)
                    $strLen = $this->hexToInt(substr($hex, 8 + 64, 64));
                    $strHex = substr($hex, 8 + 64 + 64, $strLen * 2);
                    throw new RuntimeException('Contract revert: "' . hex2bin($strHex) . '"');
                }
                throw new RuntimeException("Gas estimate thất bại: $errMsg → Revert selector: 0x" . substr($hex, 0, 8));
            }
            throw new RuntimeException("Gas estimate thất bại: $errMsg → Action: $debugAction → From: {$this->fromAddress} → Contract: {$this->contractAddress}");
        }

        // Gas limit + 30%
                $gasLimitHex = ltrim($estRes['result'] ?? '0x30d40', '0x');
        $gasLimit    = (int)(gmp_strval(gmp_init($gasLimitHex, 16)) * 1.3);
        if ($gasLimit < 60000) $gasLimit = 200000;

        // Ký & gửi
        $rawTx   = $this->signEIP155($nonce, $gasPrice, $gasLimit, $calldata, $privKey);
        $sendRes = $this->rpcCall('eth_sendRawTransaction', [$rawTx]);
        if (isset($sendRes['error'])) {
            throw new RuntimeException('TX Error: ' . ($sendRes['error']['message'] ?? json_encode($sendRes['error'])));
        }
        $txHash = $sendRes['result'] ?? 'pending';

        // Chờ receipt tối đa 60s
        $blockNumber = '0'; $ethBlockNum = '0x0';
        for ($i = 0; $i < 12; $i++) {
            sleep(5);
            $rcpt = $this->rpcCall('eth_getTransactionReceipt', [$txHash]);
            if (!empty($rcpt['result']['blockNumber'])) {
                $ethBlockNum = $rcpt['result']['blockNumber'];
                $blockNumber = (string)$this->hexToInt(ltrim($ethBlockNum, '0x'));
                if (($rcpt['result']['status'] ?? '0x1') === '0x0') {
                    throw new RuntimeException('Transaction bị revert. Kiểm tra quyền owner trên contract.');
                }
                break;
            }
        }

        return [
            'txHash'      => $txHash,
            'blockNumber' => $blockNumber,
            'ethBlockNum' => $ethBlockNum,
            'dataHash'    => $dataHash,
            'network'     => $this->getNetwork(),
            'explorer'    => "https://sepolia.etherscan.io/tx/{$txHash}",
        ];
    }

    // ─── Ký EIP-155 ──────────────────────────────────────
    private function signEIP155(int $nonce, int $gasPrice, int $gasLimit, string $data, string $privKeyHex): string {
        $unsigned = [
            $this->intToRlpBytes($nonce),
            $this->intToRlpBytes($gasPrice),
            $this->intToRlpBytes($gasLimit),
            hex2bin(ltrim($this->contractAddress, '0x')),
            '',
            hex2bin(ltrim($data, '0x')),
            $this->intToRlpBytes($this->chainId),
            '', '',
        ];
        $rlp     = $this->rlpList($unsigned);
        $msgHash = $this->keccak256($rlp);

        [$r, $s, $recid] = $this->ecdsaSign($msgHash, $privKeyHex);
        $v = $this->chainId * 2 + 35 + $recid;

        $signed = [
            $this->intToRlpBytes($nonce),
            $this->intToRlpBytes($gasPrice),
            $this->intToRlpBytes($gasLimit),
            hex2bin(ltrim($this->contractAddress, '0x')),
            '',
            hex2bin(ltrim($data, '0x')),
            $this->intToRlpBytes($v),
            hex2bin(str_pad($r, 64, '0', STR_PAD_LEFT)),
            hex2bin(str_pad($s, 64, '0', STR_PAD_LEFT)),
        ];
        return '0x' . bin2hex($this->rlpList($signed));
    }

    private function ecdsaSign(string $msgHashBin, string $privKeyHex): array {
        $p  = gmp_init('FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F', 16);
        $n  = gmp_init('FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141', 16);
        $Gx = gmp_init('79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798', 16);
        $Gy = gmp_init('483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8', 16);

        $priv = gmp_init($privKeyHex, 16);
        $z    = gmp_import($msgHashBin);
        $k    = $this->rfc6979($msgHashBin, $privKeyHex, $n);

        [$rx, $ry] = $this->pointMul($k, [$Gx, $Gy], $p);
        $r = gmp_mod($rx, $n);

        $kInv  = gmp_invert($k, $n);
        $s     = gmp_mod(gmp_mul($kInv, gmp_mod(gmp_add($z, gmp_mul($r, $priv)), $n)), $n);
        $halfN = gmp_div($n, 2);
        $recid = (gmp_cmp($ry, $halfN) > 0) ? 1 : 0;
        if (gmp_cmp($s, $halfN) > 0) { $s = gmp_sub($n, $s); $recid ^= 1; }

        return [gmp_strval($r, 16), gmp_strval($s, 16), $recid];
    }

    private function rfc6979(string $hash, string $privHex, $n): \GMP {
        $v = str_repeat("\x01", 32);
        $k = str_repeat("\x00", 32);
        $k = hash_hmac('sha256', $v . "\x00" . hex2bin($privHex) . $hash, $k, true);
        $v = hash_hmac('sha256', $v, $k, true);
        $k = hash_hmac('sha256', $v . "\x01" . hex2bin($privHex) . $hash, $k, true);
        $v = hash_hmac('sha256', $v, $k, true);
        for ($i = 0; $i < 10; $i++) {
            $v  = hash_hmac('sha256', $v, $k, true);
            $ki = gmp_import($v);
            if (gmp_cmp($ki, 1) >= 0 && gmp_cmp($ki, $n) < 0) return $ki;
            $k = hash_hmac('sha256', $v . "\x00", $k, true);
            $v = hash_hmac('sha256', $v, $k, true);
        }
        return gmp_add(gmp_import($v), 1);
    }

    private function pointMul($k, array $P, $p): array {
        $R    = null;
        $bits = gmp_strval($k, 2);
        for ($i = 0; $i < strlen($bits); $i++) {
            if ($R !== null) $R = $this->pointDouble($R, $p);
            if ($bits[$i] === '1') $R = ($R === null) ? $P : $this->pointAdd($R, $P, $p);
        }
        return $R;
    }

    private function pointAdd(array $P, array $Q, $p): array {
        $lam = gmp_mod(gmp_mul(gmp_sub($Q[1], $P[1]), gmp_invert(gmp_sub($Q[0], $P[0]), $p)), $p);
        $x   = gmp_mod(gmp_sub(gmp_sub(gmp_pow($lam, 2), $P[0]), $Q[0]), $p);
        $y   = gmp_mod(gmp_sub(gmp_mul($lam, gmp_sub($P[0], $x)), $P[1]), $p);
        return [$x, $y];
    }

    private function pointDouble(array $P, $p): array {
        $lam = gmp_mod(gmp_mul(gmp_mul(3, gmp_pow($P[0], 2)), gmp_invert(gmp_mul(2, $P[1]), $p)), $p);
        $x   = gmp_mod(gmp_sub(gmp_pow($lam, 2), gmp_mul(2, $P[0])), $p);
        $y   = gmp_mod(gmp_sub(gmp_mul($lam, gmp_sub($P[0], $x)), $P[1]), $p);
        return [$x, $y];
    }

    // ─── RLP ─────────────────────────────────────────────
    private function rlpList(array $items): string {
        $enc = '';
        foreach ($items as $item) $enc .= $this->rlpItem($item);
        $len = strlen($enc);
        if ($len <= 55) return chr(0xC0 + $len) . $enc;
        $lenB = $this->intToRlpBytes($len);
        return chr(0xF7 + strlen($lenB)) . $lenB . $enc;
    }

    private function rlpItem(string $b): string {
        $len = strlen($b);
        if ($len === 0) return "\x80";
        if ($len === 1 && ord($b[0]) < 0x80) return $b;
        if ($len <= 55) return chr(0x80 + $len) . $b;
        $lenB = $this->intToRlpBytes($len);
        return chr(0xB7 + strlen($lenB)) . $lenB . $b;
    }

    private function intToRlpBytes(int $n): string {
        if ($n === 0) return '';
        $hex = dechex($n);
        if (strlen($hex) % 2) $hex = '0' . $hex;
        return hex2bin($hex);
    }

    // ─── Keccak-256 dùng kornrunner/Keccak chuẩn ─────────
    private function keccak256(string $data): string {
        return \kornrunner\Keccak::hash($data, 256, true); // raw binary
    }

    private function keccak256hex(string $data): string {
        return \kornrunner\Keccak::hash($data, 256, false); // hex string
    }

    // ─── ABI selectors hardcode (verified qua Remix) ─────
    public function keccak4(string $sig): string {
        $hardcoded = [
            'addCertificate(string,bytes32,string)'           => 'a306096d',
            'updateCertificate(string,bytes32,string,string)' => 'ba4400fb',
            'revokeCertificate(string,bytes32,string,string)' => '9914e603',
            'restoreCertificate(string,bytes32,string)'       => '7a887984',
            'getCertificate(string)'                          => 'ed0f2e75',
        ];
        return $hardcoded[$sig] ?? substr($this->keccak256hex($sig), 0, 8);
    }

    public function debugSelectors(): array {
        $sigs = [
            'addCertificate(string,bytes32,string)',
            'updateCertificate(string,bytes32,string,string)',
            'revokeCertificate(string,bytes32,string,string)',
            'restoreCertificate(string,bytes32,string)',
            'getCertificate(string)',
        ];
        $result = [];
        foreach ($sigs as $sig) {
            $result[$sig] = '0x' . $this->keccak4($sig);
        }
        return $result;
    }

    // ─── JSON-RPC ─────────────────────────────────────────
    private function rpcCall(string $method, array $params): array {
        $ch = curl_init($this->rpc);
        curl_setopt_array($ch, [
            CURLOPT_RETURNTRANSFER => true, CURLOPT_POST => true,
            CURLOPT_POSTFIELDS     => json_encode(['jsonrpc'=>'2.0','id'=>1,'method'=>$method,'params'=>$params]),
            CURLOPT_HTTPHEADER     => ['Content-Type: application/json'],
            CURLOPT_TIMEOUT        => 15, CURLOPT_SSL_VERIFYPEER => true,
        ]);
        $res = curl_exec($ch); $err = curl_error($ch); curl_close($ch);
        if ($res === false) throw new RuntimeException("RPC failed: $err");
        return json_decode($res, true) ?? [];
    }
}

      