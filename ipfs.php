<?php
// helpers/ipfs.php – Tích hợp IPFS qua Pinata API
// Pinata là dịch vụ pin file lên IPFS, free tier 1GB
// Đăng ký: https://pinata.cloud

class IPFS {
    private string $jwt;
    private string $gateway;

    public function __construct() {
        $this->jwt     = getenv('IPFS_PINATA_JWT') ?: '';
        $this->gateway = getenv('IPFS_GATEWAY') ?: 'https://gateway.pinata.cloud/ipfs';
    }

    public function isConfigured(): bool {
        return !empty($this->jwt) && !str_contains($this->jwt, 'YOUR_PINATA');
    }

    // ─── Upload JSON metadata lên IPFS ───────────────────
    // Trả về ['cid' => '...', 'url' => '...'] hoặc throw Exception
    public function pinJson(array $data, string $name = 'blockcert'): array {
        if (!$this->isConfigured()) {
            throw new RuntimeException('IPFS_PINATA_JWT chưa cấu hình trong .env');
        }

        $body = json_encode([
            'pinataOptions'  => ['cidVersion' => 1],
            'pinataMetadata' => ['name' => $name],
            'pinataContent'  => $data,
        ], JSON_UNESCAPED_UNICODE);

        $ch = curl_init('https://api.pinata.cloud/pinning/pinJSONToIPFS');
        curl_setopt_array($ch, [
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_POST           => true,
            CURLOPT_POSTFIELDS     => $body,
            CURLOPT_HTTPHEADER     => [
                'Content-Type: application/json',
                'Authorization: Bearer ' . $this->jwt,
            ],
            CURLOPT_TIMEOUT        => 30,
            CURLOPT_SSL_VERIFYPEER => true,
        ]);

        $res  = curl_exec($ch);
        $err  = curl_error($ch);
        $code = curl_getinfo($ch, CURLINFO_HTTP_CODE);
        curl_close($ch);

        if ($res === false) throw new RuntimeException("IPFS Connection Failed: $err");

        $json = json_decode($res, true);
        if ($code !== 200 || empty($json['IpfsHash'])) {
            $msg = $json['error']['details'] ?? $json['error'] ?? "HTTP $code";
            throw new RuntimeException("IPFS Error: $msg");
        }

        $cid = $json['IpfsHash'];
        return [
            'cid' => $cid,
            'url' => "{$this->gateway}/{$cid}",
        ];
    }

    // ─── Upload file binary (PDF, hình ảnh) lên IPFS ─────
    public function pinFile(string $filePath, string $name = 'blockcert'): array {
        if (!$this->isConfigured()) {
            throw new RuntimeException('IPFS_PINATA_JWT chưa cấu hình');
        }
        if (!file_exists($filePath)) {
            throw new RuntimeException("File không tồn tại: $filePath");
        }

        $ch = curl_init('https://api.pinata.cloud/pinning/pinFileToIPFS');
        curl_setopt_array($ch, [
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_POST           => true,
            CURLOPT_POSTFIELDS     => [
                'file'           => new CURLFile($filePath, mime_content_type($filePath), $name),
                'pinataMetadata' => json_encode(['name' => $name]),
                'pinataOptions'  => json_encode(['cidVersion' => 1]),
            ],
            CURLOPT_HTTPHEADER => ['Authorization: Bearer ' . $this->jwt],
            CURLOPT_TIMEOUT    => 60,
        ]);

        $res  = curl_exec($ch);
        $err  = curl_error($ch);
        $code = curl_getinfo($ch, CURLINFO_HTTP_CODE);
        curl_close($ch);

        if ($res === false) throw new RuntimeException("IPFS File Upload Failed: $err");

        $json = json_decode($res, true);
        if ($code !== 200 || empty($json['IpfsHash'])) {
            throw new RuntimeException("IPFS File Error: HTTP $code");
        }

        $cid = $json['IpfsHash'];
        return ['cid' => $cid, 'url' => "{$this->gateway}/{$cid}"];
    }

    // ─── Lấy URL đầy đủ từ CID ────────────────────────────
    public function getUrl(string $cid): string {
        if (!$cid) return '';
        return "{$this->gateway}/{$cid}";
    }

    // ─── Kiểm tra CID có tồn tại trên IPFS không ─────────
    public function exists(string $cid): bool {
        if (!$cid) return false;
        $ch = curl_init("{$this->gateway}/{$cid}");
        curl_setopt_array($ch, [
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_NOBODY         => true,
            CURLOPT_TIMEOUT        => 10,
        ]);
        curl_exec($ch);
        $code = curl_getinfo($ch, CURLINFO_HTTP_CODE);
        curl_close($ch);
        return $code === 200;
    }
}
