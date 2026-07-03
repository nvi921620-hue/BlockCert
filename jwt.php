<?php
// helpers/jwt.php – JWT tự viết, không cần thư viện
class JWT {
    private static function b64e(string $d): string { return rtrim(strtr(base64_encode($d),'+/','-_'),'='); }
    private static function b64d(string $d): string { return base64_decode(strtr($d,'-_','+/').str_repeat('=',(3-(3+strlen($d))%4)%4)); }

    public static function encode(array $payload): string {
        $secret  = getenv('JWT_SECRET') ?: 'blockcert_secret';
        $expires = (int)(getenv('JWT_EXPIRES') ?: 28800);
        $payload['iat'] = time();
        $payload['exp'] = time() + $expires;
        $h   = self::b64e(json_encode(['alg'=>'HS256','typ'=>'JWT']));
        $b   = self::b64e(json_encode($payload));
        $sig = self::b64e(hash_hmac('sha256',"$h.$b",$secret,true));
        return "$h.$b.$sig";
    }

    public static function decode(string $token): ?array {
        $parts = explode('.',$token);
        if (count($parts)!==3) return null;
        [$h,$b,$sig] = $parts;
        $secret  = getenv('JWT_SECRET') ?: 'blockcert_secret';
        $expected = self::b64e(hash_hmac('sha256',"$h.$b",$secret,true));
        if (!hash_equals($expected,$sig)) return null;
        $payload = json_decode(self::b64d($b),true);
        if (!$payload || $payload['exp'] < time()) return null;
        return $payload;
    }
}
