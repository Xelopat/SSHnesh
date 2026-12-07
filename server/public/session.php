<?php
declare(strict_types=1);
require __DIR__ . '/../common.php';

const DEVICE_TTL = 90 * 86400;
function device_db(): PDO {
    $db = database();
    $db->exec('CREATE TABLE IF NOT EXISTS device_sessions (
        refresh_hash TEXT PRIMARY KEY, access_hash TEXT NOT NULL UNIQUE,
        subject TEXT NOT NULL, username TEXT NOT NULL, expires INTEGER NOT NULL
    )');
    return $db;
}

$method = $_SERVER['REQUEST_METHOD'];
if ($method === 'DELETE') {
    $header = $_SERVER['HTTP_AUTHORIZATION'] ?? '';
    if (!preg_match('/^Bearer ([a-f0-9]{64})$/D', $header, $match)) reply(401, ['error'=>'unauthorized']);
    $hash = hash('sha256', $match[1]);
    $db = device_db();
    $db->beginTransaction();
    $db->prepare('DELETE FROM sessions WHERE token_hash = ? OR token_hash IN (SELECT access_hash FROM device_sessions WHERE refresh_hash = ?)')->execute([$hash,$hash]);
    $db->prepare('DELETE FROM device_sessions WHERE refresh_hash = ? OR access_hash = ?')->execute([$hash,$hash]);
    $db->commit();
    reply(200, ['ok' => true]);
}
if ($method !== 'POST') {
    header('Allow: POST, DELETE');
    reply(405, ['error' => 'method_not_allowed']);
}
$data = input_json(4096);
if (($data['grant_type'] ?? '') === 'refresh_token') {
    if (!matches('/^[a-f0-9]{64}$/D', $data['refresh_token'] ?? null)) reply(401, ['error'=>'invalid_grant']);
    $db = device_db();
    $hash = hash('sha256', $data['refresh_token']);
    $token = bin2hex(random_bytes(32));
    $now = time();
    $db->exec('BEGIN IMMEDIATE');
    $query = $db->prepare('SELECT * FROM device_sessions WHERE refresh_hash = ? AND expires > ?');
    $query->execute([$hash,$now]);
    $device = $query->fetch(PDO::FETCH_ASSOC);
    if (!$device) {
        $db->exec('ROLLBACK');
        reply(401, ['error'=>'invalid_grant']);
    }
    $access = hash('sha256', $token);
    $db->prepare('DELETE FROM sessions WHERE token_hash = ?')->execute([$device['access_hash']]);
    $db->prepare('INSERT INTO sessions VALUES (?,?,?)')->execute([$access,$device['subject'],$now+43200]);
    $db->prepare('UPDATE device_sessions SET access_hash=?, expires=? WHERE refresh_hash=?')->execute([$access,$now+DEVICE_TTL,$hash]);
    $db->exec('COMMIT');
    reply(200,['subject'=>$device['subject'],'username'=>$device['username'],'token'=>$token,'expires'=>$now+43200,'refresh_token'=>$data['refresh_token'],'refresh_expires'=>$now+DEVICE_TTL]);
}
if (!matches('/^[A-Za-z0-9_-]{1,1500}\.[a-f0-9]{64}$/D', $data['code'] ?? null) ||
    !matches('/^[a-f0-9]{64}$/D', $data['verifier'] ?? null)) reply(401, ['error' => 'invalid_grant']);
$secret = getenv('SSHNESH_ACCOUNT_SECRET');
if (!matches('/^[a-f0-9]{64}$/D', $secret)) throw new RuntimeException('Missing account secret');
[$payload, $signature] = explode('.', $data['code'], 2);
if (!hash_equals(hash_hmac('sha256', $payload, hex2bin($secret)), $signature))
    reply(401, ['error' => 'invalid_grant']);
$claims = json_decode((string)base64_decode(strtr($payload, '-_', '+/'), true), true);
$now = time();
if (!is_array($claims) || ($claims['aud'] ?? null) !== ACCOUNT_AUDIENCE ||
    !matches('/^[a-f0-9]{16}$/D', $claims['sub'] ?? null) ||
    !matches('/^[A-Za-z0-9_.-]{3,32}$/D', $claims['username'] ?? null) ||
    !matches('/^[a-f0-9]{32}$/D', $claims['id'] ?? null) ||
    !is_int($claims['exp'] ?? null) || $claims['exp'] <= $now || $claims['exp'] > $now + 120 ||
    !is_string($claims['challenge'] ?? null) || !hash_equals(hash('sha256', $data['verifier']), $claims['challenge']))
    reply(401, ['error' => 'invalid_grant']);

$db = device_db();
$token = bin2hex(random_bytes(32));
$expires = $now + 43200;
$db->beginTransaction();
$db->prepare('DELETE FROM sessions WHERE expires <= ?')->execute([$now]);
$db->prepare('DELETE FROM grants WHERE expires <= ?')->execute([$now]);
$grant = $db->prepare('INSERT INTO grants (id, expires) VALUES (?, ?) ON CONFLICT(id) DO NOTHING');
$grant->execute([$claims['id'], $claims['exp']]);
if ($grant->rowCount() !== 1) {
    $db->rollBack();
    reply(401, ['error' => 'invalid_grant']);
}
$db->prepare('INSERT INTO sessions (token_hash, subject, expires) VALUES (?, ?, ?)')
    ->execute([hash('sha256', $token), $claims['sub'], $expires]);
$result = ['subject'=>$claims['sub'], 'username'=>$claims['username'], 'token'=>$token, 'expires'=>$expires];
if (($data['remember_device'] ?? false) === true) {
    $refresh = bin2hex(random_bytes(32));
    $db->prepare('DELETE FROM device_sessions WHERE expires <= ?')->execute([$now]);
    $db->prepare('INSERT INTO device_sessions VALUES (?,?,?,?,?)')->execute([hash('sha256',$refresh),hash('sha256',$token),$claims['sub'],$claims['username'],$now+DEVICE_TTL]);
    $result['refresh_token'] = $refresh;
    $result['refresh_expires'] = $now+DEVICE_TTL;
}
$db->commit();
reply(200, $result);
