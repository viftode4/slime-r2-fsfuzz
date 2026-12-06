<?php
// Wycheproof vs phpseclib3. usage: php wyche.php <wycheproof-testvectors_v1 dir>
require 'vendor/autoload.php';
use phpseclib3\Crypt\PublicKeyLoader;
use phpseclib3\Crypt\RSA;
use phpseclib3\Crypt\AES;
use phpseclib3\Crypt\EC;
use phpseclib3\Crypt\DH;
$dir = $argv[1];
$stat = [];
function rec($suite, $tc, $res, $got, $extra='') {
    global $stat;
    $k = $suite;
    $stat[$k]['n'] = ($stat[$k]['n'] ?? 0) + 1;
    $bad = null;
    if ($res === 'invalid' && $got === true) $bad = 'INVALID-ACCEPTED';
    if ($res === 'valid' && $got === false) $bad = 'VALID-REJECTED';
    if ($bad) {
        $stat[$k][$bad] = ($stat[$k][$bad] ?? 0) + 1;
        if (($stat[$k]['shown'] ?? 0) < 6) {
            $stat[$k]['shown'] = ($stat[$k]['shown'] ?? 0) + 1;
            echo "$bad $suite tcId={$tc['tcId']} flags=" . json_encode($tc['flags'] ?? []) . " comment=" . ($tc['comment'] ?? '') . " $extra\n";
        }
    }
}
function pem($der, $label='PUBLIC KEY') { return "-----BEGIN $label-----\n" . chunk_split(base64_encode($der), 64, "\n") . "-----END $label-----\n"; }
foreach (glob("$dir/*_test.json") as $f) {
    $name = basename($f, '.json');
    $j = json_decode(file_get_contents($f), true);
    $alg = $j['algorithm'] ?? '';
    foreach ($j['testGroups'] as $g) {
        try {
        // signature verification suites with a DER public key
        if (preg_match('/^(ecdsa_.*_(sha\d+|sha3_\d+)(_p1363)?|rsa_signature_.*|rsa_pss_.*|ed25519|ed448|dsa_.*)_test$/', $name) && !strpos($name,'webcrypto')) {
            $pubder = hex2bin($g['publicKeyDer'] ?? '');
            if (!$pubder) continue;
            $hash = null;
            if (isset($g['sha'])) $hash = strtolower(str_replace('-', '', $g['sha']));
            $isp1363 = str_contains($name, 'p1363');
            $isrsa = str_starts_with($name, 'rsa_');
            $ispss = str_starts_with($name, 'rsa_pss');
            $loadfail = false;
            try { $key = PublicKeyLoader::load(pem($pubder)); } catch (\Throwable $e) { $key = null; }
            foreach ($g['tests'] as $tc) {
                $got = false;
                if ($key === null) { $got = null; }
                else try {
                    $msg = hex2bin($tc['msg']); $sig = hex2bin($tc['sig']);
                    $k = $key;
                    if ($hash && method_exists($k, 'withHash')) {
                        $h = $hash; if ($h === 'sha512256') $h = 'sha512/256'; if ($h==='sha512224') $h='sha512/224';
                        $k = $k->withHash($h);
                    }
                    if ($isrsa && !$ispss) $k = $k->withPadding(RSA::SIGNATURE_PKCS1);
                    if ($ispss) { $k = $k->withPadding(RSA::SIGNATURE_PSS)->withMGFHash(strtolower(str_replace('-','',$g['mgfSha']))); $k = $k->withSaltLength($g['sLen']); }
                    if ($isp1363 && $k instanceof \phpseclib3\Crypt\EC\PublicKey) $k = $k->withSignatureFormat('IEEE');
                    $got = (bool)$k->verify($msg, $sig);
                } catch (\Throwable $e) { $got = false; }
                if ($got === null) { // key could not be loaded: only matters for valid
                    $stat[$name]['keyloadfail'] = ($stat[$name]['keyloadfail'] ?? 0) + 1;
                    continue;
                }
                rec($name, $tc, $tc['result'], $got);
            }
        } elseif (preg_match('/^aes_gcm_test$/', $name)) {
            foreach ($g['tests'] as $tc) {
                $got = false;
                try {
                    $c = new AES('gcm');
                    $c->setKey(hex2bin($tc['key']));
                    $c->setNonce(hex2bin($tc['iv']));
                    $c->setAAD(hex2bin($tc['aad']));
                    $tag = hex2bin($tc['tag']);
                    $c->setTag($tag);
                    $pt = $c->decrypt(hex2bin($tc['ct']));
                    $got = ($pt !== false && bin2hex($pt) === $tc['msg']);
                    if ($pt !== false && bin2hex($pt) !== $tc['msg']) { $got = ($tc['result']==='invalid'); }
                } catch (\Throwable $e) { $got = false; }
                rec($name, $tc, $tc['result'], $got);
            }
        } elseif (preg_match('/^ecdh(_.*)?_test$/', $name) && !str_contains($name,'webcrypto') && !str_contains($name,'pem') && !str_contains($name,'jwk')) {
            // skipped here; handled below
        }
        } catch (\Throwable $e) { echo "ERR $name: " . get_class($e) . ' ' . $e->getMessage() . "\n"; }
    }
}
ksort($stat);
foreach ($stat as $k => $v) echo "SUMMARY $k " . json_encode($v) . "\n";
