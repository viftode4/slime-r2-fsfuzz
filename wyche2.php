<?php
// Wycheproof differential: paragonie/sodium_compat (pure PHP) + simplito/elliptic-php
require __DIR__.'/vendor/autoload.php';
$V = $argv[1] ?? 'wy/testvectors_v1';
function L($f){ global $V; $p="$V/$f"; return file_exists($p) ? json_decode(file_get_contents($p), true) : null; }
function rep($name,$n,$fails){ echo "$name tests=$n FAIL=".count($fails)."\n"; foreach(array_slice($fails,0,10) as $f) echo "   $f\n"; }
function bad($t,$ok){ return $t['result']!='acceptable' && $ok !== ($t['result']=='valid'); }
use ParagonIE_Sodium_Compat as S;
echo "sodium ext loaded: ".(extension_loaded('sodium')?'yes':'no')." disableFallback=".(var_export(S::$disableFallbackForUnitTests,true))."\n";
// ed25519 verify
if ($d=L('ed25519_test.json')) { $n=0;$f=[]; foreach($d['testGroups'] as $g) foreach($g['tests'] as $t){ $n++;
  try { $ok = S::crypto_sign_verify_detached(hex2bin($t['sig']), hex2bin($t['msg']), hex2bin($g['publicKey']['pk'])); } catch(\Throwable $e){ $ok=false; }
  if(bad($t,$ok)) $f[]="tc{$t['tcId']} {$t['result']} {$t['comment']} got ".var_export($ok,true); } rep('sodium_compat ed25519',$n,$f); }
// x25519
if ($d=L('x25519_test.json')) { $n=0;$f=[]; foreach($d['testGroups'] as $g) foreach($g['tests'] as $t){ $n++;
  try { $o = bin2hex(S::crypto_scalarmult(hex2bin($t['private']), hex2bin($t['public']))); } catch(\Throwable $e){ $o=null; }
  if($t['result']=='valid' && $o!==$t['shared'] || $t['result']=='invalid' && $o!==null) $f[]="tc{$t['tcId']} {$t['result']} {$t['comment']} got ".($o?substr($o,0,12):'null'); } rep('sodium_compat x25519',$n,$f); }
// chacha20-poly1305 ietf and xchacha
foreach ([['chacha20_poly1305_test.json','crypto_aead_chacha20poly1305_ietf_decrypt',12],['xchacha20_poly1305_test.json','crypto_aead_xchacha20poly1305_ietf_decrypt',24]] as [$file,$fn,$nl]) {
 if ($d=L($file)) { $n=0;$f=[]; foreach($d['testGroups'] as $g) foreach($g['tests'] as $t){ $n++;
  if(strlen($t['iv'])!=$nl*2) continue;
  try { $pt = S::$fn(hex2bin($t['ct']).hex2bin($t['tag']), hex2bin($t['aad']), hex2bin($t['iv']), hex2bin($t['key'])); $ok = ($pt!==false && bin2hex($pt)===$t['msg']); } catch(\Throwable $e){ $ok=false; }
  if($t['result']=='valid' && !$ok || $t['result']=='invalid' && $ok) $f[]="tc{$t['tcId']} {$t['result']} {$t['comment']}"; } rep("sodium_compat $file",$n,$f); } }
// elliptic-php ecdsa
if (class_exists('Elliptic\EC')) {
 foreach ([['secp256r1','p256',['sha256','sha512','sha3_256']],['secp256k1','secp256k1',['sha256','sha512','sha3_256']],['secp384r1','p384',['sha384','sha512','sha256','sha3_384']],['secp521r1','p521',['sha512','sha3_512']],['secp224r1','p224',['sha224','sha256','sha512']]] as [$cn,$ecn,$hs]) {
  $ec = new Elliptic\EC($ecn);
  foreach ($hs as $h) { $file="ecdsa_{$cn}_{$h}_test.json"; if(!($d=L($file))) continue; $n=0;$f=[];
   foreach($d['testGroups'] as $g){ try{ $key=$ec->keyFromPublic($g['publicKey']['uncompressed'],'hex'); }catch(\Throwable $e){ $key=null; }
    foreach($g['tests'] as $t){ $n++;
     try { $hh = hash(str_replace('_','-',$h), hex2bin($t['msg'])); $ok = $key ? $key->verify($hh, $t['sig']) : false; } catch(\Throwable $e){ $ok=false; }
     if(bad($t,$ok)) $f[]="tc{$t['tcId']} {$t['result']} [".implode(',',$t['flags'])."] {$t['comment']} got ".var_export($ok,true); } }
   rep("elliptic-php $file",$n,$f); } }
 // eddsa
 if ($d=L('ed25519_test.json')) { $ed=new Elliptic\EdDSA('ed25519'); $n=0;$f=[]; foreach($d['testGroups'] as $g) foreach($g['tests'] as $t){ $n++;
   try { $ok = $ed->verify($t['msg'], $t['sig'], $g['publicKey']['pk']); } catch(\Throwable $e){ $ok=false; }
   if(bad($t,$ok)) $f[]="tc{$t['tcId']} {$t['result']} {$t['comment']} got ".var_export($ok,true); } rep('elliptic-php ed25519',$n,$f); }
}
