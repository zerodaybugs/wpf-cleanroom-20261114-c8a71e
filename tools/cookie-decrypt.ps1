param(
  [Parameter(Mandatory=$true)][string]$SecretB64,
  [Parameter(Mandatory=$true)][string]$Prefix,
  [Parameter(Mandatory=$true)][string]$OutDir
)
$ErrorActionPreference='Stop'; Set-StrictMode -Version Latest
function H([byte[]]$k,[byte[]]$d){$h=[Security.Cryptography.HMACSHA256]::new($k);try{return $h.ComputeHash($d)}finally{$h.Dispose()}}
function J([byte[][]]$a){$n=0;foreach($x in $a){$n+=$x.Length};$r=[byte[]]::new($n);$o=0;foreach($x in $a){[Buffer]::BlockCopy($x,0,$r,$o,$x.Length);$o+=$x.Length};return $r}
if(Test-Path $OutDir){Remove-Item -Recurse -Force $OutDir};New-Item -ItemType Directory -Force -Path $OutDir|Out-Null
$secret=[Convert]::FromBase64String($SecretB64)
$raw=[Security.Cryptography.SHA256]::HashData((J @([Text.Encoding]::UTF8.GetBytes('ZDB-WPF-AUDIO-X25519-V1'),[byte[]]@(0),$secret)))
[IO.File]::WriteAllBytes((Join-Path $OutDir 'private.der'),(J @([Convert]::FromHexString('302e020100300506032b656e04220420'),$raw)))
$ep=[Convert]::FromBase64String((Get-Content "$Prefix.ephemeral-public.b64" -Raw).Trim())
[IO.File]::WriteAllBytes((Join-Path $OutDir 'peer.der'),(J @([Convert]::FromHexString('302a300506032b656e032100'),$ep)))
$openssl=(Get-Command openssl.exe -ErrorAction SilentlyContinue).Source;if([string]::IsNullOrWhiteSpace($openssl)){$openssl='C:\Program Files\Git\usr\bin\openssl.exe'};if(!(Test-Path $openssl)){throw 'OpenSSL missing'}
& $openssl pkeyutl -derive -inkey (Join-Path $OutDir 'private.der') -keyform DER -peerkey (Join-Path $OutDir 'peer.der') -peerform DER -out (Join-Path $OutDir 'shared.bin');if($LASTEXITCODE-ne 0){throw 'X25519 derive failed'}
$shared=[IO.File]::ReadAllBytes((Join-Path $OutDir 'shared.bin'));$salt=[Convert]::FromBase64String((Get-Content "$Prefix.salt.b64" -Raw).Trim());$iv=[Convert]::FromBase64String((Get-Content "$Prefix.iv.b64" -Raw).Trim());$cipher=[Convert]::FromBase64String((Get-Content "$Prefix.cipher.b64" -Raw).Trim());$tag=[Convert]::FromBase64String((Get-Content "$Prefix.tag.b64" -Raw).Trim())
$ch=([Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($cipher))).ToLowerInvariant();if($ch-ne(Get-Content "$Prefix.cipher.sha256" -Raw).Trim().ToLowerInvariant()){throw 'cipher SHA mismatch'}
$prk=H $salt $shared;$info=[Text.Encoding]::UTF8.GetBytes('ZDB-DOTNET-COOKIECONTAINER-PAYLOAD-V1');$t1=H $prk (J @($info,[byte[]]@(1)));$t2=H $prk (J @($t1,$info,[byte[]]@(2)));$aad=J @([Text.Encoding]::UTF8.GetBytes('ZDB-DOTNET-COOKIECONTAINER-V1'),[byte[]]@(0));if([Convert]::ToHexString((H $t2 (J @($aad,$ep,$salt,$iv,$cipher))))-ne[Convert]::ToHexString($tag)){throw 'payload HMAC mismatch'}
$a=[Security.Cryptography.Aes]::Create();try{$a.Mode='CBC';$a.Padding='PKCS7';$a.Key=$t1;$a.IV=$iv;$d=$a.CreateDecryptor();try{$plain=$d.TransformFinalBlock($cipher,0,$cipher.Length)}finally{$d.Dispose()}}finally{$a.Dispose()}
$ph=([Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($plain))).ToLowerInvariant();if($ph-ne(Get-Content "$Prefix.plain.sha256" -Raw).Trim().ToLowerInvariant()){throw 'plain SHA mismatch'}
$zip=Join-Path $OutDir 'payload.zip';[IO.File]::WriteAllBytes($zip,$plain);$extract=Join-Path $OutDir 'payload';Expand-Archive $zip $extract
@("PAYLOAD_SHA256=$ph","CIPHER_SHA256=$ch",'PAYLOAD_AUTHENTICATION=PASS')|Set-Content -Encoding utf8 (Join-Path $OutDir 'decrypt-receipt.txt')
