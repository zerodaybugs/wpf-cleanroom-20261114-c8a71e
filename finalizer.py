import base64, hashlib, hmac, json, os, pathlib, shutil, subprocess, sys, tempfile, zipfile

ROOT = pathlib.Path.cwd()
ARTIFACTS = ROOT / 'downloaded-artifacts'
OUT = pathlib.Path(os.environ.get('RUNNER_TEMP', tempfile.gettempdir())) / 'wpf-audio-finalizer-output'
WORK = pathlib.Path(os.environ.get('RUNNER_TEMP', tempfile.gettempdir())) / 'wpf-audio-finalizer-work'
SOURCE_RUN = 46519679619
SOURCE_SHA = 'ec31c5c9920917eb459d369ac4074ded2d4bb700'
EXPECTED = {'wpf-audio-net10-repeat-1','wpf-audio-net10-repeat-2','wpf-audio-net11-repeat-1','wpf-audio-net11-repeat-2'}


def sha256(data: bytes) -> str: return hashlib.sha256(data).hexdigest()
def b64file(name: str) -> bytes: return base64.b64decode((ROOT / name).read_text().strip(), validate=True)
def hmac256(key: bytes, data: bytes) -> bytes: return hmac.new(key, data, hashlib.sha256).digest()
def run(cmd):
    p = subprocess.run(cmd, check=False, capture_output=True, text=True)
    if p.returncode:
        raise RuntimeError(f"command failed {p.returncode}: {' '.join(map(str,cmd))}\n{p.stdout}\n{p.stderr}")
    return p

def openssl() -> str:
    for value in [shutil.which('openssl'), r'C:\Program Files\Git\usr\bin\openssl.exe']:
        if value and pathlib.Path(value).exists(): return str(value)
    raise RuntimeError('OpenSSL not found')

def safe_extract(zpath: pathlib.Path, dest: pathlib.Path):
    dest.mkdir(parents=True, exist_ok=True)
    base = dest.resolve()
    with zipfile.ZipFile(zpath) as z:
        for info in z.infolist():
            target = (dest / info.filename).resolve()
            if target != base and base not in target.parents: raise RuntimeError(f'unsafe zip path: {info.filename}')
        z.extractall(dest)

def verify_manifest(root: pathlib.Path, manifest: pathlib.Path) -> int:
    count=0
    for raw in manifest.read_text(encoding='utf-8-sig').splitlines():
        if not raw.strip(): continue
        try: expected, rel = raw.split('  ',1)
        except ValueError: raise RuntimeError(f'invalid manifest line {manifest}: {raw}')
        if len(expected)!=64 or any(c not in '0123456789abcdefABCDEF' for c in expected): raise RuntimeError(f'invalid hash: {raw}')
        p = root / pathlib.PurePosixPath(rel)
        if not p.is_file(): raise RuntimeError(f'manifest file missing: {p}')
        actual=sha256(p.read_bytes())
        if actual.lower()!=expected.lower(): raise RuntimeError(f'manifest mismatch: {rel}')
        count += 1
    if count == 0: raise RuntimeError(f'empty manifest: {manifest}')
    return count

def aes_decrypt(cipher: bytes, key: bytes, iv: bytes, out: pathlib.Path):
    cin=WORK/'cipher.bin'; cin.write_bytes(cipher)
    run([openssl(),'enc','-d','-aes-256-cbc','-K',key.hex(),'-iv',iv.hex(),'-in',str(cin),'-out',str(out)])

def decrypt_private_payload() -> bytes:
    secret=base64.b64decode(os.environ['PAYLOAD_KEY_B64'],validate=True)
    raw=hashlib.sha256(b'ZDB-WPF-AUDIO-X25519-V1\0'+secret).digest()
    (WORK/'private.der').write_bytes(bytes.fromhex('302e020100300506032b656e04220420')+raw)
    eph=b64file('audio-v1.ephemeral-public.b64')
    (WORK/'peer.der').write_bytes(bytes.fromhex('302a300506032b656e032100')+eph)
    run([openssl(),'pkeyutl','-derive','-inkey',str(WORK/'private.der'),'-keyform','DER','-peerkey',str(WORK/'peer.der'),'-peerform','DER','-out',str(WORK/'shared.bin')])
    shared=(WORK/'shared.bin').read_bytes(); salt=b64file('audio-v1.salt.b64'); iv=b64file('audio-v1.iv.b64'); cipher=b64file('audio-v1.cipher.b64'); tag=b64file('audio-v1.tag.b64')
    prk=hmac256(salt,shared); info=b'ZDB-WPF-AUDIO-PAYLOAD-V1'; t1=hmac256(prk,info+b'\x01'); t2=hmac256(prk,t1+info+b'\x02')
    expected=hmac256(t2,b'ZDB-WPF-AUDIO-V1\0'+eph+salt+iv+cipher)
    if not hmac.compare_digest(expected,tag): raise RuntimeError('private payload HMAC mismatch')
    out=WORK/'private-payload.zip'; aes_decrypt(cipher,t1,iv,out)
    plain=out.read_bytes(); expected_sha=(ROOT/'audio-v1.plain.sha256').read_text().strip().lower()
    if sha256(plain)!=expected_sha: raise RuntimeError('private payload SHA mismatch')
    return plain

def decrypt_evidence(folder: pathlib.Path, private_zip: bytes) -> pathlib.Path:
    cipher=(folder/'evidence.enc').read_bytes(); iv=base64.b64decode((folder/'evidence.iv.b64').read_text().strip()); tag=base64.b64decode((folder/'evidence.tag.b64').read_text().strip())
    if sha256(cipher)!=(folder/'evidence.cipher.sha256').read_text().strip().lower(): raise RuntimeError(f'cipher SHA mismatch: {folder.name}')
    master=hashlib.sha256(b'ZDB-WPF-AUDIO-EVIDENCE-V1\0'+private_zip).digest(); enc=hmac256(master,b'enc'); mac=hmac256(master,b'mac')
    if not hmac.compare_digest(hmac256(mac,b'ZDB-WPF-AUDIO-EVIDENCE-V1\0'+iv+cipher),tag): raise RuntimeError(f'evidence HMAC mismatch: {folder.name}')
    z=WORK/f'{folder.name}.zip'; aes_decrypt(cipher,enc,iv,z)
    if sha256(z.read_bytes())!=(folder/'evidence.plain.sha256').read_text().strip().lower(): raise RuntimeError(f'evidence SHA mismatch: {folder.name}')
    dest=WORK/folder.name; safe_extract(z,dest); return dest

def summary_path(root: pathlib.Path) -> pathlib.Path:
    items=list(root.rglob('summary.json'))
    if len(items)!=1: raise RuntimeError(f'expected one summary.json under {root}, found {len(items)}')
    return items[0]

def canonical(s):
    keys=['targetFramework','runtime','framework','os','presentationCore','presentationCoreSha256','payloadSha256','inspectMaterializedType','inspectCallbackObserved','legacyReturnedStream','legacyCallbackObserved','typedSucceeded','typedCallbackObserved','typedException','benignReturnedStream','benignType','finalGate']
    return {k:s.get(k) for k in keys}

def validate_summary(name: str, s: dict):
    if s.get('finalGate')!='PASS': raise RuntimeError(f'{name}: finalGate')
    if not s.get('inspectCallbackObserved') or not s.get('legacyCallbackObserved'): raise RuntimeError(f'{name}: callback gate')
    if s.get('typedSucceeded') or s.get('typedCallbackObserved'): raise RuntimeError(f'{name}: typed control')
    if not s.get('benignReturnedStream') or not str(s.get('benignType','')).startswith('System.IO.MemoryStream'): raise RuntimeError(f'{name}: benign WAV')

def encrypt_final(final_zip: pathlib.Path):
    enc=os.urandom(32); mac=os.urandom(32); iv=os.urandom(16); cipher=OUT/'final.enc'
    run([openssl(),'enc','-aes-256-cbc','-K',enc.hex(),'-iv',iv.hex(),'-in',str(final_zip),'-out',str(cipher)])
    tag=hmac256(mac,b'ZDB-WPF-AUDIO-FINALIZER-V1\0'+iv+cipher.read_bytes())
    key=WORK/'final.key'; key.write_bytes(enc+mac)
    run([openssl(),'pkeyutl','-encrypt','-pubin','-inkey',str(ROOT/'finalizer-rsa-public.pem'),'-pkeyopt','rsa_padding_mode:oaep','-pkeyopt','rsa_oaep_md:sha256','-pkeyopt','rsa_mgf1_md:sha256','-in',str(key),'-out',str(OUT/'final.key.oaep-sha256.bin')])
    (OUT/'final.iv.b64').write_text(base64.b64encode(iv).decode()+'\n'); (OUT/'final.tag.b64').write_text(base64.b64encode(tag).decode()+'\n'); (OUT/'final.plain.sha256').write_text(sha256(final_zip.read_bytes())+'\n'); (OUT/'final.cipher.sha256').write_text(sha256(cipher.read_bytes())+'\n')

def main():
    shutil.rmtree(WORK,ignore_errors=True); shutil.rmtree(OUT,ignore_errors=True); WORK.mkdir(parents=True); OUT.mkdir(parents=True)
    names={p.name for p in ARTIFACTS.iterdir() if p.is_dir()}
    if names != EXPECTED: raise RuntimeError(f'artifact set mismatch: {names}')
    private_zip=decrypt_private_payload(); final_root=WORK/'final'; (final_root/'runs').mkdir(parents=True)
    records=[]; parity={}
    for name in sorted(EXPECTED):
        root=decrypt_evidence(ARTIFACTS/name,private_zip)
        package=list(root.rglob('PACKAGE_SHA256SUMS.txt')); inner=list(root.rglob('SHA256SUMS.txt'))
        if len(package)!=1 or len(inner)!=1: raise RuntimeError(f'{name}: manifest count package={len(package)} inner={len(inner)}')
        package_count=verify_manifest(package[0].parent,package[0]); inner_count=verify_manifest(inner[0].parent,inner[0])
        s=json.loads(summary_path(root).read_text(encoding='utf-8-sig')); validate_summary(name,s); can=canonical(s)
        label='net10' if 'net10' in name else 'net11'; digest=sha256(json.dumps(can,sort_keys=True,separators=(',',':')).encode())
        if label in parity and parity[label]!=digest: raise RuntimeError(f'{label}: repeat parity mismatch')
        parity[label]=digest
        shutil.copytree(root,final_root/'runs'/name)
        records.append({'name':name,'packageManifestEntries':package_count,'innerManifestEntries':inner_count,'canonicalSummarySha256':digest,'summary':can})
    gate={'schema':'wpf-audio-final-gate/v1','sourceRunId':SOURCE_RUN,'sourceHeadSha':SOURCE_SHA,'windowsJobs':4,'windowsJobsPass':4,'artifactsRecovered':4,'packageManifestGate':'PASS','innerManifestGate':'PASS','repeatParity':'PASS','typedControlFailClosed':'PASS','benignWavControl':'PASS','technicalReleaseGate':'PASS','records':records}
    (final_root/'FINAL_GATE.json').write_text(json.dumps(gate,indent=2,sort_keys=True)+'\n')
    (final_root/'FINAL_GATE.md').write_text('# WPF DataObject.GetAudioStream final technical gate\n\n- 4/4 Windows jobs: PASS\n- 4/4 encrypted artifacts: recovered\n- package and inner manifests: PASS\n- repeat parity: PASS\n- typed control: fail-closed\n- benign WAV: PASS\n- technical release gate: PASS\n')
    manifest=final_root/'SHA256SUMS.txt'; lines=[]
    for p in sorted(final_root.rglob('*')):
        if p.is_file() and p!=manifest: lines.append(f'{sha256(p.read_bytes())}  {p.relative_to(final_root).as_posix()}')
    manifest.write_text('\n'.join(lines)+'\n'); verify_manifest(final_root,manifest)
    final_zip=WORK/'wpf-audio-final-bundle.zip'
    with zipfile.ZipFile(final_zip,'w',zipfile.ZIP_DEFLATED,compresslevel=9) as z:
        for p in sorted(final_root.rglob('*')):
            if p.is_file(): z.write(p,pathlib.Path('WPF_AUDIO_FINAL_EVIDENCE')/p.relative_to(final_root))
    encrypt_final(final_zip)
    (OUT/'metadata.json').write_text(json.dumps({'schema':'wpf-audio-finalizer-envelope/v1','sourceRunId':SOURCE_RUN,'sourceHeadSha':SOURCE_SHA,'technicalGate':'PASS','plainBytes':final_zip.stat().st_size,'plainSha256':sha256(final_zip.read_bytes())},indent=2)+'\n')
    print('FINALIZER_GATE=PASS')

if __name__=='__main__': main()
