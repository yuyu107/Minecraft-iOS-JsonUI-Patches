#!/usr/bin/env python3
"""26.70.24 iOS ARM64 JSON UI option registration, experimental Test2.
Standard library only; accepts two explicitly validated input builds.
"""
import argparse,hashlib,json,mmap,shutil,struct,sys
from pathlib import Path
ROOT=Path(__file__).resolve().parent
sys.path.insert(0,str(ROOT.parents[1]/'core'))
from native_gate_probe_v2 import MachO
from island_checks import incoming_references

ALLOWED={
    '5818a8af4a924831548adc097bbacd137b13c2d3fa47286a463b0244ce708353': '26.70.24 user-supplied input',
    'bb36e4638902b2e04f6d45197801cf3b040508f70c31a0816fb97a3554f12d47':'26.70.24 Hardcore v0.5 output'
}
META=json.loads((ROOT/'registration_stub.json').read_text())
STUB=bytes.fromhex(META['stub_hex'])
HOOK=META['hook_offset'];CAVE=META['base_offset'];HELPER=META['helper_offset']

def sha(path):
    h=hashlib.sha256()
    with Path(path).open('rb') as f:
        for b in iter(lambda:f.read(4*1024*1024),b''):h.update(b)
    return h.hexdigest()

def bl(at,dest):
    d=dest-at
    if d%4 or not -(1<<27)<=d<(1<<27):raise ValueError('BL out of range')
    return struct.pack('<I',0x94000000|((d//4)&0x3ffffff))

def commands(mm):
    p=32
    for _ in range(struct.unpack_from('<I',mm,16)[0]):
        cmd,n=struct.unpack_from('<II',mm,p)
        if n<8 or p+n>len(mm):raise ValueError('Invalid load command')
        yield cmd,p,n
        p+=n

def validate_island(m,mm):
    base=next(s['va'] for s in m.segments if s['name']=='__TEXT')
    boundaries=False
    for cmd,p,n in commands(mm):
        if cmd==0x2c and struct.unpack_from('<I',mm,p+16)[0]:
            raise ValueError('Encrypted executable is not supported')
        if cmd not in (0x26,0x29):continue
        data,size=struct.unpack_from('<II',mm,p+8)
        if data+size>len(mm):raise ValueError('Metadata exceeds file bounds')
        if cmd==0x29:
            if size%8:raise ValueError('Invalid data-in-code table')
            for q in range(data,data+size,8):
                at,length,kind=struct.unpack_from('<IHH',mm,q)
                if at<CAVE+len(STUB) and CAVE<at+length:
                    raise ValueError('Island overlaps embedded data')
        else:
            boundaries=True;va=base;q=data
            while q<data+size:
                value=0;shift=0
                while True:
                    if q>=data+size or shift>=64:raise ValueError('Invalid function-starts table')
                    b=mm[q];q+=1;value|=(b&127)<<shift;shift+=7
                    if b<128:break
                if value==0:break
                va+=value;at=m.va2fo(va)
                if at is not None and CAVE<=at<CAVE+len(STUB):
                    raise ValueError('Island contains a native function entry')
    if not boundaries:raise ValueError('No function-starts table')
    # This subrange lies well after the Hardcore stubs, in the same skipped
    # same-target BL run. Input hashes pin the enclosing branch layout.
    run=0x2820200
    # First 340 bytes may contain the separately verified Hardcore v0.5 stub.
    # The hash allowlist pins that variant; this patch uses the untouched tail.
    for p in range(run+0x160,CAVE+len(STUB),4):
        if mm[p:p+4]!=bl(p,0xD4E8):raise ValueError('Expected skipped BL island has changed')
    b=struct.unpack_from('<I',mm,run-4)[0]
    delta=b&0x3ffffff;delta=(delta^(1<<25))-(1<<25)
    if b&0xfc000000!=0x14000000 or run-4+delta*4<CAVE+len(STUB):
        raise ValueError('Native branch does not skip the island')
    print('Checking static island references; please wait...',flush=True)
    refs=incoming_references(m,CAVE,CAVE+len(STUB))
    if refs:raise ValueError('Island has incoming static references: '+repr(refs))

def apply(source,output=None):
    source=Path(source).resolve();digest=sha(source)
    if digest not in ALLOWED:raise ValueError('Unsupported SHA256. Test2 only accepts the supplied 26.70.24 executable or its Hardcore v0.5 output. SHA256='+digest)
    out=Path(output).resolve() if output else source.with_name(source.name+'_OnlineAudio_Test2')
    manifest=Path(str(out)+'_UNDO.json')
    if out.exists() or manifest.exists():raise ValueError('Output/UNDO file already exists')
    with source.open('rb') as f,mmap.mmap(f.fileno(),0,access=mmap.ACCESS_READ) as mm:
        m=MachO(mm)
        if mm[HOOK:HOOK+4]!=bl(HOOK,HELPER):raise ValueError('Original registration call changed')
        validate_island(m,mm)
        changes=[{'offset':HOOK,'before':bytes(mm[HOOK:HOOK+4]).hex(),'after':bl(HOOK,CAVE).hex()},
                 {'offset':CAVE,'before':bytes(mm[CAVE:CAVE+len(STUB)]).hex(),'after':STUB.hex()}]
    shutil.copyfile(source,out)
    try:
        with out.open('r+b') as f:
            for p in changes:
                f.seek(p['offset'])
                if f.read(len(bytes.fromhex(p['before'])))!=bytes.fromhex(p['before']):raise ValueError('Input changed during copy')
                f.seek(p['offset']);f.write(bytes.fromhex(p['after']))
        verify_diff(source,out,changes)
        record={'schema':'online-audio-test2-undo-v1','input_sha256':digest,'input_profile':ALLOWED[digest],
                'output_sha256':sha(out),'changes':changes,'ios_runtime_tested':False,
                'option_id':'0x173','binding':'#online_audio_enabled','toggle':'online_audio_enabled'}
        manifest.write_text(json.dumps(record,indent=2),encoding='utf-8')
    except Exception:
        out.unlink(missing_ok=True);raise
    print('Created:',out,'\nUNDO:',manifest,'\nSHA256:',record['output_sha256'])

def verify_diff(source,out,changes):
    with source.open('rb') as a,out.open('rb') as b:
        pos=0
        while True:
            old=a.read(4*1024*1024);new=b.read(4*1024*1024)
            if not old and not new:break
            expected=bytearray(old)
            for p in changes:
                raw=bytes.fromhex(p['after']);off=p['offset']
                x=max(pos,off);y=min(pos+len(old),off+len(raw))
                if x<y:expected[x-pos:y-pos]=raw[x-off:y-off]
            if expected!=new:raise ValueError('Unexpected modification outside patch sites')
            pos+=len(old)

def restore(source,undo,output=None):
    source=Path(source).resolve();r=json.loads(Path(undo).read_text())
    if r.get('schema')!='online-audio-test2-undo-v1' or sha(source)!=r['output_sha256']:
        raise ValueError('UNDO/patch SHA256 mismatch')
    out=Path(output).resolve() if output else source.with_name(source.name+'_Restored')
    if out.exists():raise ValueError('Output exists')
    shutil.copyfile(source,out)
    try:
        with out.open('r+b') as f:
            for p in r['changes']:
                f.seek(p['offset'])
                if f.read(len(bytes.fromhex(p['after'])))!=bytes.fromhex(p['after']):raise ValueError('Patch bytes mismatch')
                f.seek(p['offset']);f.write(bytes.fromhex(p['before']))
        if sha(out)!=r['input_sha256']:raise ValueError('Restored SHA256 mismatch')
    except Exception:
        out.unlink(missing_ok=True);raise
    print('Restored:',out)

def main():
    p=argparse.ArgumentParser();p.add_argument('input');p.add_argument('--restore',metavar='UNDO.json');p.add_argument('--output');a=p.parse_args()
    try:
        if a.restore:restore(a.input,a.restore,a.output)
        else:apply(a.input,a.output)
        return 0
    except (OSError,ValueError,struct.error) as e:
        print('Stopped:',e,file=sys.stderr);return 3

if __name__=='__main__':sys.exit(main())
