#!/usr/bin/env python3
"""26.70.24 JSON UI flat preset selector, experimental Test2.
Stdlib only. Hash-pinned original/Hardcore/OnlineAudio variants and exact
Test1 overlays are accepted; unknown modifications are rejected.
"""
import argparse,hashlib,json,mmap,shutil,struct,sys
from pathlib import Path
ROOT=Path(__file__).resolve().parent
sys.path.insert(0,str(ROOT.parents[1]/'core'))
from native_gate_probe_v2 import MachO
from island_checks import incoming_references
META=json.loads((ROOT/'selector_patch.json').read_text(encoding='utf-8'))
ALLOWED={
 '5818a8af4a924831548adc097bbacd137b13c2d3fa47286a463b0244ce708353':'supplied 26.70.24',
 'bb36e4638902b2e04f6d45197801cf3b040508f70c31a0816fb97a3554f12d47':'26.70.24 + Hardcore v0.5',
 'bda902d4d54b053c305451d616b93485bf7ce6c8e945b12e58bf7768ead314cd':'26.70.24 + OnlineAudio Test2',
 '25886f56106d2cd00e7fe94c524c202d7337bb1f42492f234c53347cd47166cb':'26.70.24 + Hardcore v0.5 + OnlineAudio Test2'
}
MASK36=(1<<36)-1

def branch(at,target,link=True):
 d=target-at
 if d%4 or not -(1<<27)<=d<(1<<27):raise ValueError('Branch out of range')
 return struct.pack('<I',(0x94000000 if link else 0x14000000)|((d//4)&0x3ffffff))

def sha(path,patches=()):
 h=hashlib.sha256();pos=0
 with Path(path).open('rb') as f:
  for chunk in iter(lambda:f.read(4*1024*1024),b''):
   data=bytearray(chunk)
   for p in patches:
    blob=bytes.fromhex(p['after']);s=p['offset'];x=max(pos,s);y=min(pos+len(data),s+len(blob))
    if x<y:data[x-pos:y-pos]=blob[x-s:y-s]
   h.update(data);pos+=len(data)
 return h.hexdigest()

def commands(mm):
 p=32
 for _ in range(struct.unpack_from('<I',mm,16)[0]):
  c,n=struct.unpack_from('<II',mm,p)
  if n<8 or p+n>len(mm):raise ValueError('Invalid load command')
  yield c,p,n;p+=n

def validate_region(m,mm):
 start=min(b['offset'] for b in META['blocks']);end=max(b['offset']+len(bytes.fromhex(b['hex'])) for b in META['blocks'])
 run=0x2820200
 for p in range(start,end,4):
  if mm[p:p+4]!=branch(p,0xD4E8):raise ValueError('Selector code island changed')
 w=struct.unpack_from('<I',mm,run-4)[0];delta=w&0x3ffffff;delta=(delta^(1<<25))-(1<<25)
 if w&0xfc000000!=0x14000000 or run-4+delta*4<end:raise ValueError('Island is not skipped')
 seen=False;base=next(s['va'] for s in m.segments if s['name']=='__TEXT')
 for c,p,n in commands(mm):
  if c==0x2c and struct.unpack_from('<I',mm,p+16)[0]:raise ValueError('Encrypted executable')
  if c not in (0x26,0x29):continue
  data,size=struct.unpack_from('<II',mm,p+8)
  if data+size>len(mm):raise ValueError('Metadata out of bounds')
  if c==0x29:
   if size%8:raise ValueError('Invalid data-in-code table')
   for q in range(data,data+size,8):
    at,length,kind=struct.unpack_from('<IHH',mm,q)
    if at<end and start<at+length:raise ValueError('Island overlaps embedded data')
  else:
   seen=True;va=base;q=data
   while q<data+size:
    val=0;shift=0
    while True:
     if q>=data+size or shift>=64:raise ValueError('Invalid function-start table')
     b=mm[q];q+=1;val|=(b&127)<<shift;shift+=7
     if b<128:break
    if not val:break
    va+=val;at=m.va2fo(va)
    if at is not None and start<=at<end:raise ValueError('Native function entry in island')
 if not seen:raise ValueError('No native function-start table')
 print('Checking selector island references; please wait...',flush=True)
 refs=incoming_references(m,start,end)
 if refs:raise ValueError('Incoming static reference: '+repr(refs))

def legacy_changes(mm):
 """Recognize all nine exact Test1 stubs, then validate normalized full hash."""
 spec=META['legacy_test1'];hook=spec['hook'];at=spec['cave']
 if mm[hook:hook+4]!=branch(hook,at,False):raise ValueError('Unknown input SHA256')
 current=bytes(mm[at:at+spec['length']])
 if current.hex() not in spec['stub_hexes']:raise ValueError('Unknown Test1 code')
 return [dict(name='remove_Test1_wrong_type_hook',offset=hook,before=bytes(mm[hook:hook+4]).hex(),after=branch(hook,spec['original_target'],False).hex()),
         dict(name='remove_Test1_stub',offset=at,before=current.hex(),after=b''.join(branch(p,0xD4E8) for p in range(at,at+len(current),4)).hex())]

def plan(source):
 digest=sha(source)
 with Path(source).open('rb') as f,mmap.mmap(f.fileno(),0,access=mmap.ACCESS_READ) as mm:
  m=MachO(mm);patches=[];base_digest=digest
  if digest not in ALLOWED:
   patches=legacy_changes(mm);base_digest=sha(source,patches)
   if base_digest not in ALLOWED:raise ValueError('Input has changes beyond known Test1')
   print('Exact Test1 overlay detected; replacing it with selector Test2.')
  validate_region(m,mm)
  for h in META['call_hooks']:
   at=h['offset'];old=branch(at,h['original_target'])
   if mm[at:at+4]!=old:raise ValueError('Registration insert call changed')
   patches.append(dict(name='extend_native_map',offset=at,before=old.hex(),after=branch(at,h['target']).hex()))
  for h in META['pointer_hooks']:
   at=h['offset'];old=struct.unpack_from('<Q',mm,at)[0]
   if old&MASK36!=m.fo2va(h['original_target']):raise ValueError('Native callback pointer changed')
   new=(old&~MASK36)|m.fo2va(h['target'])
   patches.append(dict(name='selector_callback',offset=at,before=bytes(mm[at:at+8]).hex(),after=struct.pack('<Q',new).hex()))
  for b in META['blocks']:
   at=b['offset'];blob=bytes.fromhex(b['hex'])
   patches.append(dict(name=b['name'],offset=at,before=bytes(mm[at:at+len(blob)]).hex(),after=blob.hex()))
  patches.sort(key=lambda p:p['offset'])
  for a,b in zip(patches,patches[1:]):
   if a['offset']+len(bytes.fromhex(a['after']))>b['offset']:raise ValueError('Overlapping patches')
 return digest,ALLOWED[base_digest],patches

def apply(source,output=None):
 source=Path(source).resolve();digest,profile,patches=plan(source)
 out=Path(output).resolve() if output else source.with_name(source.name+'_FlatSelector_Test2')
 undo=Path(str(out)+'_UNDO.json')
 if out.exists() or undo.exists():raise ValueError('Output/UNDO exists')
 shutil.copyfile(source,out)
 try:
  with out.open('r+b') as f:
   for p in patches:
    old=bytes.fromhex(p['before']);f.seek(p['offset'])
    if f.read(len(old))!=old:raise ValueError('Input changed during copy')
    f.seek(p['offset']);f.write(bytes.fromhex(p['after']))
  expected=sha(source,patches);actual=sha(out)
  if expected!=actual or out.stat().st_size!=source.stat().st_size:raise ValueError('Unexpected file difference')
  r={'schema':'flat-selector-test2-undo-v1','input_sha256':digest,'base_profile':profile,'output_sha256':actual,'changes':patches,'ios_runtime_tested':False}
  undo.write_text(json.dumps(r,ensure_ascii=False,indent=2),encoding='utf-8')
 except Exception:
  out.unlink(missing_ok=True);raise
 print('Created:',out,'\nUNDO:',undo,'\nSHA256:',actual)

def restore(source,undo,output=None):
 source=Path(source).resolve();r=json.loads(Path(undo).read_text())
 if r.get('schema')!='flat-selector-test2-undo-v1' or sha(source)!=r['output_sha256']:raise ValueError('UNDO/SHA256 mismatch')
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
 p=argparse.ArgumentParser();p.add_argument('input');p.add_argument('--restore');p.add_argument('--output');a=p.parse_args()
 try:
  if a.restore:restore(a.input,a.restore,a.output)
  else:apply(a.input,a.output)
  return 0
 except (OSError,ValueError,struct.error) as e:print('Stopped:',e,file=sys.stderr);return 3
if __name__=='__main__':sys.exit(main())
