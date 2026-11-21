#!/usr/bin/env python3
"""Independent 26.70.24 iOS JSON UI player-waypoint module, Test6.
Only module-owned callback slots and code islands are changed. Other modules
are accepted via fixed-build structural anchors rather than whole-file hashes.
"""
import argparse,hashlib,json,mmap,shutil,struct,sys
from pathlib import Path
ROOT=Path(__file__).resolve().parent
sys.path.insert(0,str(ROOT.parents[1]/'core'))
from native_gate_probe_v2 import MachO
from island_checks import incoming_references
M=json.loads((ROOT/'module.json').read_text(encoding='utf-8'))
MASK36=(1<<36)-1

def branch(at,target):
 d=target-at
 if d%4 or not -(1<<27)<=d<(1<<27):raise ValueError('Branch out of range')
 return struct.pack('<I',0x94000000|((d//4)&0x3ffffff))

def sha(path,changes=()):
 h=hashlib.sha256();pos=0
 with Path(path).open('rb') as f:
  for chunk in iter(lambda:f.read(4*1024*1024),b''):
   out=bytearray(chunk)
   for c in changes:
    raw=bytes.fromhex(c['after']);at=c['offset'];a=max(pos,at);b=min(pos+len(out),at+len(raw))
    if a<b:out[a-pos:b-pos]=raw[a-at:b-at]
   h.update(out);pos+=len(out)
 return h.hexdigest()

def commands(mm):
 p=32
 for _ in range(struct.unpack_from('<I',mm,16)[0]):
  cmd,n=struct.unpack_from('<II',mm,p)
  if n<8 or p+n>len(mm):raise ValueError('Invalid load command')
  yield cmd,p,n;p+=n

def validate_build(m,mm):
 if len(mm)!=M['expected_size'] or m.subtype&255==2:raise ValueError('Requires the supplied 26.70.24 ARM64 build')
 for a in M['anchors']:
  raw=bytes.fromhex(a['hex']);at=a['offset']
  if mm[at:at+len(raw)]!=raw:raise ValueError('Native function signature changed at 0x%X'%at)
 for a in M['strings']:
  raw=a['text'].encode()+b'\0';at=a['offset']
  if mm[at:at+len(raw)]!=raw:raise ValueError('Native binding anchor changed')

def validate_island(m,mm):
 start=min(b['offset'] for b in M['blocks']);end=max(b['offset']+len(bytes.fromhex(b['hex'])) for b in M['blocks'])
 for p in range(start,end,4):
  if mm[p:p+4]!=branch(p,0xD4E8):raise ValueError('Waypoint code region is occupied by another patch')
 at=0x2820200-4;w=struct.unpack_from('<I',mm,at)[0];d=w&0x3ffffff;d=(d^(1<<25))-(1<<25)
 if w&0xfc000000!=0x14000000 or at+4*d<end:raise ValueError('Native branch does not skip code region')
 seen=False;base=next(s['va'] for s in m.segments if s['name']=='__TEXT')
 for cmd,p,n in commands(mm):
  if cmd==0x2c and struct.unpack_from('<I',mm,p+16)[0]:raise ValueError('Encrypted executable')
  if cmd not in (0x26,0x29):continue
  data,size=struct.unpack_from('<II',mm,p+8)
  if data+size>len(mm):raise ValueError('Native metadata out of bounds')
  if cmd==0x29:
   if size%8:raise ValueError('Invalid data-in-code table')
   for q in range(data,data+size,8):
    a,length,kind=struct.unpack_from('<IHH',mm,q)
    if a<end and start<a+length:raise ValueError('Embedded data overlaps waypoint region')
  else:
   seen=True;va=base;q=data
   while q<data+size:
    value=0;shift=0
    while True:
     if q>=data+size or shift>=64:raise ValueError('Invalid function-start table')
     b=mm[q];q+=1;value|=(b&127)<<shift;shift+=7
     if b<128:break
    if not value:break
    va+=value;a=m.va2fo(va)
    if a is not None and start<=a<end:raise ValueError('Native entry inside waypoint region')
 if not seen:raise ValueError('No native function-start metadata')
 print('Checking waypoint module references; please wait...',flush=True)
 refs=incoming_references(m,start,end)
 if refs:raise ValueError('Incoming static reference: '+repr(refs))

def plan(source):
 with Path(source).open('rb') as f,mmap.mmap(f.fileno(),0,access=mmap.ACCESS_READ) as mm:
  m=MachO(mm);validate_build(m,mm);changes=[]
  for h in M['pointer_hooks']:
   at=h['offset'];old=struct.unpack_from('<Q',mm,at)[0]
   if old&MASK36!=m.fo2va(h['original_target']):raise ValueError('Waypoint callback already patched or occupied at 0x%X'%at)
   new=(old&~MASK36)|m.fo2va(h['target'])
   changes.append(dict(name='waypoint_callback',offset=at,before=bytes(mm[at:at+8]).hex(),after=struct.pack('<Q',new).hex()))
  validate_island(m,mm)
  for b in M['blocks']:
   at=b['offset'];raw=bytes.fromhex(b['hex']);changes.append(dict(name=b['name'],offset=at,before=bytes(mm[at:at+len(raw)]).hex(),after=raw.hex()))
  changes.sort(key=lambda c:c['offset'])
  for a,b in zip(changes,changes[1:]):
   if a['offset']+len(bytes.fromhex(a['after']))>b['offset']:raise ValueError('Module regions overlap')
 return changes

def apply(source,output=None):
 source=Path(source).resolve();digest=sha(source);changes=plan(source)
 out=Path(output).resolve() if output else source.with_name(source.name+'_Waypoints_Module6')
 manifest=Path(str(out)+'_WAYPOINTS_UNDO.json')
 if out.exists() or manifest.exists():raise ValueError('Output/manifest exists')
 shutil.copyfile(source,out)
 try:
  with out.open('r+b') as f:
   for c in changes:
    raw=bytes.fromhex(c['before']);f.seek(c['offset'])
    if f.read(len(raw))!=raw:raise ValueError('Input changed during copy')
    f.seek(c['offset']);f.write(bytes.fromhex(c['after']))
  actual=sha(out)
  if sha(source,changes)!=actual or out.stat().st_size!=source.stat().st_size:raise ValueError('Unexpected changes outside module sites')
  record={'schema':'waypoints-module6-undo-v1','module_id':M['module_id'],'input_sha256':digest,'output_sha256':actual,'changes':changes,'ios_runtime_tested':False}
  manifest.write_text(json.dumps(record,indent=2),encoding='utf-8')
 except Exception:
  out.unlink(missing_ok=True);raise
 print('Created:',out,'\nModule undo:',manifest,'\nSHA256:',actual)

def restore(source,manifest,output=None):
 source=Path(source).resolve();r=json.loads(Path(manifest).read_text())
 if r.get('schema')!='waypoints-module6-undo-v1' or r.get('module_id')!=M['module_id']:raise ValueError('Wrong module undo manifest')
 allowed={h['offset']:8 for h in M['pointer_hooks']};allowed.update({b['offset']:len(bytes.fromhex(b['hex'])) for b in M['blocks']})
 changes=r['changes']
 if len(changes)!=len(allowed) or {c['offset']:len(bytes.fromhex(c['after'])) for c in changes}!=allowed:raise ValueError('Manifest does not describe exact owned regions')
 # Compare owned bytes, so later disjoint modules can remain installed.
 with source.open('rb') as f:
  for c in changes:
   f.seek(c['offset'])
   if f.read(len(bytes.fromhex(c['after'])))!=bytes.fromhex(c['after']):raise ValueError('Waypoint module bytes changed; refusing removal')
 out=Path(output).resolve() if output else source.with_name(source.name+'_Waypoints_Removed')
 if out.exists():raise ValueError('Output exists')
 undo=[dict(offset=c['offset'],after=c['before']) for c in changes]
 expected=sha(source,undo);shutil.copyfile(source,out)
 try:
  with out.open('r+b') as f:
   for c in undo:f.seek(c['offset']);f.write(bytes.fromhex(c['after']))
  if sha(out)!=expected:raise ValueError('Removal verification failed')
  if sha(source)==r['output_sha256'] and expected!=r['input_sha256']:raise ValueError('Original SHA256 not recovered')
 except Exception:
  out.unlink(missing_ok=True);raise
 print('Removed waypoint module:',out,'\nOther disjoint changes retained.')

def main():
 p=argparse.ArgumentParser();p.add_argument('input');p.add_argument('--restore');p.add_argument('--output');a=p.parse_args()
 try:
  if a.restore:restore(a.input,a.restore,a.output)
  else:apply(a.input,a.output)
  return 0
 except (OSError,ValueError,struct.error) as e:print('Stopped:',e,file=sys.stderr);return 3
if __name__=='__main__':sys.exit(main())
