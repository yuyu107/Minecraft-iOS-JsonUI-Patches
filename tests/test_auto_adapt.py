import hashlib
import json
import struct
import sys
import unittest
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'core'))
from relocation import Image,normalized,relocate
from native_gate_probe_v2 import decode_adrp,decode_add
from auto_adapt import locate,Refused,island

BASE=0x100000000
def branch(site,dest,link=True):
    delta=dest-site
    return (0x94000000 if link else 0x14000000)|((delta//4)&0x3ffffff)

def fixture(shift=0,alter_callee=False):
    data=bytearray(0x5000);a=0x1000+shift;b=0x1200+shift
    def segment(name,va,offset,size,section=None):
        n=1 if section else 0;length=72+80*n
        raw=struct.pack('<II16sQQQQiiII',0x19,length,name.encode().ljust(16,b'\0'),va,size,offset,size,7,5 if name=='__TEXT' else 3,n,0)
        if section:raw+=struct.pack('<16s16sQQIIIIIIII',b'__text'.ljust(16,b'\0'),b'__TEXT'.ljust(16,b'\0'),BASE+0x1000,0x1000,0x1000,2,0,0,0x80000400,0,0,0)
        return raw
    starts=[a,a+64,b,b+32,0x1f00]
    encoded=bytearray();prior=0
    for value in starts:
        delta=value-prior;prior=value
        while delta>=128:encoded.append((delta&127)|128);delta>>=7
        encoded.append(delta)
    encoded.append(0);data[0x4000:0x4000+len(encoded)]=encoded
    commands=[segment('__TEXT',BASE,0,0x3000,True),segment('__DATA',BASE+0x3000,0x3000,0x1000),
              struct.pack('<IIII',0x26,16,0x4000,len(encoded)),struct.pack('<II16s',0x1b,24,b'unknown-build-01')]
    header=struct.pack('<8I',0xfeedfacf,0x100000c,0,2,len(commands),sum(map(len,commands)),0,0)
    data[:32]=header;cursor=32
    for command in commands:data[cursor:cursor+len(command)]=command;cursor+=len(command)
    words=[0x52800020,0xf9400408,0xb947f908,0x7100011f,0xd503201f,0xd503201f,branch(BASE+a+24,BASE+b),0xd65f03c0]+[0xd503201f]*8
    data[a:a+64]=struct.pack('<16I',*words)
    words=[0xf9400408,0x394e5500 if not alter_callee else 0x394e5900,0xd65f03c0]+[0xd503201f]*5
    data[b:b+32]=struct.pack('<8I',*words)
    data[0x14fc:0x1500]=struct.pack('<I',branch(BASE+0x14fc,BASE+0x1600,False))
    for at in range(0x1500,0x1600,4):data[at:at+4]=struct.pack('<I',branch(BASE+at,BASE+b))
    return data,a,b


class AutoTests(unittest.TestCase):
    def test_complete_function_and_callee_relocation(self):
        old,a,b=fixture();reference=Image(old);new,at,dest=fixture(0x80);image=Image(new);image.starts_set=set(image.starts)
        size,sha=reference.signature(a)
        spec={'size':size,'sha256':sha,'anchor_offset':0,'anchor_hex':bytes(old[a:a+16]).hex(),
              'dependencies':[{'sites':[24],'target':reference.dependency(BASE+b)}]}
        self.assertEqual(locate(image,{'fn':spec}),{'fn':at})
        damaged,_,_=fixture(0x80,True);bad=Image(damaged);bad.starts_set=set(bad.starts)
        self.assertRaisesRegex(Refused,'调用关系变化',locate,bad,{'fn':spec})
        mutated=bytearray(new);struct.pack_into('<I',mutated,at+8,0xb9480108)
        bad=Image(mutated);bad.starts_set=set(bad.starts)
        self.assertRaisesRegex(Refused,'完整函数结构',locate,bad,{'fn':spec})

    def test_pc_relative_rewrite_and_internal_branches(self):
        oldva=BASE+0x1000;newva=BASE+0x2000
        raw=struct.pack('<4I',0xd503201f,branch(oldva+4,BASE+0x8000),branch(oldva+8,oldva+12,False),0xd65f03c0)
        result=relocate(raw,oldva,newva,lambda va:va+0x3000)
        self.assertEqual(struct.unpack_from('<I',result,4)[0],branch(newva+4,BASE+0xb000))
        self.assertEqual(result[8:],raw[8:])
        self.assertEqual(normalized(raw,oldva),normalized(result,newva))
        damaged=bytearray(raw);struct.pack_into('<I',damaged,8,branch(oldva+8,oldva,False))
        self.assertNotEqual(normalized(raw,oldva),normalized(damaged,oldva))
        self.assertRaises(ValueError,relocate,raw,oldva,newva,lambda va:1<<50)

    def test_island_requires_skip_and_no_incoming_reference(self):
        raw,_,_=fixture();image=Image(raw)
        self.assertEqual(island(image,128,[0x1500]),(0x1500,0x1600))
        # A direct reference from another instruction invalidates the candidate.
        struct.pack_into('<I',raw,0x1800,branch(BASE+0x1800,BASE+0x1520,False))
        self.assertRaises(Refused,island,Image(raw),128,[0x1500])

    def test_global_page_and_low_offset_relocation(self):
        old=BASE+0x1000;new=BASE+0x3000;destination=BASE+0x8abc
        delta=((destination&~4095)-(old&~4095))//4096;imm=delta&0x1fffff
        adrp=0x90000001|((imm&3)<<29)|((imm>>2)<<5)
        add=0x91000021|((destination&4095)<<10)
        raw=struct.pack('<3I',adrp,add,0xd65f03c0)
        moved=relocate(raw,old,new,lambda va:BASE+0x1b123)
        page,reg=decode_adrp(struct.unpack_from('<I',moved)[0],new)
        addition=decode_add(struct.unpack_from('<I',moved,4)[0])
        self.assertEqual(page+addition[2],BASE+0x1b123)
        self.assertEqual(reg,addition[1])
        self.assertEqual(normalized(raw,old),normalized(moved,new))

    def test_recipes_cover_modules_and_use_full_function_hashes(self):
        for module in ('hardcore','audio','worldtypes','waypoints'):
            recipe=json.loads((ROOT/'modules'/module/'auto_recipe.json').read_text())
            self.assertEqual(recipe['module'],module)
            self.assertTrue(recipe['blocks']);self.assertTrue(recipe['hooks'])
            for node in recipe['nodes'].values():
                self.assertEqual(len(node['sha256']),64)
                self.assertGreaterEqual(node['size'],4)
                self.assertTrue(len(bytes.fromhex(node['anchor_hex']))>=12 or node.get('binding'))

if __name__=='__main__':unittest.main()
