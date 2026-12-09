"""Optional real-input audit: set MCPE_TEST_INPUT to the unmodified executable."""
import itertools
import json
import mmap
import os
import shutil
import struct
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'core'))
import profile_patch as engine
from native_gate_probe_v2 import MachO
from island_checks import incoming_references

INPUT = os.environ.get('MCPE_TEST_INPUT')

@unittest.skipUnless(INPUT, 'MCPE_TEST_INPUT is not set')
class InputTests(unittest.TestCase):
    def test_known_combinations_and_corruption(self):
        source=Path(INPUT);profile=engine.identify(source)
        self.assertIsNotNone(profile)
        self.assertEqual(engine.digest(source),profile['base_sha256'])
        configs={m:engine.read_json(ROOT/'modules'/m/'profiles'/(profile['id']+'.json')) for m in profile['modules']}
        with tempfile.TemporaryDirectory() as directory:
            target=Path(directory)/'input';shutil.copy2(source,target)
            for bits in itertools.product((False,True),repeat=4):
                with target.open('r+b') as stream:
                    for index,module in enumerate(profile['modules']):
                        for item in configs[module]['changes']:
                            stream.seek(item['offset']);stream.write(bytes.fromhex(item['after' if bits[index] else 'before']))
                expected=[m for m,active in zip(profile['modules'],bits) if active]
                changes,active=engine.plan(target,'hardcore',profile)
                self.assertEqual(active,expected)
                self.assertEqual(bool(changes),'hardcore' not in active)
            with target.open('r+b') as stream:
                stream.seek(0x1000);original=stream.read(1);stream.seek(0x1000);stream.write(bytes([original[0]^1]))
            self.assertRaisesRegex(ValueError,'完整构建哈希',engine.plan,target,'audio',profile)
            with target.open('r+b') as stream:
                stream.seek(0x1000);stream.write(original)
                item=configs['audio']['changes'][0];stream.seek(item['offset']);stream.write(bytes.fromhex(item['before']))
            self.assertRaisesRegex(ValueError,'部分补丁',engine.plan,target,'audio',profile)

    def test_original_island_metadata_and_static_references(self):
        profile=engine.identify(INPUT);island=profile['island'];start,end=island['start'],island['end']
        with Path(INPUT).open('rb') as stream:
            commands=list(engine.commands(stream))
            with mmap.mmap(stream.fileno(),0,access=mmap.ACCESS_READ) as data:
                macho=MachO(data)
                self.assertEqual(macho.fo2va(start),start+0x100000000)
                word=struct.unpack_from('<I',data,island['skip_from'])[0]
                delta=word&0x3ffffff;delta=(delta^(1<<25))-(1<<25)
                self.assertEqual(word&0xfc000000,0x14000000)
                self.assertEqual(island['skip_from']+delta*4,island['skip_to'])
                self.assertGreaterEqual(island['skip_to'],end)
                for at in range(start,end,4):
                    word=struct.unpack_from('<I',data,at)[0]
                    delta=word&0x3ffffff;delta=(delta^(1<<25))-(1<<25)
                    self.assertEqual(word&0xfc000000,0x94000000)
                    self.assertEqual(at+delta*4,island['trap_target'])
                seen=False
                for cmd,raw in commands:
                    if cmd==0x2c:self.assertEqual(struct.unpack_from('<I',raw,16)[0],0)
                    if cmd not in (0x26,0x29):continue
                    off,size=struct.unpack_from('<II',raw,8)
                    self.assertLessEqual(off+size,len(data))
                    if cmd==0x29:
                        self.assertEqual(size%8,0)
                        for q in range(off,off+size,8):
                            at,length,_=struct.unpack_from('<IHH',data,q)
                            self.assertFalse(at<end and start<at+length)
                    else:
                        seen=True;va=0x100000000;q=off
                        while q<off+size:
                            value=0;shift=0
                            while True:
                                self.assertLess(q,off+size);self.assertLess(shift,64)
                                byte=data[q];q+=1;value|=(byte&127)<<shift;shift+=7
                                if byte<128:break
                            if value==0:break
                            va+=value
                            self.assertFalse(start+0x100000000<=va<end+0x100000000)
                self.assertTrue(seen)
                self.assertEqual(incoming_references(macho,start,end),[])

if __name__=='__main__':unittest.main()
