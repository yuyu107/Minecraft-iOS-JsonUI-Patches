"""Optional ARM64 execution checks: pip install unicorn (development only).

Native service calls are intercepted; these checks cannot replace iOS testing.
"""
import json
import os
import struct
import unittest
from pathlib import Path

try:
    from unicorn import Uc, UC_ARCH_ARM64, UC_MODE_ARM, UC_HOOK_CODE
    from unicorn.arm64_const import UC_ARM64_REG_X0, UC_ARM64_REG_X1, UC_ARM64_REG_X2, UC_ARM64_REG_X8, UC_ARM64_REG_X19, UC_ARM64_REG_X30, UC_ARM64_REG_PC, UC_ARM64_REG_SP
    AVAILABLE = True
except ImportError:
    AVAILABLE = False

ROOT = Path(__file__).resolve().parents[1]
PROFILE = json.loads((ROOT/'profiles/d384ca96.json').read_text())
CONFIGS = {m:json.loads((ROOT/'modules'/m/'profiles/d384ca96.json').read_text()) for m in PROFILE['modules']}

@unittest.skipUnless(AVAILABLE, 'optional unicorn dependency is not installed')
class ExecutionTests(unittest.TestCase):
    def machine(self, slide=0):
        self.uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
        self.base = 0x100000000+slide
        self.mapped = set()
        for config in CONFIGS.values():
            for item in config['changes']:
                if item['offset'] < 0x10000000:
                    self.put(self.base+item['offset'], bytes.fromhex(item['after']))
        for anchor in PROFILE['anchors']:
            self.put(self.base+anchor['offset'], bytes.fromhex(anchor['hex']))
        self.put(0x200000, bytes(0x8000))
        self.put(0x300000, bytes(0x10000))
        self.put(0x400000, bytes(0x10000))
        self.put(0x500000, bytes(0x10000))
        self.uc.reg_write(UC_ARM64_REG_SP, 0x208000)
        self.put(0x100000, bytes.fromhex('c0035fd6'))
        self.handlers = {}
        def hook(uc, pc, size, data):
            if pc == 0x100000:
                uc.emu_stop()
            elif pc in self.handlers:
                self.handlers[pc]()
                uc.reg_write(UC_ARM64_REG_PC, uc.reg_read(UC_ARM64_REG_X30))
        self.uc.hook_add(UC_HOOK_CODE, hook)
        self.callee_saved = {}
        for i in range(UC_ARM64_REG_X19, UC_ARM64_REG_X19+10):
            self.callee_saved[i] = i*0x1000
            self.uc.reg_write(i, i*0x1000)

    def put(self, at, raw):
        for page in range(at&~4095, (at+len(raw)+4095)&~4095, 4096):
            if page not in self.mapped:
                self.uc.mem_map(page,4096)
                self.mapped.add(page)
        self.uc.mem_write(at, raw)

    def u64(self, at, value): self.put(at, struct.pack('<Q',value))
    def u32(self, at, value): self.put(at, struct.pack('<I',value))
    def reg(self, n): return self.uc.reg_read(UC_ARM64_REG_X0+n)
    def read32(self, at): return struct.unpack('<I',self.uc.mem_read(at,4))[0]
    def service(self, at, handler):
        self.put(self.base+at, bytes.fromhex('c0035fd6'))
        self.handlers[self.base+at] = handler

    def call(self, at, x0=0x300000, x1=0x500000):
        self.uc.reg_write(UC_ARM64_REG_X0,x0)
        self.uc.reg_write(UC_ARM64_REG_X1,x1)
        self.uc.reg_write(UC_ARM64_REG_X30,0x100000)
        self.uc.emu_start(self.base+at,0,count=10000)
        self.assertEqual(self.uc.reg_read(UC_ARM64_REG_PC),0x100000)
        self.assertEqual(self.uc.reg_read(UC_ARM64_REG_SP),0x208000)
        for register,value in self.callee_saved.items(): self.assertEqual(self.uc.reg_read(register),value)
        return self.reg(0)

    def context(self, pointer=True, mode=1):
        self.u64(0x300008,0x310000)
        self.u64(0x310b28,0x400000 if pointer else 0)
        self.u32(0x3107f8,mode)
        data = 0x400000 if pointer else 0x310b30
        self.put(data, bytes(0x2000))
        return data

    def block(self, module, name):
        return CONFIGS[module]['assembly'][name]['offset']

    def test_hardcore_executes_real_ore_callback(self):
        for slide in (0,0x1234000):
            for pointer in (True,False):
                for enabled in (0,1):
                    with self.subTest(slide=slide,pointer=pointer,enabled=enabled):
                        self.machine(slide); data=self.context(pointer)
                        self.u64(data+0x588,0x500100)
                        self.put(data+0x470,b'\x01\x01')
                        self.put(data+0x4d9,b'\x01');self.put(data+0x4db,b'\x01')
                        self.put(0x500000,bytes([enabled]))
                        events=[]
                        self.service(0x37f4cac,lambda:events.append(('observer',bytes(self.uc.mem_read(self.reg(1),1))[0])))
                        def notify():
                            events.append(('change',self.reg(1)))
                            self.assertEqual(self.reg(0),data)
                            self.uc.reg_write(UC_ARM64_REG_X1,0)
                        self.service(0x7c10c34,notify)
                        self.call(0x48b2960)
                        self.assertEqual(bytes(self.uc.mem_read(data+0x395,1)),bytes([enabled]))
                        self.assertEqual(bytes(self.uc.mem_read(data+0x470,2)),b'\0\0' if enabled else b'\1\1')
                        self.assertEqual(bytes(self.uc.mem_read(data+0x4d9,1)),b'\1')
                        self.assertEqual(bytes(self.uc.mem_read(data+0x4db,1)),b'\1')
                        self.assertEqual(events,[('observer',enabled),('change',4)]+([('change',11),('change',11)] if enabled else []))
                        self.assertEqual(self.call(0x48b2860),enabled)

    def test_hardcore_disabled_and_setter_ignored_in_game(self):
        for slide in (0,0x1234000):
            for pointer in (True,False):
                for mode in (0,1,3):
                    for value in (0,1):
                        with self.subTest(slide=slide,pointer=pointer,mode=mode,value=value):
                            self.machine(slide);data=self.context(pointer,mode)
                            self.assertEqual(self.call(0x48b2774),int(mode!=0))
                            if mode!=0:continue
                            self.put(data+0x395,bytes([1-value]))
                            self.put(data+0x470,b'\1\1')
                            self.put(0x500000,bytes([value]))
                            before=bytes(self.uc.mem_read(data,0x2000))
                            events=[]
                            self.service(0x422fac0,lambda:events.append('ore_setter'))
                            self.call(0x48b2960)
                            self.assertEqual(events,[])
                            self.assertEqual(bytes(self.uc.mem_read(data,0x2000)),before)
                            self.assertEqual(self.call(0x48b2860),1-value)

    def test_audio_preserves_original_and_registers_option(self):
        for slide in (0,0x1234000):
            self.machine(slide);events=[]
            def register():
                events.append((self.reg(0),self.reg(1),self.reg(2)))
            self.service(0x49d6528,register)
            self.uc.reg_write(UC_ARM64_REG_X2,0x500100)
            self.call(self.block('audio','register_online_audio'),0x300000,0x177)
            self.assertEqual(events[0],(0x300000,0x177,0x500100))
            self.assertEqual(events[1][:2],(0x300000,0x173))
            self.assertEqual(bytes(self.uc.mem_read(events[1][2],24)),b'online_audio_enabled'+b'\0'*3+bytes([20]))

    def test_world_preset_setter_and_getter_round_trip(self):
        for pointer in (True,False):
            for selected in range(12):
                self.machine(0x1234000);data=self.context(pointer);events=[]
                self.u32(data+0x578,2);self.put(data+0x57c,b'\1')
                self.u32(0x500000,selected)
                def native_set():
                    value=self.read32(self.reg(1));events.append(('type',value));self.u32(data+0x578,value)
                def native_get(): self.uc.reg_write(UC_ARM64_REG_X0,self.read32(data+0x578))
                def preset():
                    self.assertEqual(self.reg(0),data);events.append(('preset',self.reg(1)));self.u32(0x500240,self.reg(1))
                self.service(0x48b208c,native_set);self.service(0x48b1e88,native_get)
                self.service(0x47d8730,lambda:self.uc.reg_write(UC_ARM64_REG_X0,0))
                self.service(0x7c10c30,preset)
                self.call(self.block('worldtypes','selector_setter'))
                self.assertEqual(events,[] if selected<3 else [('preset',selected-3)])
                self.u32(0x500258,0)
                def lookup():
                    self.assertIn(self.reg(0),(data+0x538,data+0x510))
                    self.assertEqual(self.reg(1),self.base+0x139e2830)
                    self.uc.reg_write(UC_ARM64_REG_X0,0x500200)
                self.service(0x23ecf5c,lookup)
                self.assertEqual(self.call(self.block('worldtypes','selector_getter')),selected if selected>=3 else 3)

    def test_preset_setter_does_not_change_world_type(self):
        for world_type in (0,1,2):
            for selected in (0,2,3,11,12,0xffffffff):
                self.machine();data=self.context(True);events=[]
                self.u32(data+0x578,world_type);self.u32(0x500000,selected)
                self.service(0x48b1e88,lambda:self.uc.reg_write(UC_ARM64_REG_X0,world_type))
                self.service(0x48b208c,lambda:events.append('unexpected-world-write'))
                self.service(0x47d8730,lambda:self.uc.reg_write(UC_ARM64_REG_X0,0))
                self.service(0x7c10c30,lambda:events.append(self.reg(1)))
                self.call(self.block('worldtypes','selector_setter'))
                self.assertEqual(events,[selected-3] if world_type==2 and 3<=selected<=11 else [])
                self.assertEqual(self.read32(data+0x578),world_type)

    def test_hidden_preset_selector_has_a_valid_default(self):
        for world_type in (0,1):
            self.machine();self.context(True)
            self.service(0x48b1e88,lambda:self.uc.reg_write(UC_ARM64_REG_X0,world_type))
            self.assertEqual(self.call(self.block('worldtypes','selector_getter')),3)

    def test_separate_preset_maps(self):
        for name,helper in [('radio_map_extension',0x3c0b5b4),('label_map_extension',0x364e570)]:
            self.machine(0x1234000);events=[]
            def insert():
                self.assertEqual(self.reg(0),0x300000)
                self.assertEqual(self.reg(1),self.reg(2))
                raw=bytes(self.uc.mem_read(self.reg(1),32))
                value=struct.unpack_from('<I',raw,24 if name.startswith('radio') else 0)[0]
                events.append(value)
                for reg in (UC_ARM64_REG_X0,UC_ARM64_REG_X1,UC_ARM64_REG_X2):self.uc.reg_write(reg,0)
            self.service(helper,insert)
            self.uc.reg_write(UC_ARM64_REG_X2,0x500100)
            self.call(self.block('worldtypes',name))
            self.assertEqual(events,list(range(3,12)))

    def test_world_and_preset_callbacks_have_separate_state(self):
        for tagged in (False,True):
            for selected in (0,1,2,3,11):
                self.machine(0x1234000);self.context(True);events=[]
                self.u64(0x300008,0x310000|int(tagged));self.u32(0x500000,selected)
                def original_get():
                    self.assertEqual(struct.unpack('<Q',self.uc.mem_read(self.reg(0)+8,8))[0],0x310000)
                    self.uc.reg_write(UC_ARM64_REG_X0,2)
                def preset_get():
                    self.assertEqual(struct.unpack('<Q',self.uc.mem_read(self.reg(0)+8,8))[0],0x310000)
                    self.uc.reg_write(UC_ARM64_REG_X0,7)
                self.service(0x48b1e88,original_get)
                self.service(self.block('worldtypes','selector_getter'),preset_get)
                self.assertEqual(self.call(self.block('worldtypes','getter_dispatch')),7 if tagged else 2)
                def save(name):
                    def inner():
                        self.assertEqual(struct.unpack('<Q',self.uc.mem_read(self.reg(0)+8,8))[0],0x310000)
                        self.assertEqual(self.read32(self.reg(1)),selected);events.append(name)
                    return inner
                self.service(0x48b208c,save('world'))
                self.service(self.block('worldtypes','selector_setter'),save('preset'))
                self.call(self.block('worldtypes','setter_dispatch'))
                self.assertEqual(events,['preset' if tagged else 'world'])

    def test_registers_independent_selector_and_inline_callbacks(self):
        for slide in (0,0x1234000):
            self.machine(slide);registered=[];insertions=[];destroyed=[]
            for address,text in [(0x500100,'world_type_dropdown'),(0x500140,'#world_type_label'),(0x500180,'#world_type_enabled')]:
                self.put(address,text.encode().ljust(23,b'\0')+bytes([len(text)]))
            for address in (0x500200,0x500240,0x500280):
                self.put(address,struct.pack('<4Q',0x600000,0x310000,0,address))
            self.u64(0x208000,0x500280)
            for n,value in [(2,0x500140),(3,0x500400),(4,0x500440),(5,0x500180),(6,0x500200),(7,0x500240)]:
                self.uc.reg_write(UC_ARM64_REG_X0+n,value)
            def registration():
                name_ptr=self.reg(1);length=bytes(self.uc.mem_read(name_ptr+23,1))[0]
                name=bytes(self.uc.mem_read(name_ptr,length)).decode()
                stack=self.uc.reg_read(UC_ARM64_REG_SP)
                setter=struct.unpack('<Q',self.uc.mem_read(stack,8))[0]
                getter=self.reg(7)
                enabled=struct.unpack('<Q',self.uc.mem_read(self.reg(6)+8,8))[0]
                get_model=struct.unpack('<Q',self.uc.mem_read(getter+8,8))[0]
                set_model=struct.unpack('<Q',self.uc.mem_read(setter+8,8))[0]
                self.assertEqual(enabled,0x310000)
                self.assertEqual(struct.unpack('<Q',self.uc.mem_read(getter+24,8))[0],getter)
                self.assertEqual(struct.unpack('<Q',self.uc.mem_read(setter+24,8))[0],setter)
                registered.append((name,get_model,set_model))
            self.service(0x4b727ec,registration)
            self.service(0x3c0b5b4,lambda:insertions.append('radio'))
            self.service(0x364e570,lambda:insertions.append('label'))
            self.service(0x361c024,lambda:destroyed.append('label'))
            self.service(0x12940,lambda:destroyed.append('radio'))
            self.call(self.block('worldtypes','register_flat_presets'),0x310000,0x500100)
            self.assertEqual(registered,[('world_type_dropdown',0x310000,0x310000),('flat_presets',0x310001,0x310001)])
            self.assertEqual(insertions,['radio']*9+['label']*9)
            self.assertEqual(destroyed,['label','radio'])

    @unittest.skipUnless(os.environ.get('MCPE_TEST_INPUT'),'MCPE_TEST_INPUT is not set')
    def test_real_inline_callback_copy_preserves_selector_identity(self):
        with open(os.environ['MCPE_TEST_INPUT'],'rb') as source:
            for table in (0x133073c8,0x13307410):
                source.seek(table+24);pointer=struct.unpack('<Q',source.read(8))[0]&((1<<36)-1)
                offset=pointer-0x100000000;source.seek(offset);code=source.read(20)
                for slide in (0,0x1234000):
                    self.machine(slide);self.put(self.base+offset,code)
                    self.put(0x500200,struct.pack('<QQ',self.base+table,0x310001))
                    self.call(offset,0x500200,0x500300)
                    copied=struct.unpack('<QQ',self.uc.mem_read(0x500300,16))
                    self.assertEqual(copied,(self.base+table,0x310001))

    def test_waypoints_integer_rule_and_locked_states(self):
        for pointer in (True,False):
            for mode in (0,1,3):
                for locked in (0,1):
                    for value in (0,1,2,0xffffffff):
                        self.machine();data=self.context(pointer,mode);events=[]
                        self.u64(data+0xb8,0x500100);self.u64(data+0xc0,0x500df0)
                        self.put(0x500d39,b'\2');self.u32(0x500d40,2)
                        self.u32(0x500000,value)
                        self.u64(0x3107c8,0x500800)
                        self.service(0x47d8730,lambda:self.uc.reg_write(UC_ARM64_REG_X0,locked))
                        self.service(0x48b41f8,lambda:self.uc.reg_write(UC_ARM64_REG_X0,1-locked))
                        def dispatch():
                            self.assertEqual(self.reg(0),0x500800)
                            self.assertEqual(self.reg(2),0)
                            address,size,capacity=struct.unpack('<QQQ',self.uc.mem_read(self.reg(1),24))
                            self.assertTrue(capacity>>63)
                            command=bytes(self.uc.mem_read(address,size)).decode()
                            self.assertEqual(command,'/gamerule playerwaypoints '+('everyone' if value else 'off'))
                            events.append(('command',value))
                        self.service(0x48076ac,dispatch)
                        def integer_set():
                            self.assertEqual(self.reg(0),data+0xa0)
                            self.assertEqual(self.reg(1),0x500d38)
                            self.assertEqual(self.reg(2),(2<<32)|value)
                            self.assertEqual(self.reg(3),2)
                            events.append(value);self.u32(0x500d3c,value)
                        self.service(0x7c10bb8,integer_set)
                        self.call(self.block('waypoints','pregame_setter'))
                        expected=[] if value>1 or locked else ([('command',value)] if mode==0 else [value])
                        self.assertEqual(events,expected)

    def test_waypoints_live_changes_do_not_write_offline_data(self):
        for slide in (0,0x1234000):
            for value in (0,1):
                self.machine(slide);data=self.context(True,0)
                self.u64(0x3107c8,0x500800);self.u32(0x500000,value)
                before=bytes(self.uc.mem_read(data,0x2000));commands=[]
                self.service(0x48b41f8,lambda:self.uc.reg_write(UC_ARM64_REG_X0,1))
                def dispatch():
                    address,length=struct.unpack('<QQ',self.uc.mem_read(self.reg(1),16))
                    commands.append(bytes(self.uc.mem_read(address,length)))
                self.service(0x48076ac,dispatch)
                self.call(self.block('waypoints','pregame_setter'))
                self.assertEqual(len(commands),1)
                self.assertEqual(bytes(self.uc.mem_read(data,0x2000)),before)
                self.assertEqual(self.call(self.block('waypoints','pregame_enabled')),1)
                self.service(0x48b41f8,lambda:self.uc.reg_write(UC_ARM64_REG_X0,0))
                self.assertEqual(self.call(self.block('waypoints','pregame_enabled')),0)
                self.call(self.block('waypoints','pregame_setter'))
                self.assertEqual(len(commands),1)

if __name__ == '__main__': unittest.main()

