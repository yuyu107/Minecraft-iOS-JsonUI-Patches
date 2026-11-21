#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Dynamic Minecraft Preview iOS ARM64 JsonUI Hardcore Test6B transplant.

No fixed offsets are used for targets. For compatible builds, discover the native
UI registration tables from their binding strings, derive their callbacks, find
native helpers and proven dead-code islands, and relocate ARM64 branches.

Unrecognized layouts are rejected without modifying the input. The 1.26.70.22
reference is user-tested; other builds require on-device testing even after
passing this program's structural checks.

Python >=3.8, standard library only.
"""
from __future__ import annotations
import argparse, hashlib, json, mmap, os, shutil, struct, sys, tempfile, time, zipfile
from pathlib import Path

ROOT=Path(__file__).resolve().parent
sys.path.insert(0,str(ROOT.parents[1]/'core'))
from native_gate_probe_v2 import MachO, find_string_xrefs, extended_pointer_targets
from templates import TEMPLATE5, TEMPLATE6, RULE_DEFAULTS
from structural_match import setter_matches
from island_checks import incoming_references
SIG=json.loads((ROOT/'reference_signatures.json').read_text(encoding='utf-8'))
BLOCK=4*1024*1024
MASK36=(1<<36)-1
RET=bytes.fromhex('c0035fd6')
CONST_FALSE=bytes.fromhex('00008052c0035fd6')
CONST_TRUE=bytes.fromhex('20008052c0035fd6')
BRK=bytes.fromhex('200020d4')
ROLE_BINDINGS={
  'world_type_gate': ('#world_type_dropdown_enabled',0),
  'hardcore_gate': ('#is_hardcore_enabled',0),
  'hardcore_getter': ('#is_hardcore_enabled',1),
  'hardcore_setter': ('#is_hardcore_enabled',2),
  'map_enabled': ('#start_with_map_enabled',0),
  'map_setter': ('#start_with_map_enabled',2),
  'bonus_enabled': ('#bonus_chest_enabled',0),
  'bonus_setter': ('#bonus_chest_enabled',2),
  'cheats_callback': ('#allow_cheats_enabled',2),
  'gamemode_setter': ('#world_game_mode_dropdown_enabled',2),
  'difficulty_setter': ('#world_difficulty_dropdown_enabled',2)
}

class SafetyError(ValueError):
    pass


def sha256(path):
    h=hashlib.sha256()
    with Path(path).open('rb') as f:
        for chunk in iter(lambda:f.read(BLOCK),b''):h.update(chunk)
    return h.hexdigest()


def read32(mm,off):
    return struct.unpack_from('<I',mm,off)[0]


def sign_extend(n,bits):
    return (n^(1<<(bits-1)))-(1<<(bits-1))


def branch(at,target,link=False):
    d=target-at
    if d%4 or not -(1<<27)<=d<(1<<27):
        raise SafetyError('ARM64 B/BL 无法到达：0x%X -> 0x%X'%(at,target))
    return struct.pack('<I',(0x94000000 if link else 0x14000000)|((d//4)&0x3FFFFFF))


def branch_target(at,word):
    if (word&0xFC000000) not in (0x14000000,0x94000000):return None
    return at+sign_extend(word&0x3FFFFFF,26)*4


def same_bl_target(mm,at,count):
    target=None
    for i in range(count):
        off=at+4*i
        if off+4>len(mm):return None
        word=read32(mm,off)
        if (word&0xFC000000)!=0x94000000:return None
        dest=branch_target(off,word)
        if target is None:target=dest
        if dest!=target:return None
    return target


def decode_native_pointer(macho,raw):
    """Only handle verified non-authenticated DYLD_CHAINED_PTR_64-style rebases."""
    if (raw>>63) or (raw>>51)&1:
        raise SafetyError('发现无法确认的绑定/认证指针')
    va=raw&MASK36
    if not macho.is_executable(va):
        raise SafetyError('回调表指针不在已映射的代码区：0x%X'%raw)
    return va


def read_table(macho,va):
    off=macho.va2fo(va)
    if off is None or off+72>len(macho.mm):return None
    raws=struct.unpack_from('<9Q',macho.mm,off)
    try: vals=[decode_native_pointer(macho,r) for r in raws[:7]]
    except SafetyError:return None
    # libc++ callable tables have seven mandatory callbacks; two trailing slots
    # may be null or extra callbacks. Only slot 6 is used for the UI invocation.
    for raw in raws[7:]:
        if raw:
            try: decode_native_pointer(macho,raw)
            except SafetyError: return None
    # The mandatory callbacks must be aligned, increasing and nearby.
    if not all(x%4==0 for x in vals):return None
    if not all(0<vals[i+1]-vals[i]<0x4000 for i in range(6)):return None
    return {'table_fo':off,'table_va':va,'ptrs':vals,'raw':raws}


def scan_binding_tables(macho,name):
    mm=macho.mm
    needle=name.encode('ascii')+b'\0'
    occurrences=[];pos=0
    while True:
        p=mm.find(needle,pos)
        if p<0:break
        occurrences.append(p);pos=p+1
        if len(occurrences)>8:break
    if len(occurrences)!=1:raise SafetyError('绑定字符串不唯一：%s（%d）'%(name,len(occurrences)))
    refs=find_string_xrefs(macho,occurrences[0])
    if not refs:raise SafetyError('无法找到注册代码：%s'%name)
    candidates=[]
    for _,reg_add in refs:
        found=[]
        for q in extended_pointer_targets(macho,reg_add,before=0x18,after=0xA0):
            tab=read_table(macho,q['va'])
            if tab is not None:found.append((q['site'],tab))
        # Look for first tight sequence of 3 distinct consecutive tables.
        for i in range(len(found)-2):
            a,b,c=found[i:i+3]
            if 0<b[0]-a[0]<=0x50 and 0<c[0]-b[0]<=0x50 and c[0]-a[0]<=0x90:
                # Prevent a register from silently matching unrelated helpers.
                if len({a[1]['table_fo'],b[1]['table_fo'],c[1]['table_fo']})!=3:continue
                candidates.append({'reg_site':reg_add,'tables':[a[1],b[1],c[1]],'xrefs':len(refs)})
                break
    if not candidates:raise SafetyError('找不到三组完整原生回调表：'+name)
    candidates.sort(key=lambda c:c['reg_site'])
    # First registration = local JsonUI world creation/edit; later one is often Realms.
    return candidates[0]


def normalized_match(reference,actual):
    if len(reference)!=len(actual):return False
    for j in range(0,len(reference),4):
        a=struct.unpack_from('<I',reference,j)[0];b=struct.unpack_from('<I',actual,j)[0]
        # Ignore only PC-relative immediate bits, not the instruction opcode or registers.
        if (a&0xFC000000) in (0x14000000,0x94000000):
            if (b&0xFC000000)!=(a&0xFC000000):return False
        elif (a&0x9F000000) in (0x90000000,0x10000000):
            if (b&0x9F00001F)!=(a&0x9F00001F):return False
        elif (a&0xFF000010)==0x54000000:
            if (b&0xFF00001F)!=(a&0xFF00001F):return False
        elif (a&0x7E000000) in (0x34000000,0x36000000):
            if (b&0x7F00001F)!=(a&0x7F00001F):return False
        elif j>=4 and (struct.unpack_from('<I',reference,j-4)[0]&0x9F000000)==0x90000000 and (a&0xFFC00000)==0xF9400000:
            prev=struct.unpack_from('<I',reference,j-4)[0]
            if ((a>>5)&31)!=(prev&31) or (b&~0x3FFC00)!=(a&~0x3FFC00):return False
        elif a!=b:
            return False
    return True


def validate_function(macho,role,fo):
    # Eight/sixteen instruction fingerprint; branch immediate relocation masked.
    ref=bytes.fromhex(SIG['function_reference'][role])
    span={'world_type_gate':20,'hardcore_setter':52,'hardcore_getter':28,
          'map_setter':44,'bonus_setter':44,'cheats_callback':76,
          'gamemode_setter':48,'difficulty_setter':48,
          'map_enabled':96,'bonus_enabled':96,'cheats_helper':92,'rules_helper':88}.get(role,32)
    span=(span+3)//4*4
    cur=macho.mm[fo:fo+span]
    if not normalized_match(ref[:span],cur):
        if role in ('hardcore_setter','difficulty_setter') and setter_matches(role,ref,macho.mm[fo:fo+52]):
            return
        if helper_variant_matches(macho,role,fo):
            return
        raise SafetyError('%s 回调指令结构未通过验证，无法确认兼容性（位置 0x%X）'%(role,fo))


def helper_variant_matches(macho,role,fo):
    ref=bytes.fromhex(SIG['function_reference'].get(role,''))
    cur=macho.mm[fo:fo+160]
    if role=='cheats_helper':
        # Different stack frame size / preserved register set, same native body.
        # Both forms save X19..X24 and establish FP before copying arguments.
        # The first STP pair is X24,X23, followed by X22,X21.
        pro=bytes.fromhex('ff8302d1f85f06a9f65707a9f44f08a9fd7b09a9fd430291')
        return cur[:24]==pro and normalized_match(ref[16:92],cur[24:100])
    if role=='rules_helper':
        # Optimizer retains controller in X0 until allocation instead of
        # copying it to X21. Check every affected use in the bounded prefix.
        expected=bytearray(ref[:88])
        del expected[32:36]  # MOV X21,X0
        for off in (56,60,68):
            w=struct.unpack_from('<I',expected,off)[0]
            if ((w>>5)&31)!=21:return False
            struct.pack_into('<I',expected,off,w&~(31<<5))
        return normalized_match(bytes(expected),cur[:84])
    return False


def find_helper(macho,role):
    mm=macho.mm;start,size,_=macho.text;end=start+size
    anchors=[SIG['special_anchors'][role]]
    if role=='cheats_helper':
        anchors.append({'hex':'f40301aaf30300aa08f847b9','delta':24})
    if role=='rules_helper':
        anchors.append({'hex':'080140f9a8831cf808f847b9','delta':40})
    candidates=set()
    for anchor in anchors:
        needle=bytes.fromhex(anchor['hex']);pos=start
        while True:
            j=mm.find(needle,pos,end)
            if j<0:break
            fo=j-anchor['delta'];pos=j+1
            if fo<start or fo%4:continue
            try:validate_function(macho,role,fo);candidates.add(fo)
            except SafetyError:pass
    if len(candidates)!=1:raise SafetyError('%s 特征不能唯一定位（找到 %d 个）'%(role,len(candidates)))
    return candidates.pop()


def find_cave5(macho,cheats_helper):
    mm=macho.mm;start,size,_=macho.text
    reference_distance=SIG['baseline_offsets_for_development_only']['cave5']-SIG['baseline_offsets_for_development_only']['cheats_helper']
    predicted=cheats_helper+reference_distance
    lo=max(start,predicted-0x18000);hi=min(start+size,predicted+0x18000)
    matches=[];pos=lo
    while True:
        pos=mm.find(BRK,pos,hi)
        if pos<0:break
        candidate=pos+4
        if candidate%4==0 and same_bl_target(mm,candidate,25) is not None:
            matches.append(candidate)
        pos+=4
    if len(matches)!=1:
        raise SafetyError('Test5A 安全代码区不唯一（%d），需人工校验'%len(matches))
    return matches[0]


def island_stack_pair_matches(blob):
    if len(blob)!=12:return False
    mov,load,clear=struct.unpack('<III',blob)
    mask=0x3FFC00
    return (mov==0xAA0003F4 and
            (load&~mask)==(0xF941ABE0&~mask) and
            (clear&~mask)==(0xF901ABFF&~mask) and
            (load&mask)==(clear&mask))


def find_cave6(macho):
    mm=macho.mm;start,size,_=macho.text
    # Previous build: MOV X20,X0 ; LDR X0,[SP,...] ; STR XZR,[SP,...] ; CBNZ ; B ; B ; dead BL-run.
    # Stack slot location can change with the enclosing function's frame.
    # Preserve opcodes/registers and require load and clear to use one slot.
    pattern=bytes.fromhex('f40300aa')
    pos=start;end=start+size;matches=[]
    while True:
        j=mm.find(pattern,pos,end)
        if j<0:break
        cave=j+0x18
        if (cave%4==0 and cave-4>=start and cave+len(TEMPLATE6)<=end
                and island_stack_pair_matches(mm[j:j+12])):
            v=read32(mm,j+0xC)
            b1=read32(mm,j+0x10);b2=read32(mm,j+0x14)
            if (v&0xFF00001F)==0xB5000000 and (b1&0xfc000000)==0x14000000 and (b2&0xfc000000)==0x14000000:
                t=same_bl_target(mm,cave,len(TEMPLATE6)//4)
                limit=cave+len(TEMPLATE6)
                cb_target=j+12+4*sign_extend((v>>5)&0x7FFFF,19)
                if (t is not None and branch_target(j+0x14,b2)>=limit
                        and branch_target(j+0x10,b1)>=limit and cb_target>=limit):
                    matches.append(cave)
        pos=j+1
    if len(matches)!=1:
        raise SafetyError('Test6B 安全代码区不唯一（%d），需人工校验'%len(matches))
    return matches[0]


def bl_targets(mm,start,n):
    result=set()
    for pos in range(start,start+n,4):
        word=read32(mm,pos)
        if word&0xfc000000==0x94000000:
            result.add(branch_target(pos,word))
    return result


def load_commands(macho):
    off=32
    for _ in range(read32(macho.mm,16)):
        cmd,size=struct.unpack_from('<II',macho.mm,off)
        yield cmd,off,size
        off+=size


def validate_macho_layout(macho):
    """The low-36-bit pointer codec is valid only for PTR_64 (format 2)."""
    mm=macho.mm;formats=[]
    for cmd,off,size in load_commands(macho):
        if cmd==0x2C and size>=24 and read32(mm,off+16):
            raise SafetyError('主程序仍带 FairPlay 加密标记，需使用可分析的主程序')
        if cmd==0x80000034:
            data,length=struct.unpack_from('<II',mm,off+8)
            if data+length>len(mm) or length<28:raise SafetyError('chained fixups 越界')
            starts=data+read32(mm,data+4)
            count=read32(mm,starts)
            if count>len(macho.segments):raise SafetyError('chained fixups 段数无效')
            for i in range(count):
                rel=read32(mm,starts+4+4*i)
                if not rel:continue
                entry=starts+rel
                if entry+22>data+length:raise SafetyError('chained fixups 段信息越界')
                formats.append(struct.unpack_from('<H',mm,entry+6)[0])
    if not formats or any(x!=2 for x in formats):
        raise SafetyError('仅支持已验证的 DYLD_CHAINED_PTR_64 格式 2')


def validate_cave_boundaries(macho,roles):
    mm=macho.mm;intervals=[(roles['cave5'],len(TEMPLATE5)),(roles['cave6'],len(TEMPLATE6))]
    function_starts=None
    base=next(s['va'] for s in macho.segments if s['name']=='__TEXT')
    for cmd,off,size in load_commands(macho):
        if cmd!=0x26:continue
        data,length=struct.unpack_from('<II',mm,off+8)
        if data+length>len(mm):raise SafetyError('函数边界表越界')
        function_starts=[];pos=data;va=base
        while pos<data+length:
            value=0;shift=0
            while True:
                if pos>=data+length or shift>=64:raise SafetyError('函数边界 ULEB128 无效')
                byte=mm[pos];pos+=1;value|=(byte&127)<<shift
                if not byte&128:break
                shift+=7
            if not value:break
            va+=value;fo=macho.va2fo(va)
            if fo is not None:function_starts.append(fo)
    if function_starts is None:raise SafetyError('没有函数边界表，不能确认补丁代码区')
    for start,length in intervals:
        if any(start<=fo<start+length for fo in function_starts):
            raise SafetyError('代码区包含原生函数入口，拒绝覆盖')
    # Keep the terminal BRK / unconditional branch immediately before each island.
    shared=roles['cave5']==((roles['cave6']+len(TEMPLATE6)+15)&~15)
    variable_slot=mm[roles['cave6']-24:roles['cave6']-12]!=bytes.fromhex('f40300aae0ab41f9ffab01f9')
    if shared:
        start=roles['cave6'];end=roles['cave5']+len(TEMPLATE5)
        for cmd,off,size in load_commands(macho):
            if cmd!=0x29:continue  # LC_DATA_IN_CODE
            data,length=struct.unpack_from('<II',mm,off+8)
            if length%8 or data+length>len(mm):
                raise SafetyError('代码内数据标记表无效')
            for entry in range(data,data+length,8):
                at,n,kind=struct.unpack_from('<IHH',mm,entry)
                if at<end and start<at+n:
                    raise SafetyError('共享代码区与代码内数据标记重叠')
        if branch_target(start-4,read32(mm,start-4))<end:
            raise SafetyError('共享代码区超出原生跳转跨越范围')
        if same_bl_target(mm,start,(end-start)//4) is None:
            raise SafetyError('共享代码区不是完整的同目标 BL 序列')
    elif read32(mm,roles['cave5']-4)!=0xD4200020:raise SafetyError('Test5 代码区不再紧邻 BRK')
    if shared or variable_slot:
        print('正在核对代码区的静态引用，请稍候…',flush=True)
        start=roles['cave6']
        end=roles['cave5']+len(TEMPLATE5) if shared else start+len(TEMPLATE6)
        refs=incoming_references(macho,start,end)
        if refs:raise SafetyError('代码区存在静态引用：'+repr(refs))
    if (read32(mm,roles['cave6']-4)&0xFC000000)!=0x14000000:
        raise SafetyError('Test6 代码区之前不再是无条件跳转')


def locate(macho):
    mm=macho.mm
    if (macho.subtype&0xFF)==2:
        raise SafetyError('ARM64e 带指针认证：这套补丁不支持')
    validate_macho_layout(macho)
    if not macho.signature_present:
        raise SafetyError('Mach-O 没有预期代码签名加载命令')
    reg={}
    for role,(name,idx) in ROLE_BINDINGS.items():
        if name not in reg:reg[name]=scan_binding_tables(macho,name)
    roles={};table_slots={}
    for role,(name,idx) in ROLE_BINDINGS.items():
        t=reg[name]['tables'][idx]
        roles[role]=macho.va2fo(t['ptrs'][6])
        table_slots[role]=t['table_fo']+6*8
        if roles[role] is None:raise SafetyError('原生回调位置无效：'+role)
    if mm[roles['hardcore_gate']:roles['hardcore_gate']+8] not in (CONST_FALSE,CONST_TRUE):
        raise SafetyError('极限模式的启用回调不是已知的常量返回模式；不修改未知实现')
    for role in ROLE_BINDINGS:
        if role in SIG['function_reference'] and role!='hardcore_gate':
            validate_function(macho,role,roles[role])
    roles['cheats_helper']=find_helper(macho,'cheats_helper')
    roles['rules_helper']=find_helper(macho,'rules_helper')
    if roles['cheats_helper'] not in bl_targets(mm,roles['cheats_callback'],0x260):
        raise SafetyError('作弊写入回调没有调用已定位的作弊设置函数')
    roles['cave6']=find_cave6(macho)
    try:
        roles['cave5']=find_cave5(macho,roles['cheats_helper'])
    except SafetyError:
        roles['cave5']=(roles['cave6']+len(TEMPLATE6)+15)&~15
    validate_cave_boundaries(macho,roles)
    # Same validated controllers, ensure nearby relative ordering and no surprises.
    if not (0<roles['hardcore_setter']-roles['hardcore_gate']<0x600):
        raise SafetyError('极限模式启用回调与设置回调不再相邻')
    if not (0<roles['bonus_setter']-roles['map_setter']<0x2000):
        raise SafetyError('地图/奖励箱回调的相对布局变化过大')
    if not (0<roles['gamemode_setter']-roles['difficulty_setter']<0x2400):
        raise SafetyError('游戏模式/难度回调布局变化过大')
    # Preserve encoded format of every existing 64-bit dyld rebase pointer.
    for role in ('hardcore_setter','map_enabled','bonus_enabled'):
        old=struct.unpack_from('<Q',mm,table_slots[role])[0]
        if (old&MASK36)!=macho.fo2va(roles[role]):
            raise SafetyError('回调表指针不能安全编码：'+role)
    return roles,table_slots,reg


def fill_stub5(roles):
    t=bytearray(TEMPLATE5);c=roles['cave5']
    for loc,target in ((0x28,'cheats_helper'),(0x34,'gamemode_setter'),(0x48,'difficulty_setter'),(0x54,'hardcore_setter')):
        if t[loc:loc+4]!=bytes.fromhex('00000094'):raise SafetyError('Test5 模板损坏')
        t[loc:loc+4]=branch(c+loc,roles[target],True)
    return bytes(t)


def fill_stub6(roles):
    t=bytearray(TEMPLATE6);c=roles['cave6']
    calls=[(0x2C,'map_setter'),(0x38,'bonus_setter')]+[(x,'rules_helper') for x in [0x4C,0x5C,0x6C,0x7C,0x8C,0x9C,0xAC]]+[(0xB8,'cave5')]
    for loc,target in calls:
        if t[loc:loc+4]!=bytes.fromhex('00000094'):raise SafetyError('Test6 模板损坏')
        t[loc:loc+4]=branch(c+loc,roles[target],True)
    for loc,target in ((0x120,'map_enabled'),(0x148,'bonus_enabled')):
        if t[loc:loc+4]!=bytes.fromhex('00000014'):raise SafetyError('Test6 分支模板损坏')
        t[loc:loc+4]=branch(c+loc,roles[target],False)
    return bytes(t)


def encoded_pointer(macho,old,target_off):
    va=macho.fo2va(target_off)
    if va is None or va>MASK36:raise SafetyError('目标超出 DYLD 指针可表示的范围')
    if (old&MASK36) not in (macho.fo2va(target_off),):
        # Source expected pointer checked independently in collect_patches.
        pass
    return struct.pack('<Q',(old&~MASK36)|va)


def collect_patches(macho,roles,slots):
    mm=macho.mm
    patches=[]
    def add(label,offset,data):
        if offset<0 or offset+len(data)>len(mm):raise SafetyError('补丁位置越界')
        before=bytes(mm[offset:offset+len(data)])
        if before==data:raise SafetyError('已有相同补丁或版本状态无法确定：'+label)
        patches.append({'name':label,'offset':offset,'before':before.hex(),'after':data.hex()})
    gate=roles['hardcore_gate'];add('hardcore_creation_gate',gate,branch(gate,roles['world_type_gate'])+RET)
    add('test5_callback',roles['cave5'],fill_stub5(roles))
    add('test6b_callback',roles['cave6'],fill_stub6(roles))
    for role,dest in [('hardcore_setter','cave6'),('map_enabled',None),('bonus_enabled',None)]:
        slot=slots[role];old=struct.unpack_from('<Q',mm,slot)[0]
        true_off=roles[dest] if dest else roles['cave6']+(0x104 if role=='map_enabled' else 0x12C)
        if (old&MASK36)!=macho.fo2va(roles[role]):
            raise SafetyError(role+' 指针编码不一致')
        add(role+'_registration_pointer',slot,encoded_pointer(macho,old,true_off))
    # Reject overlap and ensure changes are entirely within patch sites.
    patches.sort(key=lambda p:p['offset'])
    for a,b in zip(patches,patches[1:]):
        if a['offset']+len(bytes.fromhex(a['after']))>b['offset']:
            raise SafetyError('两个补丁修改区域意外重叠')
    return patches


def materialize_source(src):
    """Return raw minecraftpe path; IPA only extracted read-only by helper in main."""
    if src.suffix.lower()!='.ipa':return None
    return tempfile.TemporaryDirectory(prefix='mc_hardcore_universal_')



def probe_snapshot(macho):
    """Small shareable read-only report. No game executable required for subsequent discussion."""
    mm=macho.mm
    result={"arm64_subtype":"0x%X"%macho.subtype,
            "text_segment":{"offset":"0x%X"%macho.text[0],"length":macho.text[1]},
            "bindings":{},"helper_anchors":{}}
    for name in sorted(set(n for n,i in ROLE_BINDINGS.values())):
        info={}
        try:
            b=scan_binding_tables(macho,name)
            info["registration"]="0x%X"%b['reg_site']
            info["callback_tables"]=[{
                "file_offset":"0x%X"%t['table_fo'],
                "slot6_file_offset":"0x%X"%(t['table_fo']+48),
                "slot6_target":"0x%X"%t['ptrs'][6],
                "slot6_machine_code_192B":mm[macho.va2fo(t['ptrs'][6]):macho.va2fo(t['ptrs'][6])+192].hex()
            } for t in b['tables']]
        except Exception as e:
            info['reason']=str(e)
        result['bindings'][name]=info
    for name in ('cheats_helper','rules_helper'):
        a=SIG['special_anchors'][name]
        needle=bytes.fromhex(a['hex']);positions=[];pos=macho.text[0]
        end=macho.text[0]+macho.text[1]
        while len(positions)<9:
            j=mm.find(needle,pos,end)
            if j<0:break
            if (j-a['delta'])%4==0:positions.append('0x%X'%(j-a['delta']))
            pos=j+1
        result['helper_anchors'][name]=positions
    return result


def inspect_or_apply(source,action,output=None):
    source=Path(source).resolve()
    if not source.is_file():raise FileNotFoundError(str(source))
    version=None
    with tempfile.TemporaryDirectory(prefix='mc_hardcore_') as tmp:
        binary=source
        if source.suffix.lower()=='.ipa':
            import plistlib
            with zipfile.ZipFile(source) as z:
                candidates=[n for n in z.namelist() if n.startswith('Payload/') and n.count('/')==2 and n.endswith('.app/minecraftpe')]
                if len(candidates)!=1:raise SafetyError('IPA 中没有唯一的 Payload/*.app/minecraftpe')
                entry=candidates[0]
                try:
                    pl=plistlib.loads(z.read(entry.rsplit('/',1)[0]+'/Info.plist'))
                    version=str(pl.get('CFBundleShortVersionString',pl.get('CFBundleVersion','')))
                except Exception:version=None
                binary=Path(tmp)/'minecraftpe'
                with z.open(entry) as inp,binary.open('wb') as dst:shutil.copyfileobj(inp,dst,BLOCK)
        report={'source':str(source),'input_is_ipa':source.suffix.lower()=='.ipa',
            'version_from_ipa':version,'input_size':binary.stat().st_size,
            'input_sha256':sha256(binary),'tool':'UniversalHardcorePatcher v0.5',
            'is_ios_runtime_verified_for_this_exact_binary':False,
            'supported_reference':'1.26.70.22 Test6B (user-verified)',
            'status':'unverified'}
        try:
            with binary.open('rb') as f,mmap.mmap(f.fileno(),0,access=mmap.ACCESS_READ) as mm:
                macho=MachO(mm)
                roles,slots,reg=locate(macho)
                patches=collect_patches(macho,roles,slots)
                report['code_island_layout']='shared-validated-BL-island' if roles['cave5']==((roles['cave6']+len(TEMPLATE6)+15)&~15) else 'separate-reference-layout'
                load=read32(mm,roles['cave6']-20)
                report['code_island_stack_slot']='0x%X'%(((load>>10)&4095)*8)
                report['detected_functions']={'0x%X'%v:k for k,v in roles.items()}
                report['patch_areas']=[{'name':p['name'],'offset':'0x%X'%p['offset'],'length':len(bytes.fromhex(p['after']))} for p in patches]
                report['registration_groups']={k:'0x%X'%v['reg_site'] for k,v in reg.items()}
                report['status']='verified-structural-match' if report['input_sha256']==SIG['source_sha256'] else 'experimental-structural-match'
        except Exception as e:
            report['status']='refused';report['reason']=str(e);patches=[]
            try:
                with binary.open('rb') as bf,mmap.mmap(bf.fileno(),0,access=mmap.ACCESS_READ) as raw:
                    report['native_probe']=probe_snapshot(MachO(raw))
            except Exception as diag_exc:
                report['native_probe_error']=str(diag_exc)
        out=Path(output).resolve() if output else source.with_name(source.stem+'_UniversalHardcore_Test6B_minecraftpe' if source.suffix.lower()=='.ipa' else source.name+'_UniversalHardcore_Test6B')
        report_file=source.with_name(source.name+'_UniversalHardcore_Report.json')
        if action=='inspect' or report['status']=='refused':
            report_file.write_text(json.dumps(report,ensure_ascii=False,indent=2),encoding='utf-8')
            print('诊断报告:',report_file)
            print('状态:',report['status'], report.get('reason',''))
            if report['status']=='refused' and action=='apply':raise SafetyError(report.get('reason','自动识别失败'))
            return report
        if out.exists():raise FileExistsError('输出已经存在：'+str(out))
        shutil.copyfile(binary,out)
        try:
            with out.open('r+b') as f:
                for p in patches:
                    f.seek(p['offset']);s=f.read(len(bytes.fromhex(p['before'])))
                    if s!=bytes.fromhex(p['before']):raise SafetyError('输入在生成期间发生变化')
                    f.seek(p['offset']);f.write(bytes.fromhex(p['after']))
            if out.stat().st_size!=binary.stat().st_size:raise SafetyError('输出大小发生变化')
            # Verify exact changed regions with original against output, reading in chunks.
            verify_patch_diff(binary,out,patches)
            report.update({'status':'output-created-not-runtime-tested','output':str(out),'output_sha256':sha256(out)})
            if report['input_sha256']==SIG['source_sha256']:
                expected='08ca88eb6476c709242a4daed9226a673a0c4313bdc65638a50095a330a793cc'
                if report['output_sha256']!=expected:
                    raise SafetyError('已验证基准构建的输出与 Test6B 参考哈希不一致！')
                report['status']='reference-byte-identical-to-Test6B'
            manifest=out.with_name(out.name+'_UNDO.json')
            manifest.write_text(json.dumps({'schema':'hardcore-universal-undo-v1',
                'original_sha256':report['input_sha256'],'patched_sha256':report['output_sha256'],
                'patches':patches,'note':'Restore only from identical patched bytes; never rewrite original in place.'},ensure_ascii=False,indent=2),encoding='utf-8')
            report['undo_manifest']=str(manifest)
            report_file.write_text(json.dumps(report,ensure_ascii=False,indent=2),encoding='utf-8')
            print('完成:',out,'\nSHA256:',report['output_sha256'],'\n报告:',report_file)
            return report
        except Exception:
            out.unlink(missing_ok=True)
            raise


def verify_patch_diff(source,dest,patches):
    with source.open('rb') as a,dest.open('rb') as b:
        pos=0
        while True:
            old=a.read(BLOCK);new=b.read(BLOCK)
            if not old and not new:break
            if len(old)!=len(new):raise SafetyError('文件长度变化')
            scratch=bytearray(old)
            for p in patches:
                s=p['offset'];blob=bytes.fromhex(p['after']);e=s+len(blob)
                x=max(s,pos);y=min(e,pos+len(old))
                if x<y:scratch[x-pos:y-pos]=blob[x-s:y-s]
            if scratch!=new:raise SafetyError('检测到未经声明的字节修改：0x%X'%pos)
            pos+=len(old)


def restore(src,manifest_path,output=None):
    src=Path(src).resolve();manifest=json.loads(Path(manifest_path).read_text(encoding='utf-8'))
    if manifest.get('schema')!='hardcore-universal-undo-v1':raise SafetyError('无效的回退清单')
    if sha256(src)!=manifest['patched_sha256']:raise SafetyError('当前文件 SHA256 与回退清单不一致，拒绝恢复')
    out=Path(output).resolve() if output else src.with_name(src.name+'_Restored')
    if out.exists():raise FileExistsError(str(out))
    shutil.copyfile(src,out)
    try:
        with out.open('r+b') as f:
            for p in manifest['patches']:
                off=p['offset'];after=bytes.fromhex(p['after']);before=bytes.fromhex(p['before'])
                f.seek(off)
                if f.read(len(after))!=after:raise SafetyError('补丁区域与回退清单不一致')
                f.seek(off);f.write(before)
        if sha256(out)!=manifest['original_sha256']:raise SafetyError('回退 SHA256 不一致')
    except Exception:
        out.unlink(missing_ok=True);raise
    print('已恢复:',out)
    return out


def main():
    ap=argparse.ArgumentParser(description='iOS Minecraft JsonUI Hardcore Test6B 自动函数定位/重定位工具（实验版）')
    ap.add_argument('input',help='minecraftpe 或 .ipa（IPA 只读提取主程序，不重新签名）')
    cmd=ap.add_mutually_exclusive_group()
    cmd.add_argument('--apply',action='store_true',help='自动验证后创建新的 Test6B 主程序')
    cmd.add_argument('--restore',metavar='UNDO.json',help='按自动生成的回退清单恢复副本')
    ap.add_argument('--output',help='自定义输出文件路径（不会覆盖）')
    args=ap.parse_args()
    try:
        if args.restore:restore(args.input,args.restore,args.output)
        else:
            result=inspect_or_apply(args.input,'apply' if args.apply else 'inspect',args.output)
            if result.get('status')=='refused':return 3
        return 0
    except (OSError,ValueError,zipfile.BadZipFile,struct.error) as e:
        print('安全停止：',str(e),file=sys.stderr)
        return 3

if __name__=='__main__':sys.exit(main())
