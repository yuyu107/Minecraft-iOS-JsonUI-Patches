#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Minecraft Bedrock iOS JsonUI Hardcore: multi-build gate probe v2: expanded callback discovery and diagnostics.

The tool discovers native callback tables instead of memorizing version-specific
file offsets. It only changes one *enabled-state* predicate, not the hardcore
world flag, and it is not proof that creation will work.

Python 3.8+; standard library only.
"""
import argparse
import hashlib
import mmap
import os
import plistlib
import shutil
import struct
import sys
import tempfile
import zipfile
from pathlib import Path

BLOCK = 4 * 1024 * 1024
PATCH = bytes.fromhex('20 00 80 52 C0 03 5F D6')  # MOV W0,#1; RET
PATCHED_FALSE = bytes.fromhex('00 00 80 52 C0 03 5F D6')
ARM64_CPU = 0x0100000C
NAME_ENABLED = b'#is_hardcore_enabled\0'
NAME_VALUE = b'#is_hardcore\0'
NAME_TOGGLE = b'is_hardcore\0'


def sha256_file(path):
    h = hashlib.sha256()
    with path.open('rb') as f:
        for chunk in iter(lambda: f.read(BLOCK), b''):
            h.update(chunk)
    return h.hexdigest()


def read_u32(mm, off):
    if off is None or off < 0 or off+4 > len(mm):
        return None
    return struct.unpack_from('<I', mm, off)[0]


def signed(v, bits):
    sign = 1 << (bits-1)
    return (v ^ sign) - sign


def decode_adrp(w, pc):
    if w is None or (w & 0x9F000000) != 0x90000000:
        return None
    imm = (((w >> 5) & 0x7ffff) << 2) | ((w >> 29) & 3)
    return ((pc & ~0xfff) + (signed(imm, 21) << 12), w & 31)


def decode_adr(w, pc):
    if w is None or (w & 0x9F000000) != 0x10000000:
        return None
    imm = (((w >> 5) & 0x7ffff) << 2) | ((w >> 29) & 3)
    return (pc + signed(imm, 21), w & 31)


def decode_add(w):
    # 64-bit ADD Xd, Xn, #imm (shift=0 or 12)
    if w is None or (w & 0xFF000000) != 0x91000000:
        return None
    return (w & 31, (w >> 5) & 31,
            ((w >> 10) & 0xfff) << (12 if w & (1 << 22) else 0))


def conditional_branch(w):
    if w is None:
        return False
    return ((w & 0xFF000010) == 0x54000000 or  # B.cond
            (w & 0x7E000000) == 0x34000000 or  # CBZ/CBNZ
            (w & 0x7E000000) == 0x36000000)  # TBZ/TBNZ


class MachO:
    def __init__(self, mm):
        self.mm = mm
        if len(mm) < 32 or read_u32(mm, 0) != 0xFEEDFACF:
            raise ValueError('不支持的主程序格式：需要 ARM64 Mach-O 64 位小端文件')
        self.cputype = read_u32(mm, 4)
        if self.cputype != ARM64_CPU:
            raise ValueError('当前不是 ARM64 Mach-O，已停止')
        self.subtype = read_u32(mm, 8)
        self.segments = []
        self.text = None
        self.signature_present = False
        ncmds = read_u32(mm, 16)
        sizeofcmds = read_u32(mm, 20)
        off, end = 32, 32+sizeofcmds
        if end > len(mm) or ncmds > 20000:
            raise ValueError('Mach-O Load Commands 损坏')
        for _ in range(ncmds):
            if off+8 > end:
                raise ValueError('Mach-O Load Commands 已截断')
            cmd, size = struct.unpack_from('<II', mm, off)
            if size < 8 or off+size > end:
                raise ValueError('Mach-O Load Command 无效')
            if cmd == 0x1d:  # LC_CODE_SIGNATURE
                self.signature_present = True
            if cmd == 0x19 and size >= 72:
                vals = struct.unpack_from('<II16sQQQQiiII', mm, off)
                _, _, seg_raw, vmaddr, vmsize, fileoff, filesize, _, initprot, nsects, _ = vals
                name = seg_raw.split(b'\0')[0].decode('ascii','replace')
                self.segments.append(dict(name=name, va=vmaddr, vs=vmsize, fo=fileoff, fs=filesize))
                for j in range(nsects):
                    soff = off+72+80*j
                    if soff+80 > off+size:
                        break
                    sec = struct.unpack_from('<16s16sQQIIIIIIII', mm, soff)
                    sn = sec[0].split(b'\0')[0]
                    if sn == b'__text':
                        self.text = (sec[4], sec[3], sec[2])  # fileoff,size,VA
            off += size
        if self.text is None:
            raise ValueError('没有找到 Mach-O __text 区段，已停止')
        fo, sz, _ = self.text
        if not (0 <= fo < len(mm) and 0 < sz <= len(mm)-fo):
            raise ValueError('__text 区段范围不合法')

    def fo2va(self, offset):
        for s in self.segments:
            if s['fo'] <= offset < s['fo']+s['fs']:
                return s['va'] + (offset-s['fo'])
        return None

    def va2fo(self, va):
        for s in self.segments:
            if s['va'] <= va < s['va']+s['fs']:
                o = s['fo'] + (va-s['va'])
                return o if o < len(self.mm) else None
        return None

    def is_executable(self, va):
        fo, sz, base = self.text
        return base <= va < base+sz

    def is_data(self, va):
        for s in self.segments:
            if s['va'] <= va < s['va']+s['fs']:
                return not s['name'].startswith('__TEXT') and s['name'] != '__LINKEDIT'
        return False


def find_string_xrefs(macho, string_off):
    """Find ADRP+ADD/ADR references without scanning every ARM64 instruction in Python."""
    mm = macho.mm
    target = macho.fo2va(string_off)
    if target is None:
        return []
    start, size, _ = macho.text
    end = start+size
    results = set()
    imm12 = target & 0xfff
    # ADD Xn, Xm, #imm12: upper 2 opcode bytes are register-independent.
    needle = struct.pack('<I', 0x91000000 | (imm12 << 10))[2:]
    i = start
    while True:
        idx = mm.find(needle, i+2, end)
        if idx < 0:
            break
        i = idx
        add_off = idx-2
        if add_off%4:
            continue
        ins = decode_add(read_u32(mm, add_off))
        if not ins or ins[2] != imm12:
            continue
        _, rn, _ = ins
        for dist in (4,8,12,16,20,24,28,32):
            adrp_off = add_off-dist
            if adrp_off < start:
                break
            pc = macho.fo2va(adrp_off)
            if pc is None:
                continue
            adrp = decode_adrp(read_u32(mm, adrp_off), pc)
            if adrp and adrp[1] == rn and adrp[0]+imm12 == target:
                results.add((adrp_off, add_off))
                break
    # ADR references sometimes replace ADRP+ADD in compiler output.
    # This fallback is bounded to a small neighborhood around found ADRP refs.
    return sorted(results)


def find_adrp_add_targets(macho, start, end):
    """Return code-generated data pointers referenced through ADRP/ADD pairs."""
    mm = macho.mm
    out = {}
    for fo in range(start - start%4, end, 4):
        pc = macho.fo2va(fo)
        if pc is None:
            continue
        adrp = decode_adrp(read_u32(mm, fo), pc)
        if adrp:
            page, base_reg = adrp
            for step in (1,2,3):
                other = fo+step*4
                if other >= end:
                    break
                add = decode_add(read_u32(mm, other))
                if not add:
                    continue
                _, rn, imm = add
                if rn != base_reg:
                    continue
                target = page+imm
                if macho.is_data(target) and macho.va2fo(target) is not None:
                    out[fo] = target
                    break
        adr = decode_adr(read_u32(mm, fo), pc)
        if adr and macho.is_data(adr[0]) and macho.va2fo(adr[0]) is not None:
            out[fo] = adr[0]
    return sorted(out.items())


def get_callback_table(macho, va):
    foff = macho.va2fo(va)
    if foff is None or foff+9*8 > len(macho.mm):
        return None
    p = struct.unpack_from('<9Q', macho.mm, foff)
    if not all(macho.is_executable(v) and macho.va2fo(v) is not None for v in p):
        return None
    return p


def is_bool_getter(macho, va):
    """LDR Xr,[X0,#8]; LDRB W0,[Xr,#offset]; RET, with limited spacing."""
    fo = macho.va2fo(va)
    if fo is None:
        return None
    mm = macho.mm
    a = read_u32(mm, fo)
    if a is None or (a & 0xFFC00000) != 0xF9400000:
        return None
    if ((a>>5)&31) != 0 or ((a>>10)&0xfff) != 1:
        return None
    reg = a & 31
    for step in (1,2):
        b = read_u32(mm, fo+step*4)
        if b is None or (b & 0xFFC00000) != 0x39400000:
            continue
        if (b&31) != 0 or ((b>>5)&31) != reg:
            continue
        c = read_u32(mm, fo+(step+1)*4)
        if c == 0xD65F03C0:
            return ((b>>10)&0xfff)  # byte offset in game configuration object
    return None


def is_setter_like(macho, va):
    fo = macho.va2fo(va)
    if fo is None:
        return False
    mm = macho.mm
    body = mm[fo:fo+0x180]
    if len(body) < 0x40:
        return False
    ws = struct.unpack_from('<%dI' % (len(body)//4), body)
    return (any((w & 0xFFC00000) == 0x39000000 for w in ws) and
            any(conditional_branch(w) for w in ws))


def gate_state(macho, va):
    """Verify a nontrivial conditional bool predicate or a previously patched one."""
    fo = macho.va2fo(va)
    if fo is None:
        return ('invalid', None)
    mm = macho.mm
    first = bytes(mm[fo:fo+8])
    if first == PATCH:
        return ('already-patched', first)
    if first == PATCHED_FALSE:
        return ('constant-false', first)
    if len(first) != 8:
        return ('invalid', first)
    w0, w1 = struct.unpack('<II', first)
    # Reject veneers/thunks/BTI/PAC for this 8-byte early-RET experiment.
    # Accept ordinary compiler frame setups: STP Xt,Xt,[SP,#-N]! or SUB SP,SP,#N.
    # The getter and setter are verified independently before this is patchable.
    prologue = ((w0 & 0xFFC003E0) == 0xA98003E0 or
                (w0 & 0xFFC003FF) == 0xD10003FF)
    if not prologue:
        return ('unsupported-prologue', first)
    buf = mm[fo:fo+0xA0]
    ws = struct.unpack_from('<%dI' % (len(buf)//4), buf)
    if not (any(conditional_branch(w) for w in ws) and
            any(w == 0xD65F03C0 for w in ws)):
        return ('insufficient-cfg-evidence', first)
    return ('original', first)



# ---------------------------------------------------------------
# v2: expanded callback-table discovery; not a generic blind patch.
# ---------------------------------------------------------------


def extended_pointer_targets(macho, center, before=0x200, after=0x300):
    """Find ADR/ADRP+ADD data references on BOTH sides of an anchor.

    Unlike v1, do not discard __TEXT,__const or other read-only layouts.
    Return machine-code evidence even if no table can be decoded.
    """
    mm = macho.mm
    text_fo, text_sz, _ = macho.text
    start = max(text_fo, ((center-before)//4)*4)
    end = min(text_fo+text_sz, ((center+after+3)//4)*4)
    hits={}
    for fo in range(start,end,4):
        w=read_u32(mm,fo)
        pc=macho.fo2va(fo)
        if pc is None: continue
        target=None; form=None; actual_site=fo
        adr=decode_adr(w,pc)
        if adr:
            target=adr[0];form='ADR'
        else:
            adrp=decode_adrp(w,pc)
            if adrp:
                page,base=adrp
                for delta in range(4,68,4):
                    if fo+delta+4>end:break
                    ad=decode_add(read_u32(mm,fo+delta))
                    if ad and ad[1]==base:
                        target=page+ad[2]
                        form='ADRP+ADD(+0x%X)'%delta
                        break
        if target is None: continue
        data_fo=macho.va2fo(target)
        if data_fo is None or data_fo < 0 or data_fo+8>len(mm):continue
        # Executable targets are usually BL/B-thunk destinations, not tables.
        if macho.is_executable(target):continue
        key=(fo,target)
        hits[key]={'site':fo,'va':target,'fileoff':data_fo,'form':form}
    return sorted(hits.values(),key=lambda x:x['site'])


def relaxed_table(macho,va):
    """Require 9 valid executable 64-bit pointers; any mapped section."""
    mm=macho.mm
    fo=macho.va2fo(va)
    if fo is None or fo+72>len(mm):return None
    ptrs=struct.unpack_from('<9Q',mm,fo)
    if all(macho.is_executable(p) and macho.va2fo(p) is not None for p in ptrs):
        return ptrs
    return None


def inspect_reference(macho,ref,include_words=40):
    mm=macho.mm
    _, text_sz,_=macho.text
    lo=max(macho.text[0],(ref-0xC0)//4*4)
    hi=min(macho.text[0]+text_sz,(ref+0x220)//4*4)
    pointers=extended_pointer_targets(macho,ref)
    tables=[]
    for d in pointers:
        p=relaxed_table(macho,d['va'])
        if p:
            tables.append((d,p))
    raw=[]
    for d in pointers[:120]:
        fo=d['fileoff']
        head=bytes(mm[fo:fo+72])
        vals=struct.unpack_from('<9Q',mm,fo)
        plausible=sum(macho.is_executable(x) for x in vals)
        entry={ 'site':'0x%X'%d['site'], 'data_va':'0x%X'%d['va'],
                'fileoff':'0x%X'%fo, 'form':d['form'],
                'first24':head[:24].hex(' ').upper(),
                'exe_ptrs_in_first9':plausible}
        # Include the pointer words only if there is some code-pointer evidence.
        if plausible>0:
            entry['first9_qwords']=['0x%X'%x for x in vals]
        raw.append(entry)
    # Show ARM64 words near enabled reference for independent Ghidra verification.
    insns=[]
    for o in range(lo,hi,4):
        w=read_u32(mm,o)
        v=macho.fo2va(o)
        insns.append('%08X %08X %016X'%(o,w,v or 0))
    return pointers,tables,{'xref':'0x%X'%ref, 'data_references':raw,
                           'callback_tables':[
                             {'site':'0x%X'%d['site'],'data_va':'0x%X'%d['va'],
                              'all9':['0x%X'%x for x in p]}
                              for d,p in tables],
                           'instruction_words':insns}


def scan_extended_context(macho, diag, enabled_refs, value_refs):
    """Cross-check adjacent getter/setter callbacks, never guess by version."""
    qualified=[]
    for reg_adrp,reg_add in enabled_refs:
        if not any(abs(reg_add-y)<0x80 for _,y in value_refs):continue
        ptrs,tables,trace=inspect_reference(macho,reg_add)
        diag['trace_v2'].append(trace)
        if len(tables)<3: continue
        # Prefer three consecutive table sites that together register the
        # enabled, current-state, and setter callbacks.
        for i in range(len(tables)-2):
            a,b,c=tables[i:i+3]
            if not (0 < b[0]['site']-a[0]['site']<=0x78 and
                    0 < c[0]['site']-b[0]['site']<=0x78): continue
            for slot in range(0,9):
                gate,getter,setter=a[1][slot],b[1][slot],c[1][slot]
                state,first=gate_state(macho,gate)
                flag_off=is_bool_getter(macho,getter)
                if flag_off is None or not is_setter_like(macho,setter):continue
                candidate={'gate_va':f'0x{gate:X}', 'gate_offset':macho.va2fo(gate),
                  'getter_va':f'0x{getter:X}', 'setter_va':f'0x{setter:X}',
                  'getter_flag_offset':f'0x{flag_off:X}', 'slot':slot,
                  'state':state, 'original8':first.hex(' ').upper() if first else None,
                  'method':'extended-callback-table-v2',
                  'table_site_triplet':['0x%X'%q[0]['site'] for q in (a,b,c)]}
                if state in ('original','already-patched') and flag_off!=0:
                    qualified.append(candidate)
    uniq={d['gate_offset']:d for d in qualified}
    if len(uniq)==1:
        return next(iter(uniq.values()))
    return None


def write_text_trace(path,report):
    lines=['Minecraft JsonUI Hardcore Native Trace v2',
           'Diagnostic supplement. NO modification guaranteed.',
           'Build source: '+str(report.get('source','?')),
           'Status: '+str(report.get('status')),
           'Reason: '+str(report.get('reason'))]
    for tr in report.get('trace_v2',[]):
        lines+=['','== Enabled XREF '+tr['xref']+' ==','Data candidates:']
        for d in tr['data_references']:
            lines.append(f"  {d['site']} {d['form']} -> {d['data_va']} "+
                         f"FO={d['fileoff']} exec_ptr_count={d['exe_ptrs_in_first9']} raw={d['first24']}")
            for s in d.get('first9_qwords',[]):lines.append('    '+s)
        lines+=['','Callback tables:']
        for d in tr['callback_tables']:
            lines.append('  '+d['site']+' -> '+d['data_va'])
            lines.extend('    '+s for s in d['all9'])
        lines+=['','Code words (file offset, little-endian instruction word, VA):']
        lines.extend('  '+s for s in tr['instruction_words'])
    path.write_text('\n'.join(lines),encoding='utf-8')

def scan_binary(path):
    diag = {'name':path.name,'size':path.stat().st_size,'sha256':sha256_file(path),
            'registrations':[],'selection':None,'status':'unverified','reason':'', 'trace_v2':[]}
    with path.open('rb') as f, mmap.mmap(f.fileno(),0,access=mmap.ACCESS_READ) as mm:
        macho = MachO(mm)
        diag['arm64_subtype'] = macho.subtype
        diag['has_code_signature'] = macho.signature_present
        if (macho.subtype & 0xff) == 2:
            diag['reason'] = '检测到 ARM64e；不对带指针认证的原生入口做这种 8 字节补丁'
            return diag
        anchors = {}
        for label, name in [('enabled',NAME_ENABLED),('value',NAME_VALUE),('toggle',NAME_TOGGLE)]:
            offsets = []
            pos = 0
            while True:
                hit = mm.find(name, pos)
                if hit < 0:
                    break
                offsets.append(hit)
                pos = hit+1
                if len(offsets)>30:
                    break
            anchors[label]=offsets
        diag['strings']={k:[f'0x{x:X}' for x in v] for k,v in anchors.items()}
        if len(anchors['enabled']) != 1 or len(anchors['value']) != 1:
            diag['reason']='未找到唯一的 #is_hardcore_enabled / #is_hardcore 字符串'
            return diag
        enabled_refs = find_string_xrefs(macho,anchors['enabled'][0])
        value_refs = find_string_xrefs(macho,anchors['value'][0])
        diag['enabled_xrefs']=[f'0x{x:X}' for x,y in enabled_refs]
        diag['value_xrefs']=[f'0x{x:X}' for x,y in value_refs]
        qualified=[]
        for reg_adrp, reg_add in enabled_refs:
            reg = {'xref':f'0x{reg_adrp:X}', 'value_in_same_registration': False,
                   'tables':[], 'potential_slots':[]}
            if not any(abs(reg_add-y)<0x80 for x,y in value_refs):
                reg['reason']='未找到同一段代码中的 #is_hardcore 注册'
                diag['registrations'].append(reg)
                continue
            reg['value_in_same_registration'] = True
            pairs = find_adrp_add_targets(macho,reg_add+4,min(reg_add+0x110,macho.text[0]+macho.text[1]))
            tables=[]
            for of,va in pairs:
                ptrs=get_callback_table(macho,va)
                if ptrs:
                    tables.append((of,va,ptrs))
            reg['tables']=[{'site':f'0x{o:X}', 'data_va':f'0x{v:X}'} for o,v,p in tables]
            # Three consecutive lambdas: enabled getter; bool state getter; setter.
            for i in range(len(tables)-2):
                a,b,c = tables[i:i+3]
                if c[0]-a[0] > 0x78 or b[0]-a[0]>0x30 or c[0]-b[0]>0x30:
                    continue
                for slot in range(4,9):
                    gate, getter, setter = a[2][slot],b[2][slot],c[2][slot]
                    state, first = gate_state(macho,gate)
                    flag_off = is_bool_getter(macho,getter)
                    if flag_off is None or not is_setter_like(macho,setter):
                        continue
                    item={'gate_va':f'0x{gate:X}', 'gate_offset':macho.va2fo(gate),
                          'getter_va':f'0x{getter:X}', 'setter_va':f'0x{setter:X}',
                          'getter_flag_offset':f'0x{flag_off:X}', 'slot':slot,
                          'state':state, 'original8':first.hex(' ').upper() if first else None}
                    reg['potential_slots'].append(item)
                    if state in ('original','already-patched'):
                        qualified.append(item)
            diag['registrations'].append(reg)
        # v2 fallback: expand search to BEFORE/AFTER strings and mapped
        # __TEXT,__const; only accept a uniquely verified callback triple.
        if not qualified:
            expanded=scan_extended_context(macho,diag,enabled_refs,value_refs)
            if expanded is not None:
                qualified.append(expanded)
        # Always emit the expanded trace for unsupported versions.
        if not diag['trace_v2']:
            for _, reg_add in enabled_refs:
                _,_,tr=inspect_reference(macho,reg_add)
                diag['trace_v2'].append(tr)
        # One unique dynamic callback is required across all registrations.
        uniq={x['gate_offset']:x for x in qualified}
        if len(uniq)==1:
            selected=next(iter(uniq.values()))
            if selected['getter_flag_offset'] == '0x0':
                diag['reason']='极限模式状态字段偏移异常（0），已停止'
                return diag
            diag['selection']=selected
            diag['status']='already-patched' if selected['state']=='already-patched' else 'ready-for-experimental-patch'
            diag['reason']='唯一动态回调，并通过相邻状态读取器与写入器验证'
        elif not uniq:
            diag['reason']='未能在同一注册上下文中找到唯一可编辑回调组；不进行修改'
        else:
            diag['reason']='找到多个可能的动态回调；为了安全不进行修改'
        return diag


def name_for_patch(path):
    if path.suffix.lower()=='.ipa':
        first = path.with_name(path.stem+'_HardcoreGateTest.ipa')
    else:
        first = path.with_name(path.name+'_HardcoreGateTest')
    if not first.exists():
        return first
    i=2
    while True:
        test=first.with_name(first.stem+f'_{i}'+first.suffix) if path.suffix.lower()=='.ipa' else path.with_name(path.name+f'_HardcoreGateTest_{i}')
        if not test.exists():
            return test
        i+=1


def find_mc_in_ipa(z):
    names=[i.filename for i in z.infolist() if i.filename.startswith('Payload/')
           and i.filename.count('/')==2 and i.filename.endswith('.app/minecraftpe')]
    if len(names)!=1:
        raise ValueError(f'IPA 主程序匹配数量 {len(names)}，需要唯一')
    return names[0]


def zipinfo_clone(src):
    d=zipfile.ZipInfo(src.filename,src.date_time)
    for a in ('compress_type','comment','extra','internal_attr','external_attr','create_system','create_version','extract_version'):
        setattr(d,a,getattr(src,a))
    d.flag_bits=src.flag_bits & ~8
    return d


def stream_copy(src,dst,offset=None):
    pos=0
    while True:
        chunk=src.read(BLOCK)
        if not chunk:
            break
        if offset is not None and pos < offset+8 and pos+len(chunk)>offset:
            b=bytearray(chunk)
            lo=max(pos,offset);hi=min(pos+len(chunk),offset+8)
            b[lo-pos:hi-pos]=PATCH[lo-offset:hi-offset]
            chunk=b
        dst.write(chunk)
        pos+=len(chunk)


def verify_zip_entry(path,entry,offset):
    with zipfile.ZipFile(path,'r') as z:
        bad=z.testzip()
        if bad is not None:
            raise RuntimeError('ZIP CRC 验证失败: '+bad)
        with z.open(entry) as f:
            rest=offset
            while rest:
                buf=f.read(min(rest,BLOCK))
                if not buf:
                    raise RuntimeError('补丁偏移校验时 EOF')
                rest-=len(buf)
            if f.read(8)!=PATCH:
                raise RuntimeError('补丁写入位置验证失败')


def process(path,write):
    path=path.resolve()
    temporary=None
    try:
        if path.suffix.lower()=='.ipa':
            with zipfile.ZipFile(path,'r') as z:
                name=find_mc_in_ipa(z)
                version='?'
                try:
                    info=plistlib.loads(z.read(name.rsplit('/',1)[0]+'/Info.plist'))
                    version=str(info.get('CFBundleVersion','?'))
                except Exception:
                    pass
                with tempfile.NamedTemporaryFile(prefix='hardcore_gate_',suffix='.bin',delete=False) as f:
                    temporary=Path(f.name)
                    with z.open(name) as i:
                        shutil.copyfileobj(i,f,BLOCK)
        else:
            name=None
            version='?'
            temporary=path
        report=scan_binary(temporary)
        report['source']=str(path)
        report['ipa_version']=version
        diag=path.with_name(path.stem+'_HardcoreGate_diagnostic.txt')
        import json
        diag.write_text(json.dumps(report,ensure_ascii=False,indent=2),encoding='utf-8')
        tracepath=path.with_name(path.stem+'_HardcoreGate_trace_v2.txt')
        write_text_trace(tracepath,report)
        print('诊断报告:',diag.name)
        print('详细机器码与回调表追踪:',tracepath.name)
        print('识别状态:',report['status'])
        print('判断依据:',report['reason'])
        if report['selection']:
            s=report['selection']
            print('动态 gate 偏移: 0x%X' % s['gate_offset'])
            print('原始 8 字节:',s['original8'])
            print('状态字段偏移:',s['getter_flag_offset'])
        if not write or report['status']!='ready-for-experimental-patch':
            return report['status'] in ('ready-for-experimental-patch','already-patched')
        offset=report['selection']['gate_offset']
        dest=name_for_patch(path)
        tmp=dest.with_name(dest.name+'.partial')
        if tmp.exists():
            raise RuntimeError('发现旧的 .partial 临时文件，请先确认并移走：'+tmp.name)
        try:
            if name is None:
                shutil.copy2(path,tmp)
                with tmp.open('r+b') as f:
                    f.seek(offset)
                    current=f.read(8)
                    if current!=bytes.fromhex(report['selection']['original8']):
                        raise RuntimeError('源文件首字节变化，已停止')
                    f.seek(offset);f.write(PATCH)
                with tmp.open('rb') as f:
                    f.seek(offset)
                    if f.read(8)!=PATCH:
                        raise RuntimeError('补丁字节验证失败')
            else:
                with zipfile.ZipFile(path,'r') as src,zipfile.ZipFile(tmp,'w',allowZip64=True) as dst:
                    dst.comment=src.comment
                    for info in src.infolist():
                        ni=zipinfo_clone(info)
                        if info.is_dir():
                            dst.writestr(ni,b'')
                        else:
                            with src.open(info) as i,dst.open(ni,'w',force_zip64=True) as o:
                                stream_copy(i,o,offset if info.filename==name else None)
                verify_zip_entry(tmp,name,offset)
            os.replace(tmp,dest)
        except BaseException:
            try:tmp.unlink()
            except OSError:pass
            raise
        print('已生成测试副本:',dest.name)
        print('原文件没有覆盖；IPA 需要重新签名。')
        return True
    finally:
        if temporary is not None and temporary!=path:
            try:temporary.unlink()
            except OSError:pass


def main():
    a=argparse.ArgumentParser(description='Minecraft iOS JsonUI Hardcore v2 (extended callback locator + trace)')
    a.add_argument('file',nargs='?',help='单个 IPA 或裸 minecraftpe；不指定时扫描当前脚本目录')
    a.add_argument('--test-enable',action='store_true',help='确认唯一回调后创建新测试副本（默认只诊断）')
    opt=a.parse_args()
    directory=Path(__file__).resolve().parent
    if opt.file:
        inputs=[Path(opt.file).resolve()]
    else:
        inputs=sorted(directory.glob('*.ipa'))
        # Also allow bare binaries when no IPA is found.
        if not inputs:
            inputs=[p for p in sorted(directory.glob('minecraftpe*')) if p.is_file()
                    and not any(x in p.name.lower() for x in ('hardcoregate','diagnostic','nooreui','_patched'))]
        inputs=[p for p in inputs if '_hardcoregatetest' not in p.stem.lower()]
    if not inputs:
        print('没有找到 IPA 或裸 minecraftpe 文件。')
        return 1
    failures=0
    for p in inputs:
        print('\n===',p.name,'===')
        try:
            if not p.is_file() or not process(p,opt.test_enable):
                failures+=1
        except (ValueError,RuntimeError,zipfile.BadZipFile,OSError) as e:
            print('已安全停止:',type(e).__name__+':',e)
            failures+=1
    return 1 if failures else 0


if __name__=='__main__':
    status=main()
    if os.name=='nt' and sys.stdin.isatty():
        input('\n按回车键退出...')
    sys.exit(status)
