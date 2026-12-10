"""Conservative ARM64 structural relocation, stdlib only.

Only PC-relative addresses change. Register allocation, stack layout, memory
offsets, instruction count and internal branch layout must remain identical.
"""
import bisect
import hashlib
import struct
from native_gate_probe_v2 import MachO, decode_adrp, decode_add, signed


def target(word, pc):
    if word & 0x7c000000 == 0x14000000:
        return pc + 4*signed(word & 0x3ffffff,26)
    if word & 0x9f000000 == 0x10000000:
        return pc + signed((((word>>5)&0x7ffff)<<2)|((word>>29)&3),21)
    if word & 0x3b000000 == 0x18000000:
        return pc + 4*signed((word>>5)&0x7ffff,19)
    return None


def normalized(blob, va):
    if len(blob)%4: raise ValueError('函数指令未对齐')
    words=list(struct.unpack('<%dI'%(len(blob)//4),blob))
    result=list(words)
    for i,word in enumerate(words):
        pc=va+i*4
        if word & 0x7c000000 == 0x14000000:
            dest=target(word,pc)
            if not va<=dest<va+len(blob):result[i]=word&0xfc000000
        elif word & 0x9f000000 == 0x90000000:
            result[i]=word&0x9f00001f
            register=word&31
            for j in range(i+1,min(i+9,len(words))):
                follow=words[j];add=decode_add(follow)
                if add and add[1]==register:
                    result[j]=follow&~0x3ffc00;break
                if follow&0xffc00000==0xf9400000 and (follow>>5)&31==register:
                    result[j]=follow&~0x3ffc00;break
                if follow&0x9f000000==0x90000000 and follow&31==register:break
                # Conservatively stop when the page register may be overwritten.
                if follow&31==register:break
        elif word & 0x9f000000 == 0x10000000:
            if not va<=target(word,pc)<va+len(blob):result[i]=word&0x9f00001f
        elif word & 0x3b000000 == 0x18000000:
            if not va<=target(word,pc)<va+len(blob):result[i]=word&~0xffffe0
    return struct.pack('<%dI'%len(result),*result)


class Image:
    def __init__(self, data):
        self.data=data;self.macho=MachO(data);self.cache={}
        p=32;starts=None;self.data_in_code=[];self.uuid=None
        symtab=None;indirect=None;stub_sections=[];self.imports={}
        for _ in range(struct.unpack_from('<I',data,16)[0]):
            cmd,size=struct.unpack_from('<II',data,p)
            if cmd==0x1b:self.uuid=bytes(data[p+8:p+24]).hex()
            if cmd==2:symtab=struct.unpack_from('<4I',data,p+8)
            if cmd==0xb:indirect=struct.unpack_from('<II',data,p+56)
            if cmd==0x19:
                count=struct.unpack_from('<I',data,p+64)[0]
                for i in range(count):
                    section=struct.unpack_from('<16s16sQQIIIIIIII',data,p+72+i*80)
                    if section[8]&255==8:stub_sections.append(section)
            if cmd==0x2c and struct.unpack_from('<I',data,p+16)[0]:raise ValueError('主程序仍被加密')
            if cmd in (0x26,0x29):
                off,n=struct.unpack_from('<II',data,p+8)
                if off+n>len(data):raise ValueError('Mach-O 元数据越界')
                if cmd==0x26:
                    va=next(s['va'] for s in self.macho.segments if s['name']=='__TEXT')
                    q=off;starts=[]
                    while q<off+n:
                        value=0;shift=0
                        while True:
                            if q>=off+n or shift>=64:raise ValueError('函数入口表损坏')
                            b=data[q];q+=1;value|=(b&127)<<shift;shift+=7
                            if b<128:break
                        if not value:break
                        va+=value;fo=self.macho.va2fo(va)
                        if fo is not None and self.macho.is_executable(va):starts.append(fo)
                else:
                    if n%8:raise ValueError('data-in-code 元数据损坏')
                    self.data_in_code.extend(struct.unpack_from('<IHH',data,q)[:2] for q in range(off,off+n,8))
            p+=size
        if not starts or len(starts)!=len(set(starts)):raise ValueError('缺少可靠的函数入口表')
        self.starts=sorted(starts)
        if symtab and indirect:
            symoff,nsyms,stroff,strsize=symtab;indoff,nind=indirect
            if symoff+nsyms*16>len(data) or stroff+strsize>len(data) or indoff+nind*4>len(data):raise ValueError('符号表越界')
            for section in stub_sections:
                va,size,reserved,step=section[2],section[3],section[9],section[10]
                if not step or size%step:raise ValueError('导入跳板表无效')
                for index in range(size//step):
                    if reserved+index>=nind:raise ValueError('间接符号索引越界')
                    symbol=struct.unpack_from('<I',data,indoff+(reserved+index)*4)[0]
                    if symbol&0xc0000000:continue
                    if symbol>=nsyms:raise ValueError('符号索引越界')
                    nameoff=struct.unpack_from('<I',data,symoff+symbol*16)[0]
                    if nameoff>=strsize:raise ValueError('符号名称越界')
                    stop=data.find(b'\0',stroff+nameoff,stroff+strsize)
                    if stop<0:raise ValueError('符号名称不完整')
                    self.imports[va+index*step]=bytes(data[stroff+nameoff:stop]).decode('utf-8')

    def bounds(self, offset):
        i=bisect.bisect_right(self.starts,offset)-1
        if i<0 or i+1>=len(self.starts):raise ValueError('无法确定完整函数边界')
        start,end=self.starts[i:i+2]
        if not start<=offset<end or end-start>2*1024*1024:raise ValueError('函数边界异常')
        return start,end

    def signature(self, offset):
        start,end=self.bounds(offset)
        if start not in self.cache:
            raw=bytes(self.data[start:end]);norm=normalized(raw,self.macho.fo2va(start))
            self.cache[start]=(len(raw),hashlib.sha256(norm).hexdigest())
        return self.cache[start]

    def resolve_branch(self, va):
        seen=set()
        for _ in range(8):
            fo=self.macho.va2fo(va)
            if va in self.imports:return fo
            if fo is None or not self.macho.is_executable(va) or va in seen:raise ValueError('原生分支目标非法：0x%X'%va)
            seen.add(va);word=struct.unpack_from('<I',self.data,fo)[0]
            if word&0xfc000000!=0x14000000:return fo
            va=target(word,va)
        raise ValueError('跳板链过长')

    def dependency(self, va):
        resolved=self.resolve_branch(va);destination=self.macho.fo2va(resolved)
        if destination in self.imports:return {'kind':'import','symbol':self.imports[destination]}
        owner,_=self.bounds(resolved);n,sha=self.signature(resolved)
        return {'kind':'function','entry':resolved-owner,'size':n,'sha256':sha}

    def pc_refs(self, start, size):
        result=[]
        for at in range(start,start+size,4):
            word=struct.unpack_from('<I',self.data,at)[0];pc=self.macho.fo2va(at)
            if word&0x7c000000==0x14000000:
                dest=target(word,pc)
                if not self.macho.fo2va(start)<=dest<self.macho.fo2va(start)+size:
                    result.append((at,'branch',dest,None))
            elif word&0x9f000000==0x90000000:
                page,reg=decode_adrp(word,pc)
                for other in range(at+4,min(at+36,start+size),4):
                    w=struct.unpack_from('<I',self.data,other)[0];add=decode_add(w)
                    if add and add[1]==reg:
                        result.append((at,'page_add',page+add[2],other));break
                    if w&0x9f000000==0x90000000 and w&31==reg:break
                    if w&31==reg:break
        return result

    def read_ref(self, start, spec):
        at=start+spec['site'];pc=self.macho.fo2va(at)
        word=struct.unpack_from('<I',self.data,at)[0]
        if spec['kind']=='branch':return target(word,pc)
        page,reg=decode_adrp(word,pc)
        add=decode_add(struct.unpack_from('<I',self.data,start+spec['other'])[0])
        if add is None or add[1]!=reg:raise ValueError('地址引用结构已变化')
        return page+add[2]


def relocate(blob, old_va, new_va, resolve):
    words=list(struct.unpack('<%dI'%(len(blob)//4),blob));result=list(words)
    for i,word in enumerate(words):
        oldpc=old_va+4*i;pc=new_va+4*i
        if word&0x7c000000==0x14000000:
            dest=target(word,oldpc)
            if old_va<=dest<old_va+len(blob):continue
            delta=resolve(dest)-pc
            if delta%4 or not -(1<<27)<=delta<(1<<27):raise ValueError('重定位分支超出范围')
            result[i]=(word&0xfc000000)|((delta//4)&0x3ffffff)
        elif word&0x9f000000==0x90000000:
            page,reg=decode_adrp(word,oldpc);found=False
            for j in range(i+1,min(i+9,len(words))):
                add=decode_add(words[j])
                if add and add[1]==reg:
                    dest=resolve(page+add[2]);delta=((dest&~4095)-(pc&~4095))//4096
                    if not -(1<<20)<=delta<(1<<20):raise ValueError('ADRP 超出范围')
                    imm=delta&0x1fffff
                    result[i]=(word&0x9f00001f)|((imm&3)<<29)|((imm>>2)<<5)
                    if words[j]&(1<<22):raise ValueError('不支持 shifted ADD 重定位')
                    result[j]=(words[j]&~0x3ffc00)|((dest&4095)<<10);found=True;break
            if not found:raise ValueError('补丁含未识别的 ADRP 配对')
    return struct.pack('<%dI'%len(result),*result)
