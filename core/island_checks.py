"""Additional static reference checks for a shared existing code island.

No disassembler dependency. These are conservative static checks, not a proof
against arbitrary computed indirect control flow.
"""
import struct

def signed(v,bits):
    return (v^(1<<(bits-1)))-(1<<(bits-1))

def incoming_references(macho,start,end):
    mm=macho.mm;fo,n,va=macho.text;lo=macho.fo2va(start);hi=macho.fo2va(end-1)+1
    found=[]
    for i,(w,) in enumerate(struct.iter_unpack('<I',mm[fo:fo+n-n%4])):
        site=fo+4*i
        if start<=site<end:continue
        pc=va+4*i;target=None;kind=None
        if w&0x7C000000==0x14000000:
            target=pc+4*signed(w&0x3ffffff,26);kind='B/BL'
        elif w&0xFF000010==0x54000000 or w&0x7E000000==0x34000000:
            target=pc+4*signed((w>>5)&0x7ffff,19);kind='conditional'
        elif w&0x7E000000==0x36000000:
            target=pc+4*signed((w>>5)&0x3fff,14);kind='test-bit'
        elif w&0x9F000000==0x10000000:
            target=pc+signed((((w>>5)&0x7ffff)<<2)|((w>>29)&3),21);kind='ADR'
        elif w&0x3B000000==0x18000000:
            target=pc+4*signed((w>>5)&0x7ffff,19);kind='literal'
        elif w&0x9F000000==0x90000000:
            page=(pc&~4095)+(signed((((w>>5)&0x7ffff)<<2)|((w>>29)&3),21)<<12)
            if (lo&~4095)<=page<=(hi-1)&~4095:
                # A page reference is conservatively rejected even when the
                # later address calculation might point elsewhere on the page.
                found.append((site,'ADRP-to-island-page',page))
        if target is not None and lo<=target<hi:found.append((site,kind,target))
        if len(found)>=16:return found
    # DYLD_CHAINED_PTR_64 rebases use the low 36 address bits. Inspect mapped
    # non-__TEXT segments at both possible 4-byte alignments.
    mask=(1<<36)-1
    for seg in macho.segments:
        if seg['name']=='__TEXT' or not seg['fs']:continue
        a=seg['fo'];b=min(a+seg['fs'],len(mm))
        for align in (0,4):
            x=a+align;length=((b-x)//8)*8
            if length<=0:continue
            for i,(w,) in enumerate(struct.iter_unpack('<Q',mm[x:x+length])):
                if not w>>63 and lo<=(w&mask)<hi:
                    found.append((x+i*8,'mapped-rebase-or-pointer',w&mask))
                    if len(found)>=16:return found
    return found
