"""Conservative AArch64 prefix equivalence; standard library only.

Recognizes selected integer instructions. Unknown instructions reject. Memory
offsets, widths, comparison and branch kinds remain part of the trace.
This is bounded structural validation, not full-function semantic proof.
"""
import struct

def trace(blob):
    regs={i:('arg',i) for i in range(31)}
    regs[31]=('zero',)
    events=[];flags=None
    for (w,) in struct.iter_unpack('<I',blob):
        rd=w&31;rn=(w>>5)&31;rm=(w>>16)&31
        # Unsigned immediate LDR/STR integer only.
        if w&0x3B000000==0x39000000:
            size=1<<((w>>30)&3);op=(w>>22)&3
            if op not in (0,1):return None
            addr=('mem',regs[rn],((w>>10)&4095)*size,size)
            if op==1:regs[rd]=addr;events.append(('load',addr))
            else:events.append(('store',addr,regs[rd]))
        elif w&0x7F000000==0x11000000:
            val=('add',regs[rn],((w>>10)&4095)<<(12 if w&(1<<22) else 0))
            regs[rd]=val;events.append(val)
        elif w&0x7F00001F==0x7100001F:
            flags=('cmp',regs[rn],((w>>10)&4095)<<(12 if w&(1<<22) else 0));events.append(flags)
        elif w&0x7FE00C00==0x1A800000:
            regs[rd]=('select',regs[rn],regs[rm],(w>>12)&15,flags)
            events.append(regs[rd])
        elif w&0x7E000000==0x34000000:
            events.append(('cb',bool(w&(1<<24)),bool(w&(1<<31)),regs[rd]))
        else:return None
    return events

def setter_matches(role,reference,actual):
    # Prologues must retain the known ABI and stack layout. Register allocation
    # is normalized only inside the non-calling controller-selection prefix.
    n=52
    if reference[:16]!=actual[:16]:return False
    a=trace(reference[16:n]);b=trace(actual[16:n])
    return a is not None and a==b
