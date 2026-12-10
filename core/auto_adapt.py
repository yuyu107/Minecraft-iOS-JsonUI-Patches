"""Unknown-build relocation for structurally identical native implementations.

This is deliberately stricter than a fuzzy byte scan: full function signatures,
direct callees, callback-table relationships and code-island metadata must match.
It does not prove arbitrary computed control flow or gameplay semantics.
"""
import bisect
import hashlib
import json
import mmap
import struct
from pathlib import Path
from relocation import Image, relocate, target
from island_checks import incoming_references
from profile_patch import ROOT, digest, validate_changes


class Refused(ValueError): pass


def locate(image, nodes):
    found={};pending=dict(nodes)
    while pending:
        progress=False
        for key,spec in list(pending.items()):
            if spec.get('binding'):
                binding=spec['binding']
                if binding['node'] not in found:continue
                va=image.read_ref(found[binding['node']],binding)
                if 'slot' in binding:
                    table=image.macho.va2fo(va)
                    if table is None or table+binding['slot']+8>len(image.data):raise Refused('回调表越界')
                    pointer=struct.unpack_from('<Q',image.data,table+binding['slot'])[0]
                    if pointer>>63:raise Refused('暂不支持认证/绑定回调指针')
                    at=image.macho.va2fo(pointer&((1<<36)-1))
                else:at=image.macho.va2fo(va)
                candidates=[] if at is None else [at]
            else:
                needle=bytes.fromhex(spec['anchor_hex']);candidates=[]
                start,n,_=image.macho.text;pos=start
                while True:
                    at=image.data.find(needle,pos,start+n)
                    if at<0:break
                    pos=at+1;candidate=at-spec['anchor_offset']
                    if candidate%4==0 and candidate in image.starts_set:candidates.append(candidate)
            valid=[]
            for at in candidates:
                if image.bounds(at)[0]==at and image.signature(at)==(spec['size'],spec['sha256']):valid.append(at)
            if len(valid)!=1:raise Refused('完整函数结构不能唯一匹配 '+key+'（%d 个）'%len(valid))
            at=valid[0]
            for dependency in spec['dependencies']:
                for offset in dependency['sites']:
                    site=at+offset;word=struct.unpack_from('<I',image.data,site)[0]
                    if image.dependency(target(word,image.macho.fo2va(site)))!=dependency['target']:
                        raise Refused('原生调用关系变化：'+key+' +0x%X'%offset)
            found[key]=at;del pending[key];progress=True
        if not progress:raise Refused('回调定位关系存在循环或缺失')
    return found


def island(image, required, predictions):
    data=image.data;lo,n,_=image.macho.text;hi=lo+n
    def inspect(at):
        if at%4 or at-4<lo or at+required>hi:return None
        before=struct.unpack_from('<I',data,at-4)[0]
        if before&0xfc000000!=0x14000000:return None
        skip=target(before,image.macho.fo2va(at-4));first=struct.unpack_from('<I',data,at)[0]
        if first&0xfc000000!=0x94000000:return None
        trap=target(first,image.macho.fo2va(at))
        end=at
        while end+4<=hi:
            word=struct.unpack_from('<I',data,end)[0]
            if word&0xfc000000!=0x94000000 or target(word,image.macho.fo2va(end))!=trap:break
            end+=4
        if end-at<required or skip<image.macho.fo2va(end-1)+1:return None
        index=bisect.bisect_left(image.starts,at)
        if index<len(image.starts) and image.starts[index]<end:return None
        if any(p<end and at<p+size for p,size in image.data_in_code):return None
        return at,end
    candidates=[]
    for predicted in predictions:
        item=inspect(predicted)
        if item and item not in candidates:candidates.append(item)
    if not candidates:
        print('自动识别：正在搜索被分支跳过的代码区…',flush=True)
        for i,(word,) in enumerate(struct.iter_unpack('<I',data[lo:hi-hi%4])):
            if word&0xfc000000==0x14000000:
                item=inspect(lo+4*i+4)
                if item and item not in candidates:candidates.append(item)
        candidates.sort(key=lambda pair:pair[1]-pair[0],reverse=True)
    for start,end in candidates[:16]:
        print('自动识别：检查代码区引用 0x%X…'%start,flush=True)
        # Check the complete enclosing run, not only the bytes we overwrite.
        if not incoming_references(image.macho,start,end):return start,end
    raise Refused('没有通过元数据和静态引用检查的代码区')


def prepare(source, modules, audit_island=True):
    recipes=[]
    for module in modules:
        path=ROOT/'modules'/module/'auto_recipe.json'
        if not path.is_file():raise Refused(module+' 没有自动识别规则')
        recipes.append(json.loads(path.read_text(encoding='utf-8')))
    if not recipes:raise Refused('未选择原生模块')
    nodes={}
    for recipe in recipes:
        for key,value in recipe['nodes'].items():
            if key in nodes and nodes[key]!=value:raise Refused('模块函数规则冲突')
            nodes[key]=value
    with Path(source).open('rb') as file,mmap.mmap(file.fileno(),0,access=mmap.ACCESS_READ) as data:
        image=Image(data);image.starts_set=set(image.starts)
        print('自动识别：校验 %d 个完整函数及其直接调用关系…'%len(nodes),flush=True)
        found=locate(image,nodes)
        old_base=recipes[0]['old_island_va']
        if any(r['old_island_va']!=old_base for r in recipes):raise Refused('模块参考布局不一致')
        required=max(b['relative']+len(bytes.fromhex(b['code_hex']+b['tail_hex'])) for r in recipes for b in r['blocks'])
        shifts=sorted(image.macho.fo2va(at)-int(key,16)-0x100000000 for key,at in found.items())
        predicted_va=old_base+shifts[len(shifts)//2]
        predicted=image.macho.va2fo(predicted_va)
        if not audit_island:raise Refused('不允许跳过代码区检查后生成可应用补丁')
        start,end=island(image,required,[] if predicted is None else [predicted])
        new_base=image.macho.fo2va(start);configs={}
        for recipe in recipes:
            def address(va):
                if old_base<=va<old_base+recipe['island_span']:return new_base+va-old_base
                spec=recipe['addresses'].get(str(va))
                if spec is None:raise Refused('外部地址缺少原生引用证明：0x%X'%va)
                owner=found[spec['node']]
                if 'delta' in spec:return image.macho.fo2va(owner+spec['delta'])
                return image.read_ref(owner,spec)
            changes=[]
            def add(name,at,after):
                changes.append({'name':name,'offset':at,'before':bytes(data[at:at+len(after)]).hex(),'after':after.hex()})
            for block in recipe['blocks']:
                at=start+block['relative'];code=relocate(bytes.fromhex(block['code_hex']),block['old_va'],image.macho.fo2va(at),address)
                add(block['name'],at,code+bytes.fromhex(block['tail_hex']))
            for hook in recipe['hooks']:
                destination=new_base+hook['replacement_relative']
                if hook['kind']=='pointer':
                    binding=hook['table'];table=image.macho.va2fo(image.read_ref(found[binding['node']],binding))
                    if table is None:raise Refused('回调表不在映射区')
                    at=table+hook['slot'];value=struct.unpack_from('<Q',data,at)[0];mask=(1<<36)-1
                    if value>>63 or value&mask!=address(hook['original_va']):raise Refused('回调指针与原生函数关系不符')
                    for dependency in hook.get('callback_dependencies',[]):
                        pointer=struct.unpack_from('<Q',data,table+dependency['slot'])[0]
                        if pointer>>63 or image.dependency(pointer&mask)!=dependency['target']:
                            raise Refused('独立预设回调复制/析构结构发生变化')
                    if destination>mask:raise Refused('回调地址超出支持范围')
                    add(hook['name'],at,struct.pack('<Q',(value&~mask)|destination))
                else:
                    at=found[hook['node']]+hook['delta'];delta=destination-image.macho.fo2va(at)
                    if delta%4 or not -(1<<27)<=delta<(1<<27):raise Refused('入口跳转超出范围')
                    add(hook['name'],at,struct.pack('<I',hook['opcode']|((delta//4)&0x3ffffff)))
            configs[recipe['module']]={'profile':'auto-'+(image.uuid or 'unknown')[:8], 'module':recipe['module'],
                                      'selector_layout':recipe.get('selector_layout'), 'changes':sorted(changes,key=lambda c:c['offset'])}
        all_changes=[c for config in configs.values() for c in config['changes']]
        validate_changes(all_changes,len(data))
        fingerprint=digest(source)
        profile={'id':'auto-'+(image.uuid or fingerprint)[:8],'uuid':image.uuid or '', 'size':len(data),
                 'base_sha256':fingerprint,'modules':list(configs),'anchors':[], '_configs':configs,
                 'automatic':True}
        report={'schema':'jsonui-auto-audit-v1','status':'recognized','base_sha256':fingerprint,
                'uuid':image.uuid,'modules':list(configs),'function_count':len(nodes),
                'direct_call_checks':sum(len(d['sites']) for n in nodes.values() for d in n['dependencies']),
                'functions':found,'island':[start,end],'ios_runtime_tested':False,
                'scope':'structurally identical implementations; direct dependencies only; static island checks'}
        return profile,report
