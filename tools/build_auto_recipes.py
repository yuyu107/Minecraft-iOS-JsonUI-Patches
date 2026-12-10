"""Maintainer tool: derive structural recipes from the validated reference binary.
No game executable is stored in the repository. Runtime uses stdlib only.
"""
import argparse
import json
import mmap
import struct
import sys
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'core'))
from relocation import Image, normalized
from native_gate_probe_v2 import find_string_xrefs
from profile_patch import digest

def build(source, profile_id='d384ca96'):
    profile=json.loads((ROOT/'profiles'/(profile_id+'.json')).read_text())
    if digest(source)!=profile['base_sha256']:raise ValueError('需要已验证的原始构建')
    with open(source,'rb') as file,mmap.mmap(file.fileno(),0,access=mmap.ACCESS_READ) as data:
        image=Image(data);m=image.macho
        anchor_names={'hardcore':['ore_hardcore_setter','json_hardcore_getter'],
                      'audio':['global_audio_id','settings_registry'],
                      'worldtypes':['template_guard','preset_getter','preset_setter_call','preset_setter'],
                      'waypoints':['template_guard','waypoints_native_api_call']}
        for module in profile['modules']:
            config=json.loads((ROOT/'modules'/module/'profiles'/(profile_id+'.json')).read_text())
            nodes={};addresses={};hooks=[];blocks=[]
            def node(offset):
                start,end=image.bounds(offset);key=hex(start)
                if key not in nodes:
                    size,sha=image.signature(start);raw=bytes(data[start:end]);norm=normalized(raw,m.fo2va(start))
                    # A fixed non-PC-relative substring is only a candidate locator;
                    # the complete function hash and dependencies decide acceptance.
                    longest=(0,0);run=0
                    for i in range(0,len(raw),4):
                        if raw[i:i+4]==norm[i:i+4]:
                            run+=4
                            if run>longest[1]:longest=(i+4-run,run)
                        else:run=0
                    pos,length=longest;length=min(length,48)
                    if length<4:raise ValueError('函数没有固定指令特征：'+key)
                    dependencies=[]
                    for at,kind,dest,other in image.pc_refs(start,size):
                        if kind!='branch':continue
                        dependencies.append({'site':at-start,'target':image.dependency(dest)})
                    nodes[key]={'size':size,'sha256':sha,'anchor_offset':pos,'anchor_hex':raw[pos:pos+length].hex(),
                                'dependencies':dependencies}
                    if length<12:
                        # Constant predicates are not unique byte signatures.
                        # Identify them through their callback table constructor.
                        va=m.fo2va(start);needle=struct.pack('<I',va&0xffffffff);choices=[]
                        for segment in m.segments:
                            if segment['name'] in ('__TEXT','__LINKEDIT'):continue
                            at=segment['fo'];limit=at+segment['fs']
                            while True:
                                at=data.find(needle,at,limit)
                                if at<0:break
                                if at%4==0 and at>=48 and at+8<=len(data) and struct.unpack_from('<Q',data,at)[0]&((1<<36)-1)==va:
                                    for a,b in find_string_xrefs(m,at-48):
                                        owner,stop=image.bounds(a)
                                        if owner!=start:choices.append((stop-owner,owner,a,b))
                                at+=4
                        if not choices:raise ValueError('短函数缺少唯一回调关系：'+key)
                        _,owner,a,b=max(choices);owner_key,_=node(owner)
                        nodes[key]['binding']={'node':owner_key,'site':a-owner,'other':b-owner,'kind':'page_add','slot':48}
                return key,start
            for anchor in profile['anchors']:
                if anchor['name'] in anchor_names[module]:node(anchor['offset'])
            for change in config['changes']:
                at=change['offset'];after=bytes.fromhex(change['after'])
                if profile['island']['start']<=at<profile['island']['end']:
                    definition=config['assembly'][change['name']]
                    code_size=len(after)-len(bytes.fromhex(definition['tail_hex']))
                    blocks.append({'name':change['name'],'relative':at-profile['island']['start'],
                                   'old_va':m.fo2va(at),'code_hex':after[:code_size].hex(),'tail_hex':definition['tail_hex']})
                    # Analyze the replacement code rather than the untouched BL run.
                    for i in range(0,code_size,4):
                        from relocation import target
                        word=struct.unpack_from('<I',after,i)[0]
                        if word&0x7c000000==0x14000000:
                            dest=target(word,m.fo2va(at)+i)
                            if not m.fo2va(profile['island']['start'])<=dest<m.fo2va(profile['island']['end']):
                                addresses.setdefault(str(dest),None)
                                fo=m.va2fo(dest)
                                if struct.unpack_from('<I',data,fo)[0]&0xfc000000!=0x14000000:node(fo)
                        elif word&0x9f000000==0x90000000:
                            from native_gate_probe_v2 import decode_adrp,decode_add
                            page,reg=decode_adrp(word,m.fo2va(at)+i)
                            for j in range(i+4,min(i+36,code_size),4):
                                add=decode_add(struct.unpack_from('<I',after,j)[0])
                                if add and add[1]==reg:addresses.setdefault(str(page+add[2]),None);break
                elif len(after)==8:
                    old=struct.unpack_from('<Q',data,at)[0]&((1<<36)-1);node(m.va2fo(old))
                    candidates=[]
                    for a,b in find_string_xrefs(m,at-48):
                        owner,end=image.bounds(a)
                        candidates.append((end-owner,owner,a,b))
                    if not candidates:raise ValueError('无法定位回调表构造引用')
                    _,owner,a,b=max(candidates);key,_=node(owner)
                    hooks.append({'name':change['name'],'kind':'pointer','table':{'node':key,'site':a-owner,'other':b-owner,'kind':'page_add'},
                                  'slot':48,'original_va':old,'replacement_relative':(struct.unpack('<Q',after)[0]&((1<<36)-1))-m.fo2va(profile['island']['start'])})
                    if config.get('selector_layout')=='independent-flat-presets-v1':
                        hooks[-1]['callback_dependencies']=[{'slot':slot,'target':image.dependency(struct.unpack_from('<Q',data,at-48+slot)[0]&((1<<36)-1))} for slot in (16,24,32,40)]
                    addresses.setdefault(str(old),{'node':node(m.va2fo(old))[0],'delta':m.va2fo(old)-image.bounds(m.va2fo(old))[0]})
                else:
                    key,owner=node(at)
                    from relocation import target
                    dest=target(struct.unpack('<I',after)[0],m.fo2va(at))
                    hooks.append({'name':change['name'],'kind':'branch','node':key,'delta':at-owner,
                                  'before':change['before'],'replacement_relative':dest-m.fo2va(profile['island']['start']),
                                  'opcode':struct.unpack('<I',after)[0]&0xfc000000})
            # Relate each external patch reference to an unchanged native function
            # or an address-generating instruction inside a verified function.
            for address,spec in list(addresses.items()):
                if spec is not None:continue
                va=int(address);fo=m.va2fo(va)
                if fo is not None and m.is_executable(va) and struct.unpack_from('<I',data,fo)[0]&0xfc000000!=0x14000000:
                    key,owner=node(fo);addresses[address]={'node':key,'delta':fo-owner};continue
                refs=[]
                for key in list(nodes):
                    owner=int(key,16)
                    for at,kind,dest,other in image.pc_refs(owner,nodes[key]['size']):
                        if dest==va:refs.append((nodes[key]['size'],key,at-owner,kind,None if other is None else other-owner))
                if not refs:raise ValueError('无法以原生引用验证外部地址：'+hex(va))
                _,key,site,kind,other=min(refs)
                addresses[address]={'node':key,'site':site,'kind':kind,'other':other}
            for key,spec in list(nodes.items()):
                if spec.get('binding'):continue
                needle=bytes.fromhex(spec['anchor_hex']);pos=m.text[0];limit=pos+m.text[1];matches=[]
                while True:
                    at=data.find(needle,pos,limit)
                    if at<0:break
                    pos=at+1;at-=spec['anchor_offset']
                    if at in image.starts and image.signature(at)==(spec['size'],spec['sha256']):matches.append(at)
                if len(matches)==1:continue
                va=m.fo2va(int(key,16));branch_refs=[]
                for parent in list(nodes):
                    if parent==key:continue
                    owner=int(parent,16)
                    for at,kind,dest,other in image.pc_refs(owner,nodes[parent]['size']):
                        if kind=='branch' and dest==va:branch_refs.append((nodes[parent]['size'],parent,at-owner))
                if branch_refs:
                    _,parent,site=max(branch_refs)
                    spec['binding']={'node':parent,'site':site,'kind':'branch','other':None}
                    continue
                needle=struct.pack('<I',va&0xffffffff);choices=[]
                for segment in m.segments:
                    if segment['name'] in ('__TEXT','__LINKEDIT'):continue
                    at=segment['fo'];limit=at+segment['fs']
                    while True:
                        at=data.find(needle,at,limit)
                        if at<0:break
                        if at%4==0 and at>=48 and at+8<=len(data) and struct.unpack_from('<Q',data,at)[0]&((1<<36)-1)==va:
                            for a,b in find_string_xrefs(m,at-48):
                                owner,stop=image.bounds(a)
                                if owner!=int(key,16):choices.append((stop-owner,owner,a,b))
                        at+=4
                if not choices:raise ValueError('相同函数缺少回调关系：'+key)
                _,owner,a,b=max(choices);owner_key,_=node(owner)
                spec['binding']={'node':owner_key,'site':a-owner,'other':b-owner,'kind':'page_add','slot':48}
            calls=sum(len(n['dependencies']) for n in nodes.values())
            for spec in nodes.values():
                grouped={}
                for dependency in spec['dependencies']:
                    identity=json.dumps(dependency['target'],sort_keys=True)
                    grouped.setdefault(identity,{'sites':[],'target':dependency['target']})['sites'].append(dependency['site'])
                spec['dependencies']=list(grouped.values())
            output={'schema':'jsonui-structural-recipe-v1','module':module,'reference_sha256':profile['base_sha256'],
                    'selector_layout':config.get('selector_layout'),
                    'old_island_va':m.fo2va(profile['island']['start']),'island_span':profile['island']['end']-profile['island']['start'],
                    'nodes':nodes,'addresses':addresses,'hooks':hooks,'blocks':blocks,'ios_runtime_tested':False}
            path=ROOT/'modules'/module/'auto_recipe.json';path.write_text(json.dumps(output,indent=2)+'\n')
            print(module,len(nodes),'functions',calls,'dependency checks',flush=True)

if __name__=='__main__':
    parser=argparse.ArgumentParser();parser.add_argument('reference_binary');parser.add_argument('--profile',default='d384ca96')
    args=parser.parse_args();build(args.reference_binary,args.profile)
