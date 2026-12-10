#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""One entry point, independently maintained iOS JSON UI modules. Python 3.8+."""
import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import uuid
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT/'core'))
from profile_patch import try_apply, identify, set_automatic, plan as validate_profile
from auto_adapt import prepare as prepare_automatic
from ipa_resources import IPA
from embedded_ui import merge_ui
from flat_presets_ui import configure as configure_flat_presets
FEATURES = [('hardcore', '极限模式'), ('audio', '在线音频'),
            ('flat', '超平坦预设选择'), ('old', '旧版世界选择'), ('waypoints', '玩家路径点')]
ORDER = ['hardcore', 'audio', 'worldtypes', 'waypoints']
SCHEMA = 'ios-jsonui-suite-v1'

def digest(path):
    h = hashlib.sha256()
    with Path(path).open('rb') as f:
        for b in iter(lambda: f.read(4*1024*1024), b''): h.update(b)
    return h.hexdigest()

def read_json(path):
    return json.loads(Path(path).read_text(encoding='utf-8-sig'))

def write_json(path, value):
    Path(path).write_text(json.dumps(value, ensure_ascii=False, indent=2)+'\n', encoding='utf-8')

def parse_features(text):
    if text.strip().lower() in ('all', '全部'): return [f for f, _ in FEATURES]
    if text.strip().lower() in ('none', '无'): return []
    result = set()
    for token in text.replace('，', ',').replace(' ', ',').split(','):
        if not token: continue
        if token.isdigit() and 1 <= int(token) <= len(FEATURES): token = FEATURES[int(token)-1][0]
        if token not in dict(FEATURES): raise ValueError('未知模块：'+token)
        result.add(token)
    return [f for f, _ in FEATURES if f in result]

def modules_for(features):
    return [m for m in ORDER if m in features or (m == 'worldtypes' and {'flat', 'old'} & set(features))]

def build_pack(features, output, separate_presets=True):
    """Compose selected assets, merging the two world-section definitions explicitly."""
    files = {}
    for module in modules_for(features):
        assets = ROOT/'modules'/module/'assets'
        if assets.exists():
            for p in assets.rglob('*.json'):
                rel = p.relative_to(assets).as_posix()
                if rel == 'ui/_ui_defs.json': continue
                if rel in files: raise ValueError('资源路径冲突：'+rel)
                files[rel] = read_json(p)
    world = 'ui/settings_sections/world_section.json'
    bridge = 'ui/waypoints_module6_bridge.json'
    if world in files:
        key = 'world_type_dropdown_content@settings_common.option_radio_dropdown_group'
        radios = files[world][key]['$radio_buttons']
        filtered = []
        for item in radios:
            name = next(iter(item))
            if name.startswith('old_world_type') and 'old' not in features: continue
            if name.startswith('flat_preset_') and 'flat' not in features: continue
            filtered.append(item)
        if 'flat' not in features:
            filtered.append({'flat_world_type_toggle@settings_common.radio_with_label': {
                '$toggle_state_binding_name':'#world_type_radio_flat', '$radio_label_text':'generator.flat'}})
        files[world][key]['$radio_buttons'] = filtered
        if bridge in files:
            files[world].update({k:v for k,v in files.pop(bridge).items() if k != 'namespace'})
    configure_flat_presets(files,features,separate_presets)
    # Explicit namespaced definitions, with controls loaded before the consuming page.
    paths = sorted(files, key=lambda p: ('controls' not in p, p))
    files['ui/_ui_defs.json'] = {'ui_defs': paths}
    seed = ','.join(features)
    files['manifest.json'] = {'format_version':2, 'header': {
        'name':'JSON UI 整合 · '+(' / '.join(dict(FEATURES)[f] for f in features) or '无界面模块'),
        'description':'由 iOS JSON UI 模块工具生成；停用旧测试包，保留本包。',
        'uuid':str(uuid.uuid5(uuid.NAMESPACE_URL, 'jsonui-suite/header/'+seed)),
        'version':[1,4,0], 'min_engine_version':[1,21,0]},
        'modules':[{'type':'resources','uuid':str(uuid.uuid5(uuid.NAMESPACE_URL,'jsonui-suite/module/'+seed)), 'version':[1,4,0]}]}
    with zipfile.ZipFile(output, 'w', zipfile.ZIP_DEFLATED) as z:
        for name, data in files.items(): z.writestr(name, json.dumps(data, ensure_ascii=False, separators=(',', ':')))

def validate_changes(changes, size):
    end = 0
    for c in sorted(changes, key=lambda c:c['offset']):
        at = c['offset']; before = bytes.fromhex(c['before']); after = bytes.fromhex(c['after'])
        if at < end or at < 0 or not before or len(before) != len(after) or at+len(before) > size:
            raise ValueError('回退记录包含非法或重叠区域')
        end = at+len(before)

def write_changes(path, changes, reverse=False):
    validate_changes(changes, Path(path).stat().st_size)
    with Path(path).open('r+b') as f:
        for c in changes:
            old, new = (c['after'], c['before']) if reverse else (c['before'], c['after'])
            a, b = bytes.fromhex(old), bytes.fromhex(new)
            f.seek(c['offset'])
            if f.read(len(a)) != a: raise ValueError('模块字节与回退记录不符')
            f.seek(c['offset']); f.write(b)

def restore_base(source, manifest, dest):
    r = read_json(manifest)
    if r.get('schema') != SCHEMA or digest(source) != r['output_sha256']:
        raise ValueError('输入与整合工具回退记录不匹配；请使用原始主程序或对应的记录')
    shutil.copy2(source, dest)
    for record in reversed(r['modules']): write_changes(dest, record['changes'], reverse=True)
    if digest(dest) != r['base_sha256']: raise ValueError('还原基底哈希不符')
    return r

def invoke_backend(module, source, output, log):
    backend = ROOT/'modules'/module/'backend.py'
    args = [sys.executable, '-u', str(backend), str(source), '--output', str(output)]
    if module == 'hardcore': args.append('--apply')
    print('正在处理：'+module+'（结构检查可能需要几十秒）', flush=True)
    env = dict(os.environ, PYTHONIOENCODING='utf-8', PYTHONUTF8='1')
    try:
        profiled = try_apply(module, source, output)
    except (OSError, ValueError, KeyError) as error:
        log.write(module+' profile refused: '+str(error)+'\n'); log.flush()
        raise
    if profiled:
        log.write('Profile backend: '+module+'\n'); log.flush()
    else:
        result = subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, encoding='utf-8', errors='replace', env=env)
        log.write(result.stdout); log.flush()
        if result.returncode or not output.is_file():
            raise ValueError(module+' 模块拒绝应用：\n'+result.stdout[-2500:])
    suffix = '_WAYPOINTS_UNDO.json' if module == 'waypoints' else '_UNDO.json'
    record = read_json(str(output)+suffix)
    changes = record.get('changes', record.get('patches'))
    validate_changes(changes, source.stat().st_size)
    if source.stat().st_size != output.stat().st_size: raise ValueError('模块改变了主程序大小')
    # Verify all output bytes against exactly the declared changes.
    with source.open('rb') as a, output.open('rb') as b:
        pos = 0
        for old in iter(lambda:a.read(4*1024*1024), b''):
            expected = bytearray(old)
            for c in changes:
                at=c['offset']; raw=bytes.fromhex(c['after']); lo=max(pos,at); hi=min(pos+len(old),at+len(raw))
                if lo < hi: expected[lo-pos:hi-pos] = raw[lo-at:hi-at]
            if expected != b.read(len(old)): raise ValueError('模块出现未声明的修改')
            pos += len(old)
    record_out = {'id':module, 'changes':changes, 'backend_sha256':digest(backend)}
    if record.get('selector_layout'):record_out['selector_layout']=record['selector_layout']
    if record.get('automatic'):
        record_out.update(profile=record['profile'],automatic=True,
                          engine_sha256=digest(ROOT/'core/auto_adapt.py'),
                          recipe_sha256=digest(ROOT/'modules'/module/'auto_recipe.json'))
    elif record.get('profile'):
        record_out.update(profile=record['profile'], engine_sha256=digest(ROOT/'core/profile_patch.py'),
                          profile_sha256=digest(ROOT/'modules'/module/'profiles'/(record['profile']+'.json')))
    return record_out

def extract_input(source, dest):
    if source.suffix.lower() != '.ipa': shutil.copy2(source, dest); return None
    with zipfile.ZipFile(source) as z:
        entries=[n for n in z.namelist() if n.startswith('Payload/') and n.count('/') == 2 and n.endswith('.app/minecraftpe')]
        if len(entries) != 1: raise ValueError('IPA 中找不到唯一的 minecraftpe')
        with z.open(entries[0]) as src, dest.open('wb') as dst: shutil.copyfileobj(src,dst)
        os.chmod(dest,0o755)
        return entries[0]

def run(source, features, output, previous=None, remove=None, restore=False, ui_mode='auto', target_pack='vanilla', auto_adapt=True, probe_only=False):
    set_automatic()
    source=Path(source).resolve(); output=Path(output).resolve()
    if not source.is_file(): raise ValueError('输入文件不存在')
    if output.exists(): raise ValueError('输出目录已存在，请更换目录或移走旧结果')
    embedded = ui_mode == 'embedded' or (ui_mode == 'auto' and source.suffix.lower() == '.ipa')
    if embedded and source.suffix.lower() != '.ipa':
        raise ValueError('包体内置模式需要 IPA 输入；主程序输入请使用 --ui-mode pack')
    if source.suffix.lower() == '.ipa':
        with zipfile.ZipFile(source) as check:
            if 'JSONUI_PATCH_INFO.json' in check.namelist():
                raise ValueError('这是已经内置修改的 IPA。改选请重新提供原始 IPA；主程序可使用配套 UNDO.json 改选。')
        if previous or remove is not None or restore:
            raise ValueError('IPA 改选请使用原始 IPA 重新选择模块；--manifest/--remove/--restore 用于输出的 minecraftpe。')
    if previous is None and source.suffix.lower() != '.ipa':
        auto=source.parent/'UNDO.json'
        if auto.is_file() and read_json(auto).get('schema') == SCHEMA: previous=auto
    output.parent.mkdir(parents=True,exist_ok=True)
    # Commit a complete result directory only after every selected module succeeds.
    with tempfile.TemporaryDirectory(prefix='.jsonui_work_',dir=output.parent) as tmp:
        work=Path(tmp); current=work/'base'; entry=None
        if previous:
            prior=restore_base(source,previous,current)
            if remove is not None: features=[f for f in prior['features'] if f not in remove]
        else:
            if remove is not None or restore: raise ValueError('移除/恢复需要本工具的 UNDO.json')
            entry=extract_input(source,current)
        if restore: features=[]
        if features is None: raise ValueError('未选择模块')
        base_sha=digest(current); records=[]
        result_dir=work/'result'; result_dir.mkdir()
        logpath=work/'backend.log'
        try:
            audit=None
            selected=modules_for(features)
            # Preserve the established legacy backend for its known original.
            legacy='5818a8af4a924831548adc097bbacd137b13c2d3fa47286a463b0244ce708353'
            if selected and auto_adapt and current.stat().st_size>32 and identify(current) is None and base_sha!=legacy:
                try:
                    automatic,audit=prepare_automatic(current,selected)
                    set_automatic(automatic)
                except ValueError as error:
                    audit={'schema':'jsonui-auto-audit-v1','status':'refused','reason':str(error),
                           'base_sha256':base_sha,'modules':selected,'ios_runtime_tested':False}
                    print('自动识别停止：'+str(error),flush=True)
                    if probe_only:
                        pass
                    else:
                        print('尝试保留的旧后端；其原有检查仍然生效。',flush=True)
                write_json(result_dir/'AUTO_ADAPT.json',audit)
            if probe_only:
                if audit is None:
                    known=identify(current)
                    if known:validate_profile(current,known['modules'][0],known)
                    audit={'schema':'jsonui-auto-audit-v1','status':'known-profile' if known else 'not-probed',
                           'profile':known['id'] if known else None,'base_sha256':base_sha,
                           'modules':selected,'ios_runtime_tested':False}
                output.mkdir();write_json(output/'AUTO_ADAPT.json',audit)
                print('仅识别完成，未修改主程序：'+str(output),flush=True)
                return output
            with logpath.open('w',encoding='utf-8') as log:
                for i,module in enumerate(modules_for(features)):
                    nxt=work/('step'+str(i))
                    record=invoke_backend(module,current,nxt,log); records.append(record)
                    # Refuse accidental cross-module overlap, rather than relying only on execution order.
                    all_changes=[c for r in records for c in r['changes']]
                    validate_changes(all_changes,current.stat().st_size)
                    current.unlink(); current=nxt
            shutil.move(str(current),str(result_dir/'minecraftpe'))
            out_sha=digest(result_dir/'minecraftpe')
            write_json(result_dir/'UNDO.json',{'schema':SCHEMA,'tool_version':'1.4.0-test1','source':source.name,
                'source_ipa_entry':entry,'base_sha256':base_sha,'output_sha256':out_sha,
                'features':features,'modules':records,'ios_runtime_tested':False})
            separate_presets=not any(r['id']=='worldtypes' and r.get('selector_layout')!='independent-flat-presets-v1' for r in records)
            if 'flat' in features and not separate_presets:
                print('此旧后端仍使用合并式预设列表；独立预设入口需匹配新版原生规则。',flush=True)
            if any(f != 'hardcore' for f in features): build_pack(features,result_dir/'JSON_UI_Selected.mcpack',separate_presets)
            if embedded:
                print('正在将所选 UI 合并进 IPA，并重建修改过的 brarchive…',flush=True)
                assets={}
                pack_path=result_dir/'JSON_UI_Selected.mcpack'
                if pack_path.exists():
                    with zipfile.ZipFile(pack_path) as pack_zip:
                        assets={n:json.loads(pack_zip.read(n)) for n in pack_zip.namelist() if n.startswith('ui/')}
                package=IPA(source,print,ui_only=True)
                ui_files=merge_ui(package,features,assets,target_pack)
                report={'schema':'jsonui-ipa-build-v1','tool_version':'1.4.0-test1',
                        'source_sha256':digest(source),'features':features,'target_pack':target_pack,
                        'ui_files':ui_files,'requires_resigning':True,'ios_runtime_tested':False}
                stamp=json.dumps(report,ensure_ascii=False,indent=2).encode('utf-8')
                changed=package.save(result_dir/'Minecraft_JSONUI.ipa',print,result_dir/'minecraftpe',stamp)
                report.update(output_sha256=digest(result_dir/'Minecraft_JSONUI.ipa'),changed_zip_entries=changed)
                write_json(result_dir/'IPA_BUILD.json',report)
                if pack_path.exists(): pack_path.unlink()
            names='、'.join(dict(FEATURES)[f] for f in features) or '无（已恢复输入基底）'
            (result_dir/'结果说明.txt').write_text('已选模块：'+names+'\n\nminecraftpe：替换应用主程序后重新签名。\nJSON_UI_Selected.mcpack：若有此文件，停用旧测试资源包，启用本次生成的包。\nUNDO.json：保持与本次 minecraftpe 同目录，后续改选模块或回退需要它。\n仅完成脚本与离线检查，不代表游戏内功能已验证。\n',encoding='utf-8-sig')
            if embedded:
                (result_dir/'结果说明.txt').write_text('已选模块：'+names+'\n\nMinecraft_JSONUI.ipa：已内置原生补丁与所选 UI 修改，需要重新签名后安装。停用此前相关外部测试资源包。\nIPA_BUILD.json：包体修改记录。\n改选包体模块：再次提供原始 IPA 并重新选择。保留原 IPA 可恢复原包体。\nminecraftpe 与 UNDO.json：单独主程序输出及其撤销记录，不用于撤销 IPA 资源。\n只对选中的控件合并修改，其余 UI 定义保留；修改过的 JSON 会重新序列化。\n尚未经过设备安装和运行验证。\n',encoding='utf-8-sig')
            output.mkdir()
            try:
                for p in result_dir.iterdir(): shutil.move(str(p),str(output/p.name))
            except Exception:
                shutil.rmtree(output); raise
        except Exception as error:
            if (result_dir/'AUTO_ADAPT.json').exists():
                shutil.copyfile(result_dir/'AUTO_ADAPT.json',output.parent/(output.name+'_自动识别报告.json'))
            with logpath.open('a',encoding='utf-8') as log:
                log.write('失败：'+str(error)+'\n')
            if logpath.exists(): shutil.copyfile(logpath,output.parent/(output.name+'_失败日志.txt'))
            raise
        finally:
            set_automatic()
    print('完成：'+str(output),flush=True)
    return output

def main():
    parser=argparse.ArgumentParser(description='iOS JSON UI 模块工具（不含关闭 Ore UI）')
    parser.add_argument('input',nargs='?'); parser.add_argument('--select',help='1,2,3,4,5 / all / none')
    parser.add_argument('--output',help='新输出目录'); parser.add_argument('--manifest',help='已有输出的 UNDO.json')
    parser.add_argument('--ui-mode',choices=['auto','embedded','pack'],default='auto',help='IPA 默认内置写入；pack 仅生成主程序及外部资源包')
    parser.add_argument('--target-pack',default='vanilla',help='内置 UI 的目标资源包，默认 vanilla')
    parser.add_argument('--no-auto-adapt',action='store_true',help='停用未知构建的结构识别，仍保留原有后端')
    parser.add_argument('--probe-only',action='store_true',help='只生成识别报告，不应用补丁或回包')
    group=parser.add_mutually_exclusive_group(); group.add_argument('--remove',help='从已有整合输出移除指定模块'); group.add_argument('--restore',action='store_true')
    parser.add_argument('--list',action='store_true'); args=parser.parse_args()
    try:
        if args.list:
            for i,(key,label) in enumerate(FEATURES,1): print(str(i)+'. '+label+' ('+key+')')
            return 0
        source=args.input or input('拖入 minecraftpe 或 IPA，再按回车：').strip().strip('"')
        features=None
        if not args.restore and args.remove is None:
            if args.select is None:
                for i,(_,label) in enumerate(FEATURES,1): print(str(i)+'. '+label)
                print('可多选，例如 1,2,5；all 全选；none 清除已有模块。')
                args.select=input('选择模块：')
                if not args.select.strip(): raise ValueError('未选择模块，已取消')
            features=parse_features(args.select)
        output=args.output
        if not output:
            parent=Path(source).resolve().parent
            if (parent/'UNDO.json').is_file() and read_json(parent/'UNDO.json').get('schema') == SCHEMA:
                parent=parent.parent
            dest=parent/'JSONUI_Output'; index=2
            while dest.exists():
                dest=parent/('JSONUI_Output_'+str(index)); index+=1
            output=str(dest)
        result=run(source,features,output,previous=args.manifest,remove=parse_features(args.remove) if args.remove is not None else None,restore=args.restore,ui_mode=args.ui_mode,target_pack=args.target_pack,auto_adapt=not args.no_auto_adapt,probe_only=args.probe_only)
        if args.probe_only and read_json(result/'AUTO_ADAPT.json').get('status')=='refused':return 3
        return 0
    except (OSError,ValueError,KeyError,zipfile.BadZipFile) as e:
        print('停止：'+str(e),file=sys.stderr); return 3
    except KeyboardInterrupt:
        print('\n已取消，输入文件未修改。'); return 130

if __name__=='__main__': sys.exit(main())


