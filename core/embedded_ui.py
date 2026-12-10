"""Targeted UI edits against the input IPA, preserving unrelated definitions."""
import copy
import json
import re
from flat_presets_ui import CONTROLS as PRESET_CONTROLS, insert_into_page


def loads_jsonc(raw):
    text = raw.decode('utf-8-sig')
    # Match complete strings first, so comment syntax inside strings is retained.
    token = r'"(?:\\.|[^"\\])*"|//[^\r\n]*|/\*[\s\S]*?\*/'
    text = re.sub(token, lambda m: m.group(0) if m.group(0).startswith('"') else ' ', text)
    text = re.sub(r'"(?:\\.|[^"\\])*"|,\s*(?=[}\]])',
                  lambda m: m.group(0) if m.group(0).startswith('"') else ' ', text)
    def unique(pairs):
        result = {}
        for key, value in pairs:
            if key in result: raise ValueError('JSON 含重复键，无法安全合并：'+key)
            result[key] = value
        return result
    value = json.loads(text, object_pairs_hook=unique)
    if not isinstance(value, dict): raise ValueError('UI JSON 根节点必须为对象')
    return value


def merge_ui(ipa, features, assets, pack='vanilla'):
    if pack not in ipa.packs: raise ValueError('目标内置资源包不存在：'+pack)
    modified = {}
    def read(path):
        rel = pack+'/'+path
        if rel not in ipa.index: raise ValueError('新版 UI 缺少预期文件：'+rel)
        value = loads_jsonc(ipa.read(rel))
        modified[path] = value
        return value
    def control(document, key):
        value = document.get(key)
        if not isinstance(value, dict): raise ValueError('新版 UI 缺少预期控件：'+key)
        return value

    if 'audio' in features:
        path = 'ui/settings_sections/general_section.json'
        page = read(path)
        section = control(page, 'general_tab_section')
        controls = section.get('controls')
        if not isinstance(controls, list): raise ValueError('通用页面 controls 结构已变化')
        if any('#online_audio_enabled' in json.dumps(c) for c in controls):
            raise ValueError('原包已包含在线音频控件，请使用未内置此修改的 IPA')
        additions = [copy.deepcopy(c) for c in assets[path]['general_tab_section']['controls']
                     if any(key.startswith('online_audio_test2_') for key in c)]
        if len(additions) != 2: raise ValueError('在线音频模块资源不完整')
        at = next((i for i,c in enumerate(controls) if any(k.startswith('websockets_enabled_toggle@') for k in c)),None)
        if at is None: raise ValueError('新版 UI 缺少 WebSocket 插入位置')
        controls[at:at] = additions

    if {'flat','old','waypoints'} & set(features):
        path = 'ui/settings_sections/world_section.json'
        page = read(path)
        separate='flat' in features and PRESET_CONTROLS in assets
        if {'flat','old'} & set(features) and not separate:
            key = 'world_type_dropdown_content@settings_common.option_radio_dropdown_group'
            dropdown = control(page,key)
            existing = dropdown.get('$radio_buttons')
            if not isinstance(existing,list): raise ValueError('世界类型列表结构已变化')
            replacement = copy.deepcopy(assets[path][key]['$radio_buttons'])
            def binding(item):
                if not isinstance(item,dict) or len(item)!=1: raise ValueError('世界类型条目结构已变化')
                value = next(iter(item.values()))
                if not isinstance(value,dict): raise ValueError('世界类型条目必须为对象')
                return value.get('$toggle_state_binding_name')
            targeted = {'#world_type_radio_flat'} if 'flat' in features else set()
            if 'old' in features: targeted.add('#world_type_radio_old')
            def owned(b): return b in targeted or (isinstance(b,str) and b.startswith('#flat_preset_') and 'flat' in features)
            # Keep existing infinite/unknown entries and their original properties.
            existing[:] = [item for item in existing if not owned(binding(item))]
            replacement = [item for item in replacement if owned(binding(item))]
            if not replacement: raise ValueError('世界类型模块资源不完整')
            existing.extend(replacement)
        elif separate:
            # Leave all native world-type choices and labels intact.
            insert_into_page(page)
            modified[PRESET_CONTROLS]=copy.deepcopy(assets[PRESET_CONTROLS])
            if 'old' in features:
                key='world_type_dropdown_content@settings_common.option_radio_dropdown_group'
                existing=control(page,key).get('$radio_buttons')
                if not isinstance(existing,list):raise ValueError('世界类型列表结构已变化')
                if not any(next(iter(item.values())).get('$toggle_state_binding_name')=='#world_type_radio_old' for item in existing):
                    extra=assets[key] if key in assets else assets[path][key]
                    existing.extend(copy.deepcopy(item) for item in extra['$radio_buttons'] if next(iter(item.values())).get('$toggle_state_binding_name')=='#world_type_radio_old')
        if 'waypoints' in features:
            key='player_waypoints_option@settings_common.option_generic'
            control(page,key)['$control_name']='waypoints_module6.dropdown'
            modified['ui/waypoints_module6_controls.json'] = copy.deepcopy(assets['ui/waypoints_module6_controls.json'])

    if modified:
        definitions=read('ui/_ui_defs.json')
        paths=definitions.get('ui_defs')
        if not isinstance(paths,list) or not all(isinstance(p,str) for p in paths):
            raise ValueError('原始 UI 注册表结构已变化')
        for path in modified:
            if path == 'ui/_ui_defs.json' or path in paths: continue
            if path.endswith(('waypoints_module6_controls.json','flat_presets_controls.json')): paths.insert(0,path)
            else: paths.append(path)
    for path,value in modified.items():
        ipa.change(pack+'/'+path, json.dumps(value,ensure_ascii=False,separators=(',',':')).encode('utf-8'))
    return sorted(pack+'/'+path for path in modified)

