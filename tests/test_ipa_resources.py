import hashlib
import importlib.util
import itertools
import json
import struct
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'core'))
from ipa_resources import IPA,decode,encode,MAGIC
from embedded_ui import merge_ui,loads_jsonc
spec=importlib.util.spec_from_file_location('ipa_suite',ROOT/'JsonUI_Patcher.py')
suite=importlib.util.module_from_spec(spec);spec.loader.exec_module(suite)
PREFIX='Payload/minecraftpe.app/data/resource_packs/'
WORLD='ui/settings_sections/world_section.json'
GENERAL='ui/settings_sections/general_section.json'

def raw(value):return json.dumps(value,ensure_ascii=False).encode('utf-8')

def documents():
    return {
        'ui/_ui_defs.json':{'ui_defs':['ui/original_controls.json',GENERAL,WORLD],'future_key':True},
        GENERAL:{'namespace':'general_section','new_version_control':{'keep':'future'},'general_tab_section':{
            'controls':[{'new_original_control':{'text':'keep'}},{'websockets_enabled_toggle@settings_common.option_toggle':{'unchanged':True}}]}},
        WORLD:{'namespace':'world_section','future_control':{'keep':True},
            'game_section':{'controls':[{'renamed_world_selector@settings_common.option_dropdown':{
                '$dropdown_name':'world_type_dropdown','$option_label':'original world label','keep':17}},
                {'future_after':{'keep':True}}]},
            'world_type_dropdown_content@settings_common.option_radio_dropdown_group':{
                'future_property':7,'$radio_buttons':[
                    {'infinite@x':{'$toggle_state_binding_name':'#world_type_radio_infinite','custom':7}},
                    {'flat@x':{'$toggle_state_binding_name':'#world_type_radio_flat'}},
                    {'future@x':{'$toggle_state_binding_name':'#future_mode'}}]},
            'player_waypoints_option@settings_common.option_generic':{'$control_name':'world_section.original','keep':True}},
    }

def fixture(path, malformed=False):
    docs=documents()
    if malformed:docs[GENERAL]['general_tab_section']['controls']=[]
    with zipfile.ZipFile(path,'w',zipfile.ZIP_DEFLATED) as z:
        z.comment=b'preserve me'
        info=zipfile.ZipInfo('Payload/minecraftpe.app/minecraftpe',(2025,1,2,3,4,6));info.external_attr=0o100755<<16
        z.writestr(info,b'01234567')
        z.writestr(PREFIX+'vanilla/__brarchive/ui.brarchive',encode({'_ui_defs.json':raw(docs['ui/_ui_defs.json']),
            'original_controls.json':b'// keep exact bytes\n{"namespace":"original"}',
            'binary.ui':b'\x7fMCB\x00\xff'}))
        z.writestr(PREFIX+'vanilla/__brarchive/ui/settings_sections.brarchive',encode({
            'general_section.json':raw(docs[GENERAL]),'world_section.json':raw(docs[WORLD]),'other.json':b'{/* untouched */}'}))
        z.writestr(PREFIX+'vanilla/'+GENERAL,raw(docs[GENERAL]))
        z.writestr(PREFIX+'vanilla/__brarchive/entities.brarchive',b'not parsed in UI-only mode')
        z.writestr(PREFIX+'vanilla/manifest.json',b'{"header":{"pack_optimization_version":1}}')
        z.writestr('Payload/minecraftpe.app/unchanged.bin',bytes(range(256)))

class ArchiveTests(unittest.TestCase):
    def test_handwritten_dedup_binary_and_stubs(self):
        def entry(name,offset,size):
            n=name.encode();return bytes([len(n)])+n.ljust(247,b'\0')+struct.pack('<II',offset,size)
        blob=struct.pack('<QII',MAGIC,3,1)+entry('a.json',0,2)+entry('b.json',0,2)+entry('empty',0,0)+b'\xff\0'
        files=decode(blob)
        self.assertEqual(files,{'a.json':b'\xff\0','b.json':b'\xff\0','empty':b''})
        self.assertEqual(decode(encode(files)),files)
        for invalid in (b'',blob[:100],struct.pack('<QII',MAGIC,0,2)):
            self.assertRaises(ValueError,decode,invalid)
        self.assertRaises(ValueError,encode,{'../x':b'x'})
        self.assertRaises(ValueError,encode,{'a//b':b'x'})
        self.assertRaises(ValueError,encode,{'a'*248:b'x'})

    def test_jsonc_and_duplicate_keys(self):
        self.assertEqual(loads_jsonc(b'{/*c*/"url":"https://x/a//b", "list":[1,],//c\n}'),{'url':'https://x/a//b','list':[1]})
        self.assertRaises(ValueError,loads_jsonc,b'{"x":1,"x":2}')

    def test_each_selection_merges_only_selected_controls(self):
        with tempfile.TemporaryDirectory() as directory:
            directory=Path(directory);source=directory/'input.ipa';fixture(source)
            for bits in itertools.product((False,True),repeat=5):
                features=[suite.FEATURES[i][0] for i,b in enumerate(bits) if b]
                pack=directory/'selected.mcpack';suite.build_pack(features,pack)
                with zipfile.ZipFile(pack) as z:assets={n:json.loads(z.read(n)) for n in z.namelist() if n.startswith('ui/')}
                ipa=IPA(source,ui_only=True);merge_ui(ipa,features,assets)
                general=loads_jsonc(ipa.read('vanilla/'+GENERAL));world=loads_jsonc(ipa.read('vanilla/'+WORLD))
                self.assertEqual(general['new_version_control'],{'keep':'future'})
                self.assertEqual(world['future_control'],{'keep':True})
                self.assertEqual('#online_audio_enabled' in json.dumps(general),'audio' in features)
                selector=world['world_type_dropdown_content@settings_common.option_radio_dropdown_group']
                self.assertEqual(selector['future_property'],7)
                buttons=selector['$radio_buttons'];self.assertEqual(buttons[0]['infinite@x']['custom'],7)
                bindings=[next(iter(x.values()))['$toggle_state_binding_name'] for x in buttons]
                self.assertIn('#future_mode',bindings)
                self.assertEqual(sum(b.startswith('#flat_preset_') for b in bindings),0)
                self.assertEqual('#world_type_radio_old' in bindings,'old' in features)
                self.assertIn('#world_type_radio_flat',bindings)
                children=world['game_section']['controls']
                self.assertEqual(children[0]['renamed_world_selector@settings_common.option_dropdown']['keep'],17)
                if 'flat' in features:
                    self.assertIn('jsonui_flat_presets@flat_presets_module.section',children[1])
                    preset=loads_jsonc(ipa.read('vanilla/ui/flat_presets_controls.json'))
                    self.assertEqual(len(preset['content@settings_common.option_radio_dropdown_group']['$radio_buttons']),9)
                self.assertEqual(world['player_waypoints_option@settings_common.option_generic']['keep'],True)
                defs=loads_jsonc(ipa.read('vanilla/ui/_ui_defs.json'))
                self.assertIn('ui/original_controls.json',defs['ui_defs'])
                self.assertEqual(defs['future_key'],True)
                self.assertEqual('ui/waypoints_module6_controls.json' in defs['ui_defs'],'waypoints' in features)

    def test_save_updates_archive_mirror_and_preserves_unrelated_members(self):
        with tempfile.TemporaryDirectory() as directory:
            directory=Path(directory);source=directory/'input.ipa';fixture(source)
            ipa=IPA(source,ui_only=True)
            modified=b'{"namespace":"general_section","changed":true}'
            ipa.change('vanilla/'+GENERAL,modified)
            ipa.change('vanilla/ui/new.json',b'{"new":true}')
            binary=directory/'minecraftpe';binary.write_bytes(b'new executable')
            output=directory/'out.ipa';changed=ipa.save(output,executable=binary,stamp=b'{}')
            with zipfile.ZipFile(source) as before,zipfile.ZipFile(output) as after:
                self.assertIsNone(after.testzip());self.assertEqual(after.comment,before.comment)
                for name in before.namelist():
                    if name not in changed:self.assertEqual(after.read(name),before.read(name))
                self.assertEqual(after.read(PREFIX+'vanilla/'+GENERAL),modified)
                self.assertEqual(decode(after.read(PREFIX+'vanilla/__brarchive/ui/settings_sections.brarchive'))['general_section.json'],modified)
                self.assertEqual(decode(after.read(PREFIX+'vanilla/__brarchive/ui.brarchive'))['new.json'],b'{"new":true}')
                self.assertEqual(after.read('Payload/minecraftpe.app/minecraftpe'),binary.read_bytes())
                self.assertEqual(after.getinfo('Payload/minecraftpe.app/minecraftpe').external_attr,before.getinfo('Payload/minecraftpe.app/minecraftpe').external_attr)
            self.assertRaises(ValueError,ipa.save,output)

    def test_whole_suite_embeds_and_rejects_reusing_built_ipa(self):
        original=suite.invoke_backend
        def backend(module,source,output,log):
            data=source.read_bytes();at=suite.ORDER.index(module);new=bytes([65+at])
            output.write_bytes(data[:at]+new+data[at+1:])
            return {'id':module,'selector_layout':'independent-flat-presets-v1' if module=='worldtypes' else None,
                    'changes':[{'offset':at,'before':data[at:at+1].hex(),'after':new.hex()}]}
        try:
            suite.invoke_backend=backend
            with tempfile.TemporaryDirectory() as directory:
                directory=Path(directory);source=directory/'input.ipa';fixture(source)
                digest=hashlib.sha256(source.read_bytes()).hexdigest()
                result=suite.run(source,[x[0] for x in suite.FEATURES],directory/'result')
                self.assertFalse((result/'JSON_UI_Selected.mcpack').exists())
                with zipfile.ZipFile(result/'Minecraft_JSONUI.ipa') as z:
                    self.assertEqual(z.read('Payload/minecraftpe.app/minecraftpe'),b'ABCD4567')
                    self.assertIn('JSONUI_PATCH_INFO.json',z.namelist())
                self.assertRaises(ValueError,suite.run,result/'Minecraft_JSONUI.ipa',['hardcore'],directory/'again')
                fixture(directory/'broken.ipa',malformed=True)
                self.assertRaises(ValueError,suite.run,directory/'broken.ipa',['audio'],directory/'failed')
                self.assertFalse((directory/'failed').exists())
                self.assertEqual(hashlib.sha256(source.read_bytes()).hexdigest(),digest)
                external=suite.run(source,['audio'],directory/'external',ui_mode='pack')
                self.assertTrue((external/'JSON_UI_Selected.mcpack').is_file())
                self.assertFalse((external/'Minecraft_JSONUI.ipa').exists())
        finally:suite.invoke_backend=original

if __name__=='__main__':unittest.main()

