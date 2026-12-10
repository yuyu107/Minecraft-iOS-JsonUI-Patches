import importlib.util,itertools,json,tempfile,unittest,zipfile
from pathlib import Path
spec=importlib.util.spec_from_file_location('suite',Path(__file__).resolve().parents[1]/'JsonUI_Patcher.py');s=importlib.util.module_from_spec(spec);spec.loader.exec_module(s)
class SuiteTests(unittest.TestCase):
 def test_every_ui_selection(self):
  for bits in itertools.product((False,True),repeat=5):
   fs=[s.FEATURES[i][0] for i,b in enumerate(bits) if b]
   with tempfile.TemporaryDirectory() as t:
    p=Path(t)/'ui.mcpack';s.build_pack(fs,p)
    with zipfile.ZipFile(p) as z:
     js={n:json.loads(z.read(n)) for n in z.namelist()};defs=js['ui/_ui_defs.json']['ui_defs'];self.assertEqual(set(defs),set(js)-{'manifest.json','ui/_ui_defs.json'})
     if 'worldtypes' in s.modules_for(fs):
      w=js['ui/settings_sections/world_section.json'];key='world_type_dropdown_content@settings_common.option_radio_dropdown_group'
      self.assertNotIn('controls',w.get('game_section',{}))
      if 'old' in fs:
       keys=[next(iter(x)) for x in w[key]['$radio_buttons']]
       self.assertTrue(any(k.startswith('old_world') for k in keys));self.assertFalse(any(k.startswith('flat_preset') for k in keys))
       self.assertIn('flat_world_type_toggle@settings_common.radio_with_label',keys)
      else:self.assertNotIn(key,w)
      if 'flat' in fs:
       definition=js['ui/flat_presets_controls.json']
       self.assertEqual(len(definition['content@settings_common.option_radio_dropdown_group']['$radio_buttons']),9)
       self.assertEqual(w['game_section']['modifications'][0]['operation'],'insert_after')
       section=definition['section'];self.assertEqual(section['bindings'][0]['binding_name'],'#world_type_radio_flat')
       expand=section['controls'][0]['expand@common_toggles.light_text_toggle'];self.assertFalse(expand['$toggle_default_state'])
       dropdown=section['controls'][1]['expanded']['controls'][0]['preset@settings_common.option_dropdown']
       self.assertEqual(dropdown['$dropdown_name'],'flat_presets')
      if 'waypoints' in fs:self.assertIn('waypoints_module6.dropdown',w['player_waypoints_option@settings_common.option_generic'].values());self.assertNotIn('ui/waypoints_module6_bridge.json',js)
     self.assertEqual('ui/waypoints_module6_controls.json' in js,'waypoints' in fs)
     self.assertEqual('ui/settings_sections/general_section.json' in js,'audio' in fs)
 def test_menu(self):
  self.assertEqual(s.parse_features('5，1,1'),['hardcore','waypoints'])
  self.assertEqual(s.modules_for(['old','audio']),['audio','worldtypes'])
  self.assertRaises(ValueError,s.parse_features,'6')
 def test_transaction_failure_and_reconfigure(self):
  original=s.invoke_backend
  def backend(m,src,out,log):
   data=src.read_bytes();at=s.ORDER.index(m);old=data[at:at+1];new=bytes([at+65]);out.write_bytes(data[:at]+new+data[at+1:]);return {'id':m,'changes':[{'offset':at,'before':old.hex(),'after':new.hex()}]}
  try:
   s.invoke_backend=backend
   with tempfile.TemporaryDirectory() as t:
    t=Path(t);src=t/'input';src.write_bytes(b'01234567');r=s.run(src,['hardcore','audio','waypoints'],t/'a');self.assertEqual((r/'minecraftpe').read_bytes(),b'AB2D4567')
    r2=s.run(r/'minecraftpe',None,t/'b',remove=['audio']);self.assertEqual((r2/'minecraftpe').read_bytes(),b'A12D4567')
    r3=s.run(r2/'minecraftpe',None,t/'c',restore=True);self.assertEqual((r3/'minecraftpe').read_bytes(),src.read_bytes())
    self.assertRaises(ValueError,s.run,src,['audio'],r)
    def fail(m,src,out,log):raise ValueError('refused')
    s.invoke_backend=fail
    self.assertRaises(ValueError,s.run,src,['audio'],t/'failed');self.assertFalse((t/'failed').exists());self.assertEqual(src.read_bytes(),b'01234567')
    (r/'minecraftpe').write_bytes(b'changed!');self.assertRaises(ValueError,s.run,r/'minecraftpe',[],t/'mismatch')
  finally:s.invoke_backend=original
if __name__=='__main__':unittest.main()

