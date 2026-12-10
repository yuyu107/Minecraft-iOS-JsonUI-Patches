"""Separate preset control and narrow, additive world-page integration."""
import copy

WORLD='ui/settings_sections/world_section.json'
CONTROLS='ui/flat_presets_controls.json'
ENTRY={'jsonui_flat_presets@flat_presets_module.section':{}}

def configure(files, features, separate=True):
    if WORLD not in files or not {'flat','old'} & set(features):return
    if not separate:return
    page=files[WORLD]
    key='world_type_dropdown_content@settings_common.option_radio_dropdown_group'
    radios=page[key]['$radio_buttons']
    presets=[copy.deepcopy(item) for item in radios if next(iter(item)).startswith('flat_preset_')]
    for item in presets:
        properties=next(iter(item.values()))
        properties['$radio_label_text']=properties['$radio_label_text'].replace('平坦 · ','',1)
    ordinary=[item for item in radios if not next(iter(item)).startswith('flat_preset_')]
    if 'flat' in features:
        ordinary.append({'flat_world_type_toggle@settings_common.radio_with_label':{
            '$toggle_state_binding_name':'#world_type_radio_flat','$radio_label_text':'generator.flat'}})
        files[CONTROLS]={
            'namespace':'flat_presets_module',
            'section':{'type':'stack_panel','orientation':'vertical','size':['100%','100%c'],
                'bindings':[{'binding_name':'#world_type_radio_flat','binding_name_override':'#visible'}],
                'controls':[
                    {'expand@common_toggles.light_text_toggle':{
                        'size':['100%',30],'$button_text':'超平坦预设',
                        '$toggle_view_binding_name':'flat_presets_expand_toggle',
                        '$toggle_name':'jsonui_flat_presets_expand','$toggle_binding_type':'none',
                        '$toggle_default_state':False,'$toggle_enabled_binding_type':'global',
                        '$toggle_enabled_binding_name':'#flat_presets_enabled'}},
                    {'expanded':{'type':'stack_panel','orientation':'vertical','size':['100%','100%c'],
                        'bindings':[{'binding_type':'view','source_control_name':'flat_presets_expand_toggle',
                                     'source_property_name':'#toggle_state','target_property_name':'#visible'}],
                        'controls':[{'preset@settings_common.option_dropdown':{
                            '$option_label':'预设类型','$dropdown_name':'flat_presets',
                            '$dropdown_content':'flat_presets_module.content','$dropdown_area':'content_area',
                            '$options_dropdown_toggle_label_binding':'#flat_presets_label',
                            '$option_enabled_binding_name':'#flat_presets_enabled',
                            '$dropdown_scroll_content_size':['100%','100%c']}}]}}
                ]},
            'content@settings_common.option_radio_dropdown_group':{'$radio_buttons':presets}}
    page[key]['$radio_buttons']=ordinary
    # The external pack uses JSON UI modifications instead of an old full page.
    minimal={'namespace':'world_section'}
    if 'old' in features:minimal[key]=copy.deepcopy(page[key])
    if 'flat' in features:
        minimal['game_section']={'modifications':[{
            'array_name':'controls','operation':'insert_after','control_name':'option_dropdown_3',
            'value':[copy.deepcopy(ENTRY)]}]}
    for name in ('player_waypoints_option@settings_common.option_generic',):
        if 'waypoints' in features and name in page:minimal[name]=copy.deepcopy(page[name])
    files[WORLD]=minimal

def insert_into_page(page):
    """For embedded mode, locate the actual world selector by its binding name."""
    matches=[]
    def visit(value):
        if isinstance(value,dict):
            for key,child in value.items():
                if key=='controls' and isinstance(child,list):
                    for i,item in enumerate(child):
                        if not isinstance(item,dict):continue
                        for name,control in item.items():
                            if isinstance(control,dict) and control.get('$dropdown_name')=='world_type_dropdown':
                                matches.append((child,i,control))
                visit(child)
        elif isinstance(value,list):
            for item in value:visit(item)
    visit(page)
    if len(matches)!=1:raise ValueError('无法唯一确定世界类型控件的插入位置')
    controls,index,selector=matches[0]
    if any(any(k.startswith('jsonui_flat_presets@') for k in item) for item in controls):
        raise ValueError('原包已包含独立超平坦预设，请使用原始 IPA')
    controls.insert(index+1,copy.deepcopy(ENTRY))
