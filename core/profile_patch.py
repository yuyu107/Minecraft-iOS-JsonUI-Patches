"""Exact-build module profiles; normalize known overlays before full SHA checks."""
import hashlib
import json
import shutil
import struct
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BLOCK = 4 * 1024 * 1024
_automatic = None

def set_automatic(profile=None):
    global _automatic
    _automatic = profile

def read_json(path):
    return json.loads(Path(path).read_text(encoding='utf-8'))

def commands(stream):
    stream.seek(0)
    header = stream.read(32)
    if len(header) != 32 or header[:4] != b'\xcf\xfa\xed\xfe':
        return
    end = 32 + struct.unpack_from('<I', header, 20)[0]
    pos = 32
    for _ in range(struct.unpack_from('<I', header, 16)[0]):
        stream.seek(pos)
        raw = stream.read(8)
        if len(raw) != 8:
            raise ValueError('Mach-O 命令不完整')
        cmd, size = struct.unpack('<II', raw)
        if size < 8 or pos + size > end:
            raise ValueError('Mach-O 命令越界')
        stream.seek(pos)
        raw = stream.read(size)
        if len(raw) != size:
            raise ValueError('Mach-O 命令不完整')
        yield cmd, raw
        pos += size

def identify(source):
    with Path(source).open('rb') as stream:
        cmds = list(commands(stream))
    uuids = [raw[8:24].hex() for cmd, raw in cmds if cmd == 0x1b]
    for path in sorted((ROOT / 'profiles').glob('*.json')):
        profile = read_json(path)
        if profile['uuid'].replace('-', '').lower() in uuids:
            if Path(source).stat().st_size != profile['size']:
                raise ValueError('已知构建的文件长度不匹配')
            return profile
    if _automatic is not None and _automatic['uuid'].replace('-','').lower() in uuids:
        if Path(source).stat().st_size != _automatic['size']:raise ValueError('自动识别输入大小改变')
        return _automatic
    return None

def digest(source, overlays=(), reverse=False):
    result = hashlib.sha256()
    pos = 0
    with Path(source).open('rb') as stream:
        for chunk in iter(lambda: stream.read(BLOCK), b''):
            data = bytearray(chunk)
            for item in overlays:
                raw = bytes.fromhex(item['before' if reverse else 'after'])
                start = item['offset']
                lo, hi = max(pos, start), min(pos + len(data), start + len(raw))
                if lo < hi:
                    data[lo-pos:hi-pos] = raw[lo-start:hi-start]
            result.update(data)
            pos += len(data)
    return result.hexdigest()

def validate_changes(changes, size):
    end = 0
    for item in sorted(changes, key=lambda row: row['offset']):
        start = item['offset']
        before, after = bytes.fromhex(item['before']), bytes.fromhex(item['after'])
        if not before or before == after or len(before) != len(after) or start < end or start+len(before) > size:
            raise ValueError('构建配置包含非法或重叠修改')
        end = start + len(before)

def plan(source, module, profile):
    configs = profile.get('_configs',{})
    if not configs:
        configs = {}
        for name in profile['modules']:
            config = read_json(ROOT / 'modules' / name / 'profiles' / (profile['id']+'.json'))
            if config['profile'] != profile['id'] or config['module'] != name:
                raise ValueError('模块构建配置不一致')
            configs[name] = config
    changes = [c for config in configs.values() for c in config['changes']]
    validate_changes(changes, profile['size'])
    active, normalized = [], []
    with Path(source).open('rb') as stream:
        for name, config in configs.items():
            states = set()
            for item in config['changes']:
                before, after = bytes.fromhex(item['before']), bytes.fromhex(item['after'])
                stream.seek(item['offset'])
                current = stream.read(len(before))
                if current == before:
                    states.add('base')
                elif current == after:
                    states.add('patched')
                else:
                    raise ValueError(name+' 存在未知修改：0x%X' % item['offset'])
            if len(states) != 1:
                raise ValueError(name+' 只应用了部分补丁，拒绝继续')
            if states == {'patched'}:
                active.append(name)
                normalized.extend(config['changes'])
        for anchor in profile['anchors']:
            stream.seek(anchor['offset'])
            if stream.read(len(bytes.fromhex(anchor['hex']))).hex() != anchor['hex']:
                raise ValueError('原生接口校验失败：'+anchor['name'])
    if digest(source, normalized, reverse=True) != profile['base_sha256']:
        raise ValueError('完整构建哈希不匹配；文件包含已知模块之外的修改')
    return ([] if module in active else configs[module]['changes']), active

def try_apply(module, source, output):
    profile = identify(source)
    if profile is None:
        return False
    changes, active = plan(source, module, profile)
    config=profile.get('_configs',{}).get(module)
    if config is None:config=read_json(ROOT/'modules'/module/'profiles'/(profile['id']+'.json'))
    output = Path(output)
    suffix = '_WAYPOINTS_UNDO.json' if module == 'waypoints' else '_UNDO.json'
    undo = Path(str(output)+suffix)
    if output.exists() or undo.exists():
        raise ValueError('输出或回退文件已存在')
    before = digest(source)
    expected = digest(source, changes)
    shutil.copy2(source, output)
    try:
        with output.open('r+b') as stream:
            for item in changes:
                stream.seek(item['offset'])
                if stream.read(len(bytes.fromhex(item['before']))).hex() != item['before']:
                    raise ValueError('复制期间输入发生变化')
                stream.seek(item['offset'])
                stream.write(bytes.fromhex(item['after']))
        if output.stat().st_size != profile['size'] or digest(output) != expected:
            raise ValueError('输出出现未声明的字节修改')
        undo.write_text(json.dumps({'schema':'jsonui-profile-module-v1', 'profile':profile['id'],
            'input_sha256':before, 'output_sha256':expected, 'changes':changes,
            'automatic':profile.get('automatic',False),
            'selector_layout':config.get('selector_layout'),
            'already_active':active, 'ios_runtime_tested':False}, ensure_ascii=False, indent=2)+'\n', encoding='utf-8')
    except Exception:
        output.unlink(missing_ok=True)
        undo.unlink(missing_ok=True)
        raise
    print('构建 '+profile['id']+'：'+module+' 已校验；待游戏内验证。', flush=True)
    return True

