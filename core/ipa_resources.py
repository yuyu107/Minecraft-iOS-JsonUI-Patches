"""IPA/brarchive IO adapted from the user-supplied IPAJsonUI Python source.
Standard library only; no GUI imports. Original resources remain byte-preserved
unless explicitly edited. Output IPAs require signing again.
"""
import copy
import os
from pathlib import Path, PurePosixPath
import shutil
import struct
import tempfile
import zipfile

MAGIC = 0x267052A0B125277D

def safe_path(name):
    p = PurePosixPath(name)
    if not name or name == '.' or name != p.as_posix() or '\\' in name or ':' in name or p.is_absolute() or '..' in p.parts:
        raise ValueError('不安全的文件路径: ' + name)
    return p

def decode(blob):
    if len(blob) < 16:
        raise ValueError('归档头不完整')
    magic, count, version = struct.unpack_from('<QII', blob)
    if magic != MAGIC or version != 1 or 16 + count * 256 > len(blob):
        raise ValueError('不支持的 brarchive 格式')
    base = 16 + count * 256
    result = {}
    for i in range(count):
        pos = 16 + i * 256
        length = blob[pos]
        if not 0 < length <= 247:
            raise ValueError('归档文件名长度无效')
        name = blob[pos+1:pos+1+length].decode('utf-8')
        safe_path(name)
        offset, size = struct.unpack_from('<II', blob, pos+248)
        if base + offset + size > len(blob) or name in result:
            raise ValueError('归档越界或存在重复文件: ' + name)
        result[name] = blob[base+offset:base+offset+size]
    return result

def encode(files):
    headers, bodies, offset = [], [], 0
    for name, data in files.items():
        safe_path(name)
        raw = name.encode('utf-8')
        if len(raw) > 247:
            raise ValueError('归档文件名过长: ' + name)
        if not isinstance(data, bytes) or offset + len(data) > 0xffffffff:
            raise ValueError('归档内容类型错误或超过版本 1 大小限制')
        headers.append(bytes([len(raw)]) + raw.ljust(247, b'\0') + struct.pack('<II', offset, len(data)))
        bodies.append(data)
        offset += len(data)
    return struct.pack('<QII', MAGIC, len(files), 1) + b''.join(headers) + b''.join(bodies)

class IPA:
    def __init__(self, path, log=lambda s: None, ui_only=False):
        self.path = Path(path).resolve()
        self.archives, self.index, self.changes, self.mirrors = {}, {}, {}, {}
        self.packs = set()
        with zipfile.ZipFile(path) as z:
            names = z.namelist()
            if len(names) != len(set(names)):
                raise ValueError('IPA 含重复 ZIP 路径，无法安全编辑')
            roots = {n.split('/data/resource_packs/')[0] for n in names if '/data/resource_packs/' in n}
            if len(roots) != 1:
                raise ValueError('无法唯一确定 Minecraft 资源目录')
            self.root = roots.pop() + '/data/resource_packs/'
            for n in names:
                if not n.startswith(self.root) or n.endswith('/'):
                    continue
                rel = n[len(self.root):]
                safe_path(rel)
                self.packs.add(rel.split('/')[0])
                if '/__brarchive/' in rel and rel.endswith('.brarchive'):
                    pack, suffix = rel.split('/__brarchive/', 1)
                    folder = suffix[:-len('.brarchive')]
                    if ui_only and folder != 'ui' and not folder.startswith('ui/'):
                        continue
                    if folder == '__root__':
                        folder = ''
                    files = decode(z.read(n))
                    self.archives[n] = files
                    for member in files:
                        virtual = '/'.join(x for x in (pack, folder, member) if x)
                        if virtual in self.index:
                            self.mirrors.setdefault(virtual, []).append((n, member))
                        else:
                            self.index[virtual] = (n, member)
                else:
                    if rel in self.index:
                        self.mirrors.setdefault(rel, []).append(self.index[rel])
                    self.index[rel] = (n, None)
        log(f'已读取 {len(self.archives)} 个归档，{len(self.index)} 个资源文件')

    def read(self, rel):
        if rel in self.changes:
            return self.changes[rel]
        n, member = self.index[rel]
        if member is not None:
            return self.archives[n][member]
        with zipfile.ZipFile(self.path) as z:
            return z.read(n)

    def ui_paths(self):
        return sorted(n for n in self.index.keys() | self.changes.keys() if '/ui/' in n and n.lower().endswith(('.json', '.jsonc', '.ui')))

    def change(self, rel, data):
        safe_path(rel)
        if rel.split('/')[0] not in self.packs:
            raise ValueError('资源包不存在: ' + rel)
        if rel.lower().endswith(('.json', '.jsonc', '.ui')):
            data.decode('utf-8-sig')  # Preserve JSON comments, expressions and formatting.
        if rel in self.index and data == self.read_original(rel):
            self.changes.pop(rel, None)
        else:
            self.changes[rel] = data

    def read_original(self, rel):
        n, member = self.index[rel]
        if member is not None:
            return self.archives[n][member]
        with zipfile.ZipFile(self.path) as z:
            return z.read(n)

    def export_ui(self, destination):
        destination = Path(destination).resolve()
        for rel in self.ui_paths():
            target = destination.joinpath(*safe_path(rel).parts)
            if os.path.commonpath([str(target.resolve()),str(destination)]) != str(destination):
                raise ValueError('导出路径越界')
            if target.exists():
                raise ValueError('导出文件已存在，请选择空目录: ' + str(target))
        for rel in self.ui_paths():
            target = destination.joinpath(*safe_path(rel).parts)
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(self.read(rel))
        return len(self.ui_paths())

    def import_folder(self, directory, pack=None):
        directory = Path(directory).resolve()
        pending = {}
        for path in directory.rglob('*'):
            if path.is_symlink():
                raise ValueError('不支持符号链接: ' + str(path))
            if not path.is_file():
                continue
            rel = path.relative_to(directory).as_posix()
            if pack:
                rel = pack + '/' + rel
            safe_path(rel)
            parts = rel.split('/')
            if len(parts) < 3 or parts[0] not in self.packs or parts[1] not in ('ui', 'textures', 'font', 'fonts', 'texts'):
                raise ValueError('目录结构不正确（需要 ui/、textures/ 等）: ' + rel)
            data = path.read_bytes()
            if rel.lower().endswith(('.json', '.jsonc', '.ui')):
                data.decode('utf-8-sig')
            pending[rel] = data
        for rel, data in pending.items():
            self.change(rel, data)
        return len(pending)

    def save(self, output, log=lambda s: None, executable=None, stamp=None):
        output = Path(output).resolve()
        if output == self.path or output.exists():
            raise ValueError('请选择新的输出文件名，禁止覆盖现有文件')
        replacement, edited = {}, {}
        for rel, data in self.changes.items():
            if rel in self.index:
                for n, member in [self.index[rel]] + self.mirrors.get(rel, []):
                    if member is not None:
                        edited.setdefault(n, dict(self.archives[n]))[member] = data
                    else:
                        replacement[n] = data
            else:
                # Insert into an existing container for this directory when available.
                parent, filename = rel.rsplit('/', 1)
                pack, folder = parent.split('/', 1)
                archive = self.root + pack + '/__brarchive/' + folder + '.brarchive'
                if archive in self.archives:
                    edited.setdefault(archive, dict(self.archives[archive]))[filename] = data
                else:
                    replacement[self.root + rel] = data
        replacement.update({n: encode(files) for n, files in edited.items()})
        for name, files in edited.items():
            if decode(replacement[name]) != files:
                raise ValueError('归档回读不一致: '+name)
        if executable is not None:
            app_root = self.root[:-len('data/resource_packs/')]
            binary = app_root + 'minecraftpe'
            with zipfile.ZipFile(self.path) as check:
                if binary not in check.namelist():
                    raise ValueError('资源目录与主程序不属于同一应用')
            replacement[binary] = Path(executable)
        if stamp is not None:
            replacement['JSONUI_PATCH_INFO.json'] = stamp
        changed_names = sorted(replacement)
        output.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp = tempfile.mkstemp(prefix='ipa-ui-', suffix='.tmp', dir=output.parent)
        os.close(fd)
        try:
            with zipfile.ZipFile(self.path) as src, zipfile.ZipFile(tmp, 'w', allowZip64=True) as dst:
                dst.comment = src.comment
                for i, info in enumerate(src.infolist()):
                    if info.filename in replacement:
                        value = replacement.pop(info.filename)
                        if isinstance(value, Path):
                            with value.open('rb') as reader, dst.open(copy.copy(info), 'w', force_zip64=True) as writer:
                                shutil.copyfileobj(reader, writer, 1024*1024)
                        else:
                            dst.writestr(copy.copy(info), value)
                    else:
                        with src.open(info) as reader, dst.open(copy.copy(info), 'w', force_zip64=True) as writer:
                            shutil.copyfileobj(reader, writer, 1024*1024)
                    if i % 1000 == 0:
                        log(f'正在回包 {i}/{len(src.infolist())}')
                for name, data in replacement.items():
                    dst.writestr(name, data, compress_type=zipfile.ZIP_DEFLATED)
            log('校验输出 ZIP CRC…')
            with zipfile.ZipFile(tmp) as check:
                bad = check.testzip()
                if bad:
                    raise ValueError('输出校验失败: ' + bad)
            # Exclusive creation also prevents a late overwrite race.
            with open(tmp, 'rb') as reader, open(output, 'xb') as writer:
                try:
                    shutil.copyfileobj(reader, writer, 1024*1024)
                except BaseException:
                    writer.close()
                    output.unlink(missing_ok=True)
                    raise
        finally:
            Path(tmp).unlink(missing_ok=True)
        log('完成：' + str(output) + '\n此 IPA 需要重新签名；尚未经过设备运行验证。')
        return changed_names
