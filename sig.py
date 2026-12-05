#!/usr/bin/env python3
# Group replay logs by crash signature: error kind + top radare2 frames.
import os, re, sys, collections

out = sys.argv[1]
rc = {}
for line in open(os.path.join(out, 'rc.txt')):
    code, fs, name, size = line.split()
    rc[(fs, name)] = (int(code), int(size))

groups = collections.defaultdict(list)
for (fs, name), (code, size) in rc.items():
    log = open(os.path.join(out, f'{fs}.{name}.log'), errors='replace').read()
    m = re.search(r'ERROR: AddressSanitizer: ([\w-]+)', log) or re.search(r'ERROR: libFuzzer: ([\w-]+)', log)
    kind = m.group(1) if m else ('killed' if code in (137, -9) else f'rc{code}')
    start = m.start() if m else 0
    frames = []
    for fm in re.finditer(r'#\d+ 0x[0-9a-f]+ in (\S+) (\S+)', log[start:]):
        fn, loc = fm.group(1), fm.group(2)
        if '/libr/' not in loc:
            continue
        loc = re.sub(r'.*/libr/', 'libr/', loc)
        frames.append(f'{fn}@{loc}')
        if len(frames) == 3:
            break
    if kind == 'rc0':
        continue
    sig = kind + ' ' + ' < '.join(re.sub(r':\d+:\d+$', '', x) for x in frames)
    groups[sig].append((size, fs, name, frames))

for sig, items in sorted(groups.items(), key=lambda kv: -len(kv[1])):
    items.sort()
    size, fs, name, frames = items[0]
    print(f'{len(items):4d}  {sig}')
    print(f'      smallest: {fs}/{name} ({size} B)  {" < ".join(frames)}')
