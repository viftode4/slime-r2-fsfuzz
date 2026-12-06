#!/usr/bin/env python3
# Build archfuzz seeds: [arch idx][bits idx][endian] + bytes from rasm2 for common mnemonics.
import subprocess, sys, os
out = sys.argv[1]; os.makedirs(out, exist_ok=True)
r = subprocess.run(["r2","-qc","e asm.arch=?","--"],capture_output=True,text=True).stdout
arches = []
for ln in r.splitlines():
    ln = ln.strip()
    if ln: arches.append(ln.split()[0])
bitsv = [8,16,32,64,4,24]
M = ["nop","ret","mov r0, r1","mov r0, 1","add r0, r1","add r0, r1, r2","sub r0, r1","push r0","pop r0","jmp 0x10","call 0x10","ldr r0, [r1]","str r0, [r1]","cmp r0, r1","and r0, r1","xor r0, r0","beq 0x10","lw a0, 0(a1)","li a0, 1","push 1","add a, b"]
n = 0
for i, a in enumerate(arches):
    for bi, b in enumerate(bitsv):
        for be in (0, 1):
            blob = b""
            for m in M:
                cmd = ["rasm2","-a",a,"-b",str(b)] + (["-e"] if be else []) + [m]
                try:
                    p = subprocess.run(cmd,capture_output=True,text=True,timeout=5).stdout.strip()
                    h = bytes.fromhex(p) if p and all(c in "0123456789abcdefABCDEF" for c in p) and len(p)%2==0 else b""
                except Exception: h = b""
                blob += h
            if len(blob) >= 4:
                open(f"{out}/s{i}_{bi}_{be}","wb").write(bytes([i,bi,be]) + blob[:400]); n += 1
print("seeds", n, "archs", len(arches))
