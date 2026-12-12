"""
Verify the built binaries contain no network capability.
Parses the PE import directory and checks each imported DLL against a
blocklist of networking stacks.
"""
import struct, sys, pathlib

NET = {"winhttp.dll","wininet.dll","ws2_32.dll","wsock32.dll","urlmon.dll",
       "wininet","winhttp","ws2_32","mswsock.dll","dnsapi.dll","iphlpapi.dll"}

def imports(path):
    b = pathlib.Path(path).read_bytes()
    pe = struct.unpack_from("<I", b, 0x3C)[0]
    magic = struct.unpack_from("<H", b, pe+24)[0]
    nsec = struct.unpack_from("<H", b, pe+6)[0]
    optsz = struct.unpack_from("<H", b, pe+20)[0]
    ddoff = pe + 24 + (112 if magic == 0x20b else 96)
    imp_rva = struct.unpack_from("<I", b, ddoff + 8)[0]
    if not imp_rva: return []
    sec = pe + 24 + optsz
    sections = []
    for i in range(nsec):
        o = sec + i*40
        name = b[o:o+8].rstrip(b"\0").decode(errors="replace")
        vsz, va, rsz, raw = struct.unpack_from("<IIII", b, o+8)
        sections.append((va, max(vsz, rsz), raw))
    def rva2off(r):
        for va, sz, raw in sections:
            if va <= r < va + sz: return raw + (r - va)
        return None
    out = []
    off = rva2off(imp_rva)
    if off is None: return []
    while True:
        dllrva = struct.unpack_from("<I", b, off+12)[0]
        if dllrva == 0: break
        no = rva2off(dllrva)
        end = b.index(b"\0", no)
        out.append(b[no:end].decode(errors="replace"))
        off += 20
    return out

bad = 0
for target in sys.argv[1:]:
    imps = imports(target)
    print(target)
    for d in imps: print("   ", d)
    hits = [d for d in imps if d.lower() in NET]
    if hits:
        print("  *** NETWORK IMPORTS FOUND:", hits); bad = 1
    else:
        print("  clean: no networking DLL")
print("VERDICT:", "FAIL" if bad else "PASS")
sys.exit(bad)
