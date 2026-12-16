"""Parser for Borland/Delphi .tds debug information files.

Layout (reverse-engineered against dcc32 10.4, signature "FB09";
"FB0A" accepted as well):

- Header: signature(4) + directory offset i32.
- Directory at that offset: header(u16 headerSize=16, u16 entrySize=12,
  u32 count, u32, u32) + entries(u16 kind, u16 module, u32 offset,
  u32 size). Offsets are absolute for kind >= 0x125; module-segment
  tables (kind 0x120) are relative to 28 (start of the module
  descriptor area right after the fixed header).
- Section kinds: 0x120 module segment tables, 0x125 per-module
  symbols, 0x127 per-module line info, 0x129 global data symbols,
  0x12B types, 0x130 names.
- Names: u32 count, then entries of (u8 length, bytes, 0x00).
  Symbol records reference names by 1-based index into this list.
- Symbol records (variable size by kind):
    0x16 global variable, 24B: kind, sub(0x0201/0x0202), segOffset u32,
      segment u32, typeIdx u32, nameIdx u32, 0 u32
    0x2E procedure, 24B: kind, sub u16, address u32, segment u32,
      typeIdx u32, nameIdx u32, 0 u32
    0x12 stack variable, 20B: kind, sub 0x0200, ebpOffset i32,
      typeIdx u32, nameIdx u32, 0 u32
    0x10 register variable, 18B: kind, sub u16, typeIdx u32,
      pad u16, nameIdx u32, 0 u32
    0x0E scope record, 16B: kind, sub 0x0211, six u16 link fields
    0x14 enum value, 18B: kind, sub u16, typeIdx u32, pad u16,
      nameIdx u32, 0 u32
    0x02 inline-name record: u32 totalSize, addr u32, seg u32,
      typeIdx u32, nameIdx u32, 0 u32, u8 nameLen, name bytes
  Records are emitted in scope order: a procedure record is followed
  by its parameter/local records until the next procedure record.
"""

from __future__ import annotations

import re
import struct
from dataclasses import dataclass, field


def _clean_global_name(name: str) -> str:
    """Win64 TDS stores global names with a decimal length prefix
    as text (e.g. '13XX64GlobalInt' for a 13-char name)."""
    m = re.match(r"^(\d+)(.+)$", name, re.DOTALL)
    if m and int(m.group(1)) == len(m.group(2)):
        return m.group(2)
    return name


# Byte signatures of member records (see TdsFile._parse_types): the
# F2 F1 pad at +6, and the record-member variant (sub 0x0204, 0x0406).
_RE_MEMBER_PAD = re.compile(rb"\xf2\xf1")
_RE_RECORD_MEMBER = re.compile(rb"\x04\x02\x06\x04")


def _demangle(name: str) -> str:
    """Minimal Itanium demangling for Borland x64 symbol names:
    _ZN<len><seg><len><seg>...E -> seg.seg..., _ZTRN... strips the
    type-record prefix. Returns the input unchanged when the name
    does not match the pattern."""
    s = name
    for prefix in ("_ZTRN", "_ZN", "_Z"):
        if s.startswith(prefix):
            s = s[len(prefix):]
            break
    else:
        return name
    parts: list[str] = []
    i = 0
    while i < len(s) and s[i].isdigit():
        j = i
        while j < len(s) and s[j].isdigit():
            j += 1
        ln = int(s[i:j])
        seg = s[j:j + ln]
        if len(seg) != ln:
            return name
        parts.append(seg)
        i = j + ln
    if not parts:
        return name
    return ".".join(parts)



# Byte signatures of member records (see TdsFile._parse_types): the
# F2 F1 pad at +6, and the record-member variant (sub 0x0204, 0x0406).
_RE_MEMBER_PAD = re.compile(rb"\xf2\xf1")
_RE_RECORD_MEMBER = re.compile(rb"\x04\x02\x06\x04")

@dataclass
class TdsSymbol:
    name: str
    kind: str  # global | proc | stackvar | regvar | enumval | other
    module: int = 0
    seg: int = 0
    offset: int = 0  # segment offset for global/proc
    ebp_offset: int = 0  # for stackvar
    type_idx: int = 0
    index: int = 0  # stream index within its section
    reg_code: int = 0  # CV register code for regvar (from trailing scope)


@dataclass
class TdsMember:
    name: str
    offset: int
    type_idx: int
    flags: int


@dataclass
class TdsType:
    name: str
    self_idx: int
    sub: int = 0  # header sub-kind: 4 = class, 5 = record, others vary
    members: list[TdsMember] = field(default_factory=list)


@dataclass
class TdsFile:
    names: list[str] = field(default_factory=list)
    sections: list[tuple[int, int, int, int]] = field(default_factory=list)
    symbols: list[TdsSymbol] = field(default_factory=list)
    # (section offset, [symbols]) per symbols section, stream order kept
    streams: list[list[TdsSymbol]] = field(default_factory=list)
    types: list[TdsType] = field(default_factory=list)
    types_by_name: dict[str, TdsType] = field(default_factory=dict)
    # self_idx and self_idx-1/-2 (variable typeIdx linkages vary by kind)
    types_by_self: dict[int, TdsType] = field(default_factory=dict)
    # typeIdx (and -1/-2 aliases) -> string kind for value decoding:
    # 'unicode' | 'ansi' | 'wide' | 'short'
    string_types: dict[int, str] = field(default_factory=dict)

    ptr_size: int = 4

    @classmethod
    def parse(cls, data: bytes, ptr_size: int = 4) -> "TdsFile":
        if len(data) < 8 or data[:4] not in (b"FB09", b"FB0A"):
            raise ValueError(f"not a TDS file (signature {data[:4]!r})")
        tds = cls()
        tds.ptr_size = ptr_size
        diroff, = struct.unpack_from("<i", data, 4)
        if not (0 < diroff < len(data)):
            raise ValueError("bad TDS directory offset")
        _hs, _es, cnt = struct.unpack_from("<HHI", data, diroff)
        for i in range(cnt):
            kind, mod, off, size = struct.unpack_from(
                "<HHII", data, diroff + 16 + 12 * i
            )
            tds.sections.append((kind, mod, off, size))
        tds.names = tds._parse_names(data)
        for kind, mod, off, size in tds.sections:
            if kind in (0x125, 0x129):
                stream = tds._parse_symbol_stream(data, off, size, mod, kind)
                tds.streams.append(stream)
                tds.symbols.extend(stream)
            elif kind == 0x12B:
                tds._parse_types(data, off, size)
        tds._collect_string_types(data)
        tds._fix_record_offsets()
        return tds

    _PRIMITIVE_SIZES = {
        "Boolean": 1, "Byte": 1, "ShortInt": 1, "AnsiChar": 1,
        "Word": 2, "SmallInt": 2, "Char": 2, "WideChar": 2,
        "Integer": 4, "Cardinal": 4, "LongWord": 4, "LongInt": 4,
        "Single": 4,
        "Int64": 8, "UInt64": 8, "Double": 8, "Currency": 8,
        "TDateTime": 8, "Extended": 8,
    }

    _PTR_SIZED = {
        "Pointer", "AnsiString", "UnicodeString", "string",
        "WideString", "RawByteString", "UTF8String",
        "NativeInt", "NativeUInt", "NativeUint", "ShortString",
    }

    # CodeView primitive type indexes (< 0x1000) -> size in bytes.
    _CV_PRIMITIVE_SIZES = {
        0x10: 1, 0x20: 1, 0x30: 1, 0x68: 1, 0x69: 1, 0x70: 1,
        0x11: 2, 0x21: 2, 0x31: 2, 0x71: 2, 0x72: 2, 0x73: 2, 0x7A: 2,
        0x12: 4, 0x22: 4, 0x32: 4, 0x74: 4, 0x75: 4, 0x40: 4, 0x7B: 4,
        0x13: 8, 0x23: 8, 0x33: 8, 0x76: 8, 0x77: 8, 0x41: 8,
    }

    @staticmethod
    def _numeric_leaf(data: bytes, q: int, end: int) -> int:
        """CodeView numeric leaf: values >= 0x8000 are type tags
        followed by the real value (LF_USHORT/LF_LONG/LF_ULONG)."""
        if q + 2 > end:
            return 0
        val, = struct.unpack_from("<H", data, q)
        if val < 0x8000:
            return val
        if val in (0x8001, 0x8002) and q + 4 <= end:
            return struct.unpack_from("<H", data, q + 2)[0]
        if val in (0x8003, 0x8004) and q + 6 <= end:
            return struct.unpack_from("<I", data, q + 2)[0]
        return 0

    def member_sizes(self, ttype: TdsType) -> list[int]:
        """Best-effort byte size of each member, for reading values:
        primitive size when known, else the gap to the next member
        (method pointers are 2 pointers wide), capped at 8."""
        sizes = []
        members = ttype.members
        for i, mem in enumerate(members):
            size = self._CV_PRIMITIVE_SIZES.get(mem.type_idx)
            if size is None:
                gap = members[i + 1].offset - mem.offset if i + 1 < len(members) else 0
                size = gap if gap in (1, 2, 4, 8) else self.ptr_size
            sizes.append(min(size, 8))
        return sizes

    def _type_size(self, type_idx: int) -> int:
        ttype = self.types_by_self.get(type_idx)
        if ttype is not None:
            demangled = _demangle(ttype.name).split("@")[-1].split(".")[-1]
            if demangled in self._PTR_SIZED:
                return self.ptr_size
            size = self._PRIMITIVE_SIZES.get(demangled)
            if size is not None:
                return size
        return self.ptr_size

    def _fix_record_offsets(self) -> None:
        """Fallback for record types whose stored member offsets look
        broken (not increasing): recompute them cumulatively from type
        sizes with natural alignment. With the offset read from the
        right place the stored values are normally exact."""
        for ttype in self.types:
            if ttype.sub != 5:
                continue
            offs = [m.offset for m in ttype.members]
            if offs and offs[0] == 0 and all(
                a < b for a, b in zip(offs, offs[1:])
            ):
                continue
            running = 0
            for member in ttype.members:
                size = self._type_size(member.type_idx)
                if size in (1, 2, 4, 8):
                    running = (running + size - 1) // size * size
                member.offset = running
                running += size

    def _collect_string_types(self, data: bytes) -> None:
        kinds = {
            "UnicodeString": "unicode",
            # The `string` alias type (modern Delphi default string).
            "string": "unicode",
            "AnsiString": "ansi",
            "RawByteString": "ansi",
            "UTF8String": "ansi",
            "WideString": "wide",
            "ShortString": "short",
        }
        for ttype in self.types:
            demangled = ttype.name.split("@")[-1]
            kind = kinds.get(demangled)
            if kind is None:
                continue
            for delta in (0, 1, 2):
                self.string_types.setdefault(ttype.self_idx - delta, kind)
        # String types may have header records without member runs.
        # Two header shapes carry (selfIdx, nameIdx):
        # kind 0x1C sub 4/5: self at nameField-18, header at -24
        # kind 0x0A sub 2:   self at nameField-10, header at -16
        wanted = {}
        for nm, kind in kinds.items():
            if nm in self.names:
                wanted[self.names.index(nm) + 1] = kind
        if not wanted:
            return
        for sect_kind, _mod, off, size in self.sections:
            if sect_kind != 0x12B:
                continue
            end = off + size
            for field, kind in wanted.items():
                pat = struct.pack("<I", field)
                i = data.find(pat, off, end)
                while i >= 0:
                    self_idx = None
                    if i - 16 >= off:
                        hkind, sub = struct.unpack_from("<HH", data, i - 16)
                        if hkind == 0x0A and sub == 2:
                            self_idx, = struct.unpack_from("<I", data, i - 10)
                    if self_idx is None and i - 24 >= off:
                        hkind, sub = struct.unpack_from("<HH", data, i - 24)
                        if hkind == 0x1C and sub in (4, 5):
                            self_idx, = struct.unpack_from("<I", data, i - 18)
                    if self_idx is not None:
                        for delta in (0, 1, 2):
                            self.string_types.setdefault(
                                self_idx - delta, kind)
                    i = data.find(pat, i + 1, end)

    def _parse_types(self, data: bytes, off: int, size: int) -> None:
        """Scan the types section (0x12B) for field-member records.

        Field members are 20-byte records: A, B, offset, magic 0xF1F2,
        flags (0x04xx), typeIdx, 3, nameIdx, pad. Consecutive members
        (20-byte stride, allowing one method-member gap) form a run
        belonging to the type whose kind-0x1C header (nameIdx at +24,
        self index at +6) precedes the run.
        """
        end = off + size
        cand: dict[int, TdsMember] = {}
        # Find candidate records with C-speed byte searches instead of
        # testing every offset in Python (the byte-by-byte loop was the
        # bulk of .tds load time on large projects).
        starts: set[int] = set()
        for m in _RE_MEMBER_PAD.finditer(data, off + 6, end):
            if m.start() + 14 <= end:
                starts.add(m.start() - 6)
        for m in _RE_RECORD_MEMBER.finditer(data, off + 4, end):
            if m.start() + 16 <= end:
                starts.add(m.start() - 4)
        for p in sorted(starts):
            flags, = struct.unpack_from("<H", data, p + 8)
            if (
                struct.unpack_from("<H", data, p + 6)[0] == 0xF1F2
                and flags & 0xFF00 == 0x0400
            ):
                nm, = struct.unpack_from("<I", data, p + 16)
                if 1 <= nm <= len(self.names):
                    # The leaf (0x0406 field, 0x0408 method, ...) starts at
                    # p+8 after the F2 F1 pad; its offset is the numeric
                    # leaf 8 bytes after the name index. Reading the u16 at
                    # p+4 took the *previous* member's offset, which shifted
                    # every field after a method pointer (8 bytes) by one.
                    moff = self._numeric_leaf(data, p + 24, end)
                    typ, = struct.unpack_from("<I", data, p + 10)
                    cand[p] = TdsMember(
                        self.names[nm - 1], moff, typ, flags)
            elif (
                struct.unpack_from("<H", data, p + 4)[0] == 0x0204
                and struct.unpack_from("<H", data, p + 6)[0] == 0x0406
            ):
                # Record-type member variant: sub 0x0204 at +4,
                # flags at +6, name at +14.
                nm, = struct.unpack_from("<I", data, p + 14)
                if 1 <= nm <= len(self.names):
                    typ, = struct.unpack_from("<I", data, p + 8)
                    # Same leaf, no pad: offset 8 bytes after the name.
                    moff = self._numeric_leaf(data, p + 22, end)
                    cand[p] = TdsMember(self.names[nm - 1], moff, typ, 0x0406)
        if not cand:
            return
        # Group into runs: stride 20, one 20-byte gap tolerated
        # (method members use a different record shape).
        positions = sorted(cand)
        runs: list[list[int]] = []
        cur = [positions[0]]
        for a, b in zip(positions, positions[1:]):
            if b - a <= 40:
                cur.append(b)
            else:
                runs.append(cur)
                cur = [b]
        runs.append(cur)
        by_self: dict[int, TdsType] = {}
        for run in runs:
            if len(run) < 1:
                continue
            start = run[0]
            header = self._find_type_header(data, start, off)
            if header is None:
                continue
            self_idx, type_name, sub = header
            # Methods (0x0408) and other leaves keep the run contiguous
            # but are not data fields; debug_fields listed them with
            # garbage type indexes.
            members = [cand[p] for p in run if cand[p].flags == 0x0406]
            if sub == 4:
                # Stored offsets include the VMT slot; members keep the
                # offset within the instance data (callers add ptr_size).
                for mem in members:
                    mem.offset = max(0, mem.offset - self.ptr_size)
            ttype = by_self.get(self_idx)
            if ttype is not None:
                ttype.members.extend(members)
            else:
                ttype = TdsType(type_name, self_idx, sub, members)
                by_self[self_idx] = ttype
                self.types.append(ttype)
                self.types_by_name.setdefault(type_name, ttype)
                # Demangled alias: last '@'-segment (class name in
                # namespaced builds, e.g. '@Unit@TClass' -> 'TClass'),
                # or the Itanium-demangled class name on Win64.
                if "@" in type_name:
                    self.types_by_name.setdefault(type_name.split("@")[-1], ttype)
                demangled = _demangle(type_name)
                if demangled != type_name:
                    self.types_by_name.setdefault(demangled, ttype)
                    self.types_by_name.setdefault(demangled.split(".")[-1], ttype)
                for delta in (0, 1, 2):
                    self.types_by_self.setdefault(self_idx - delta, ttype)
            # Hybrid sanity: a leaf reading past the next record (e.g.
            # last field before a method member) can produce garbage;
            # fall back to cumulative layout for implausible jumps.
            # Idempotent for already-merged member lists.
            # The first member is never rewritten: in a descendant class it
            # starts after all inherited fields (TForm descendants at ~0x3CC),
            # and a 64-byte jump limit is legal after arrays, records and
            # ShortStrings. Only a decreasing or absurd offset is garbage.
            prev_off = 0
            prev_size = 0
            for i, mem in enumerate(ttype.members):
                if i > 0 and (
                    mem.offset < prev_off or mem.offset - prev_off > 0x100000
                ):
                    mem.offset = prev_off + prev_size
                prev_off = mem.offset
                prev_size = self._type_size(mem.type_idx)

    def _find_type_header(self, data: bytes, run_start: int, sect_off: int):
        """Nearest kind-0x1C type header before a member run."""
        best = None
        q = max(sect_off, run_start - 96)
        while q + 28 <= run_start:
            kind, sub = struct.unpack_from("<HH", data, q)
            if kind == 0x1C and sub in (4, 5):
                nm, = struct.unpack_from("<I", data, q + 24)
                if 1 <= nm <= len(self.names):
                    self_idx, = struct.unpack_from("<I", data, q + 6)
                    best = (self_idx, self.names[nm - 1], sub)
            q += 2
        return best

    def type_for_idx(self, type_idx: int) -> TdsType | None:
        return self.types_by_self.get(type_idx)

    def _parse_names(self, data: bytes) -> list[str]:
        for kind, _mod, off, size in self.sections:
            if kind != 0x130:
                continue
            cnt, = struct.unpack_from("<I", data, off)
            p = off + 4
            out: list[str] = []
            for _ in range(cnt):
                ln = data[p]
                out.append(data[p + 1:p + 1 + ln].decode("latin1"))
                p += ln + 2
            return out
        return []

    def name(self, idx1: int) -> str:
        """Name by 1-based record field (0 = none)."""
        if 1 <= idx1 <= len(self.names):
            return self.names[idx1 - 1]
        return ""

    # -- symbol streams -------------------------------------------------

    def _u32(self, d: bytes, o: int) -> int:
        return struct.unpack_from("<I", d, o)[0]

    _SIZES = {0x16: 24, 0x2E: 24, 0x3E: 24, 0x60: 24, 0x0D: 24, 0x40: 24, 0x12: 20, 0x10: 18, 0x0E: 16, 0x14: 18}

    def _parse_symbol_stream(
        self, data: bytes, off: int, size: int, mod: int, sect_kind: int
    ) -> list[TdsSymbol]:
        end = off + size
        p = off
        # Section header: 32 bytes for 0x129, 24 bytes for 0x125.
        hdr = 32 if sect_kind == 0x129 else 24
        if size >= hdr:
            p += hdr
        out: list[TdsSymbol] = []
        idx = 0
        while p + 4 <= end:
            kind, sub = struct.unpack_from("<HH", data, p)
            if kind == 0x16 and p + 24 <= end:  # global variable
                addr, seg, typ, nm, _z = struct.unpack_from("<IIIII", data, p + 4)
                out.append(TdsSymbol(
                    _clean_global_name(self.name(nm)),
                    "global", mod, seg, addr, 0, typ, idx))
                p += 24
            elif kind == 0 and sub == 0 and p + 8 <= end and struct.unpack_from("<H", data, p + 6)[0] in (0x0204, 0x0205):
                # 4-byte zero marker in front of an extended proc record
                # (first record of a unit stream).
                p += 4
                continue
            elif sub in (0x0204, 0x0205) and p + 49 <= end and self._ext_proc_ok(data, p):
                # Extended procedure record: addr/seg/type/name at +28..+40;
                # sub 0x0205 carries an inline length-prefixed name at +48.
                addr, seg, typ, nm = struct.unpack_from("<IIII", data, p + 28)
                ln = data[p + 48] if sub == 0x0205 else 0
                inline = data[p + 49:p + 49 + ln].decode("latin1") if ln else ""
                valid = bool(inline) and all(32 <= ord(c) < 127 for c in inline)
                out.append(TdsSymbol(
                    inline if valid else self.name(nm),
                    "proc", mod, seg, addr, 0, typ, idx))
                p += 49 + ln if valid else 48
            elif kind in (0x2E, 0x3E, 0x60, 0x0D, 0x40) and p + 24 <= end:  # procedure
                addr, seg, typ, nm, _z = struct.unpack_from("<IIIII", data, p + 4)
                out.append(TdsSymbol(
                    self.name(nm), "proc", mod, seg, addr, 0, typ, idx))
                p += 24
            elif kind == 0x12 and p + 20 <= end:  # stack variable
                loc, typ, nm, _z = struct.unpack_from("<iIII", data, p + 4)
                out.append(TdsSymbol(
                    self.name(nm), "stackvar", mod, 0, 0, loc, typ, idx))
                p += 20
            elif kind == 0x10 and p + 18 <= end:  # register variable
                typ, _pad, nm, _z = struct.unpack_from("<IHHI", data, p + 4)
                out.append(TdsSymbol(
                    self.name(nm), "regvar", mod, 0, 0, 0, typ, idx))
                p += 18
            elif kind == 0x0E and p + 16 <= end:  # scope record
                # A scope record trailing a register variable carries
                # its CV register code at +14.
                if out and out[-1].kind == "regvar" and not out[-1].reg_code:
                    code, = struct.unpack_from("<H", data, p + 14)
                    out[-1].reg_code = code
                p += 16
            elif kind == 0x14 and p + 18 <= end:  # enum value
                typ, _pad, nm, _z = struct.unpack_from("<IHHI", data, p + 4)
                out.append(TdsSymbol(
                    self.name(nm), "enumval", mod, 0, 0, 0, typ, idx))
                p += 18
            elif kind == 0x02 and p + 52 <= end:  # block record
                # Bare 4-byte scope marker when a plausible normal
                # record follows immediately; otherwise a 52-byte
                # block header (proc identity u32s at +32..), optional
                # inline name at +52, then nested child records.
                if self._plausible(data, p + 4, end):
                    p += 4
                    continue
                addr, seg, typ, nm = struct.unpack_from("<IIII", data, p + 32)
                ln = data[p + 52]
                inline = data[p + 53:p + 53 + ln].decode("latin1")
                valid = bool(inline) and all(32 <= ord(c) < 127 for c in inline)
                if addr != 0:  # addr==0: unit-init block, not a proc
                    out.append(TdsSymbol(
                        inline if valid else self.name(nm),
                        "proc", mod, seg, addr, 0, typ, idx))
                p += 53 + ln if valid else 52
            else:
                p = self._resync(data, p + 2, end)
                if p is None:
                    break
                continue
            # Validate next record start; resync over padding if needed.
            if p + 4 <= end and not self._plausible(data, p, end):
                q = self._resync(data, p, end)
                if q is None:
                    break
                p = q
                continue
            idx += 1
        return out

    def _ext_proc_ok(self, data: bytes, p: int) -> bool:
        addr, seg, _typ, nm = struct.unpack_from("<IIII", data, p + 28)
        return addr != 0 and 1 <= seg <= 32 and 1 <= nm <= len(self.names)

    def _plausible(self, data: bytes, q: int, end: int) -> bool:
        """Sanity-check a record start: known kind, nameIdx in range,
        segment small, address nonzero where applicable."""
        if q + 8 > end:
            return False
        kind, _sub = struct.unpack_from("<HH", data, q)
        if kind not in self._SIZES and kind != 0x02:
            return False
        if kind == 0x02:
            return True
        name_off = {0x16: 16, 0x2E: 16, 0x3E: 16, 0x60: 16, 0x0D: 16, 0x40: 16, 0x12: 12,
                    0x10: 10, 0x14: 10, 0x0E: None}[kind]
        if name_off is None:
            return True
        if q + name_off + 4 > end:
            return False
        nm, = struct.unpack_from("<I", data, q + name_off)
        if not (1 <= nm <= len(self.names)):
            return False
        if kind in (0x16, 0x2E, 0x3E, 0x60, 0x0D, 0x40):
            addr, seg = struct.unpack_from("<II", data, q + 4)
            if addr == 0 or not (1 <= seg <= 32):
                return False
        if kind == 0x12:
            loc, = struct.unpack_from("<i", data, q + 4)
            if not (-65536 <= loc <= 65536):
                return False
        return True

    def _resync(self, data: bytes, start: int, end: int):
        """Find the next plausible record start at or after start."""
        for q in range(start, min(start + 512, end - 4)):
            if not self._plausible(data, q, end):
                continue
            kind, _sub = struct.unpack_from("<HH", data, q)
            # Require the following record to also start plausibly.
            nxt = q + (53 if kind == 0x02 else self._SIZES[kind])
            if nxt + 4 > end:
                return q
            if self._plausible(data, nxt, end):
                return q
        return None

    # -- queries ----------------------------------------------------------

    def globals_named(self, text: str) -> list[TdsSymbol]:
        """Data symbols whose name contains text (case-insensitive)."""
        low = text.lower()
        return [s for s in self.symbols
                if s.kind == "global" and low in s.name.lower()]

    def proc_vars(self, stream: list[TdsSymbol], proc: TdsSymbol) -> list[TdsSymbol]:
        """Parameter/local records following proc in its stream."""
        out: list[TdsSymbol] = []
        seen = False
        for s in stream:
            if s is proc:
                seen = True
                continue
            if not seen:
                continue
            if s.kind == "proc":
                break
            if s.kind in ("stackvar", "regvar"):
                out.append(s)
        return out

    def proc_at(self, stream: list[TdsSymbol], seg: int, off: int):
        """Innermost procedure record containing (seg, off), or None."""
        best = None
        for s in stream:
            if s.kind != "proc" or s.seg != seg:
                continue
            if s.offset <= off and (best is None or s.offset > best.offset):
                best = s
        return best
