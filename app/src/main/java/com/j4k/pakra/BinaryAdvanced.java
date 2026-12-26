package com.j4k.pakra;

import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.io.RandomAccessFile;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * Advanced, defensive binary tools: a lite x86/x64 disassembler, a
 * packer/protector heuristic detector, a VirusTotal lookup link, PE
 * resource extraction and a PE DLL dependency tree.
 *
 * Pure Java, no Android dependencies, and independent of BinaryAnalyzer
 * (its own minimal PE parser lives here). Every offset/count/size read
 * from the file is bounds-checked and capped, so a malformed or hostile
 * binary produces a partial report or a zero count instead of a crash
 * or an out-of-memory error. Nothing here executes the analysed file.
 *
 * Honesty notes: the disassembler is a basic length-decoder with
 * mnemonics for common opcodes (not a full disassembler; SSE/AVX and
 * rare forms are shown as db bytes or generic placeholders), and the
 * packer detector is heuristic evidence, never proof.
 */
public final class BinaryAdvanced {

    /** Hard cap on bytes loaded into memory for PE parsing (64 MB). */
    public static final long MAX_LOAD_BYTES = 64L * 1024L * 1024L;
    /** Hard cap on instructions decoded by {@link #disassembleLite}. */
    public static final int MAX_INSNS = 2000;
    /** Hard cap on one extracted resource (32 MB). */
    public static final long MAX_RESOURCE_BYTES = 32L * 1024L * 1024L;
    /** Hard cap on total extracted resource bytes (128 MB). */
    public static final long MAX_TOTAL_RESOURCE_BYTES = 128L * 1024L * 1024L;
    /** Hard cap on extracted resource files. */
    public static final int MAX_RESOURCE_FILES = 1024;
    /** Hard cap on DLL tree depth (root imports are depth 1). */
    public static final int MAX_DLL_DEPTH = 3;

    private static final int MAX_SECTIONS = 96;
    private static final int MAX_IMPORT_DLLS = 512;
    private static final int MAX_IMPORT_FUNCS_PER_DLL = 4096;
    private static final int MAX_IMPORT_FUNCS_TOTAL = 20000;
    private static final int MAX_RESOURCE_ENTRIES_VISITED = 8192;
    private static final int MAX_RESOURCE_DIR_ENTRIES = 2048;
    private static final int MAX_RESOURCE_DEPTH = 8;
    private static final int MAX_DLL_NODES = 512;
    private static final int MAX_SEARCH_DIR_FILES = 10000;
    private static final int MAX_NAME_CHARS = 512;
    private static final long MAX_ENTROPY_SAMPLE = 1024L * 1024L;
    private static final long MAX_SIGNATURE_SCAN_REGION = 2L * 1024L * 1024L;

    private BinaryAdvanced() {
    }

    // ==================================================================
    // 1. Lite x86/x64 disassembler
    // ==================================================================

    /**
     * Decodes up to {@code maxInsns} instructions (clamped to
     * 1..{@link #MAX_INSNS}) starting at {@code fileOffset}.
     *
     * This is a lite/heuristic length-decoder: common integer opcodes
     * get real mnemonics, unknown bytes are emitted as {@code db 0x..}
     * and decoding resynchronises at the next byte. 32- vs 64-bit mode
     * is detected from the PE/ELF header when present (ARM binaries are
     * reported as unsupported instead of decoded as garbage); otherwise
     * 64-bit mode is assumed and the header line says so. Branch targets
     * are file offsets, not virtual addresses.
     */
    public static String disassembleLite(File file, long fileOffset, int maxInsns) {
        StringBuilder sb = new StringBuilder();
        sb.append("Disassembly (lite/heuristic length-decoder, common opcodes only;\n");
        sb.append("unknown bytes shown as db, targets are file offsets, not VAs)\n");
        if (file == null || !file.isFile()) {
            sb.append("File not found.\n");
            return sb.toString();
        }
        long fileLen = file.length();
        if (fileOffset < 0 || fileOffset >= fileLen) {
            sb.append("Offset ").append(fileOffset)
                    .append(" is outside the file (size ").append(fileLen).append(" bytes).\n");
            return sb.toString();
        }
        int cap = maxInsns;
        if (cap < 1) {
            cap = 1;
        }
        if (cap > MAX_INSNS) {
            cap = MAX_INSNS;
        }

        Mode mode = detectMode(file);
        if (mode.unsupported != null) {
            sb.append("Unsupported for lite disassembly: ").append(mode.unsupported)
                    .append(" (this decoder is x86/x64 only).\n");
            return sb.toString();
        }
        sb.append("Mode: ").append(mode.is64 ? "x86-64" : "x86-32")
                .append(" (").append(mode.source).append("), start offset 0x")
                .append(Long.toHexString(fileOffset).toUpperCase(Locale.US))
                .append(", max ").append(cap).append(" instructions\n\n");

        // Longest x86 instruction is 15 bytes; read a little past the
        // last requested instruction so truncation means real EOF.
        long want = Math.min(fileLen - fileOffset, (long) cap * 15L + 15L);
        byte[] data = readSlice(file, fileOffset, (int) want);
        if (data.length == 0) {
            sb.append("Could not read bytes at that offset.\n");
            return sb.toString();
        }

        int pos = 0;
        int count = 0;
        while (count < cap && pos < data.length) {
            Decoded d = decodeOne(data, pos, fileOffset + pos, mode.is64);
            if (d.truncated) {
                sb.append(String.format(Locale.US, "%08X: ", fileOffset + pos));
                sb.append(hexBytes(data, pos, data.length - pos));
                sb.append("  (truncated at end of file)\n");
                break;
            }
            int len = Math.max(1, Math.min(d.length, data.length - pos));
            sb.append(String.format(Locale.US, "%08X: ", fileOffset + pos));
            String bytes = hexBytes(data, pos, len);
            sb.append(bytes);
            for (int i = bytes.length(); i < 32; i++) {
                sb.append(' ');
            }
            sb.append(d.text).append('\n');
            pos += len;
            count++;
        }
        sb.append("\nDecoded ").append(count).append(" instruction(s)");
        if (count >= cap && pos < data.length) {
            sb.append(" (cap reached; more bytes follow)");
        }
        sb.append(".\n");
        return sb.toString();
    }

    private static final class Mode {
        boolean is64 = true;
        String source = "assumed, no PE/ELF header found";
        String unsupported;
    }

    /** Detects x86-32/x86-64 (or an unsupported arch) from PE/ELF headers. */
    private static Mode detectMode(File file) {
        Mode mode = new Mode();
        byte[] head = readSlice(file, 0, 4096);
        if (head.length >= 20 && head[0] == 0x7F && head[1] == 'E'
                && head[2] == 'L' && head[3] == 'F') {
            int elfClass = head[4] & 0xFF;
            boolean littleEndian = (head[5] & 0xFF) != 2;
            int machine = littleEndian ? u16(head, 18)
                    : (((head[18] & 0xFF) << 8) | (head[19] & 0xFF));
            if (machine == 62) {
                mode.is64 = true;
                mode.source = "ELF x86-64 header";
            } else if (machine == 3) {
                mode.is64 = false;
                mode.source = "ELF x86-32 header";
            } else if (machine == 183 || machine == 40) {
                mode.unsupported = "ARM ELF binary";
            } else if (elfClass == 2) {
                mode.is64 = true;
                mode.source = "ELF 64-bit class, machine " + machine;
            } else if (elfClass == 1) {
                mode.is64 = false;
                mode.source = "ELF 32-bit class, machine " + machine;
            }
            return mode;
        }
        Pe pe = parsePe(head.length >= 64 ? readSlice(file, 0, 1024 * 1024) : head);
        if (pe != null) {
            if (pe.machine == 0x8664) {
                mode.is64 = true;
                mode.source = "PE x86-64 header";
            } else if (pe.machine == 0x14C) {
                mode.is64 = false;
                mode.source = "PE x86-32 header";
            } else if (pe.machine == 0xAA64 || pe.machine == 0x1C0 || pe.machine == 0x1C4) {
                mode.unsupported = "ARM PE binary (machine 0x"
                        + Integer.toHexString(pe.machine) + ")";
            } else {
                mode.is64 = pe.is64;
                mode.source = "PE header, machine 0x" + Integer.toHexString(pe.machine);
            }
        }
        return mode;
    }

    private static final class Decoded {
        int length = 1;
        String text = "db 0x00";
        boolean truncated;
    }

    /** Mutable decode cursor for one instruction. */
    private static final class Cursor {
        final byte[] b;
        final int start;
        final long fileOff;
        final boolean is64;
        int p;
        boolean p66;
        boolean p67;
        int rex;              // 0 = no REX prefix, else 0x40..0x4F
        String prefix = "";   // lock/rep/segment text, already spaced
        boolean truncated;

        Cursor(byte[] b, int start, long fileOff, boolean is64) {
            this.b = b;
            this.start = start;
            this.p = start;
            this.fileOff = fileOff;
            this.is64 = is64;
        }

        boolean need(int n) {
            if (p + n > b.length) {
                truncated = true;
                return false;
            }
            return true;
        }

        int u8() {
            if (!need(1)) {
                return 0;
            }
            return b[p++] & 0xFF;
        }

        int peek() {
            return p < b.length ? b[p] & 0xFF : -1;
        }

        /** Reads n little-endian bytes as a sign-extended value. */
        long immSigned(int n) {
            if (!need(n)) {
                return 0;
            }
            long v = 0;
            for (int i = n - 1; i >= 0; i--) {
                v = (v << 8) | (b[p + i] & 0xFFL);
            }
            p += n;
            int shift = 64 - n * 8;
            return (v << shift) >> shift;
        }

        long immUnsigned(int n) {
            if (!need(n)) {
                return 0;
            }
            long v = 0;
            for (int i = n - 1; i >= 0; i--) {
                v = (v << 8) | (b[p + i] & 0xFFL);
            }
            p += n;
            return v;
        }

        int opSize() {
            if ((rex & 0x08) != 0) {
                return 8;
            }
            return p66 ? 2 : 4;
        }

        /** Immediate size for 0x81-style forms (REX.W still imm32). */
        int immSize() {
            return p66 ? 2 : 4;
        }

        int addrSize() {
            if (p67) {
                return is64 ? 4 : 2;
            }
            return is64 ? 8 : 4;
        }
    }

    private static final String[] ALU = {
            "add", "or", "adc", "sbb", "and", "sub", "xor", "cmp"};
    private static final String[] CC = {
            "o", "no", "b", "ae", "e", "ne", "be", "a",
            "s", "ns", "p", "np", "l", "ge", "le", "g"};
    private static final String[] SHIFT = {
            "rol", "ror", "rcl", "rcr", "shl", "shr", "sal", "sar"};
    private static final String[] GROUP3 = {
            "test", "test", "not", "neg", "mul", "imul", "div", "idiv"};
    private static final String[] GROUP5 = {
            "inc", "dec", "call", "callf", "jmp", "jmpf", "push", "?"};
    private static final String[] SEG = {
            "es", "cs", "ss", "ds", "fs", "gs", "?", "?"};

    private static String regName(int idx, int size, boolean hasRex) {
        String[] r64 = {"rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi"};
        String[] r32 = {"eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi"};
        String[] r16 = {"ax", "cx", "dx", "bx", "sp", "bp", "si", "di"};
        String[] r8Rex = {"al", "cl", "dl", "bl", "spl", "bpl", "sil", "dil"};
        String[] r8NoRex = {"al", "cl", "dl", "bl", "ah", "ch", "dh", "bh"};
        if (idx < 0) {
            idx = 0;
        }
        if (idx >= 8) {
            if (size == 1) {
                return "r" + idx + "b";
            }
            if (size == 2) {
                return "r" + idx + "w";
            }
            if (size == 4) {
                return "r" + idx + "d";
            }
            return "r" + idx;
        }
        if (size == 1) {
            return hasRex ? r8Rex[idx] : r8NoRex[idx];
        }
        if (size == 2) {
            return r16[idx];
        }
        if (size == 4) {
            return r32[idx];
        }
        return r64[idx];
    }

    private static String accName(int size) {
        return regName(0, size, true);
    }

    private static String sizePtr(int size) {
        if (size == 1) {
            return "byte ptr";
        }
        if (size == 2) {
            return "word ptr";
        }
        if (size == 4) {
            return "dword ptr";
        }
        return "qword ptr";
    }

    private static String hexUnsigned(long v) {
        return "0x" + Long.toUnsignedString(v, 16);
    }

    private static String hex(long v) {
        if (v < 0) {
            return "-0x" + Long.toHexString(-v);
        }
        return "0x" + Long.toHexString(v);
    }

    private static String hexBytes(byte[] b, int off, int len) {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < len && off + i < b.length; i++) {
            if (i > 0) {
                sb.append(' ');
            }
            sb.append(String.format(Locale.US, "%02X", b[off + i] & 0xFF));
        }
        return sb.toString();
    }

    /** Parsed ModRM (+ optional SIB/displacement). */
    private static final class ModRm {
        int mod;
        int reg;        // reg field, REX.R already applied
        int rmReg;      // register index when mod == 3 (REX.B applied)
        String mem;     // "[...]" text when mod != 3, else null
        boolean hasRex;

        String regText(int size) {
            return regName(reg, size, hasRex);
        }

        String rmText(int size) {
            if (mod == 3) {
                return regName(rmReg, size, hasRex);
            }
            return sizePtr(size) + " " + mem;
        }

        String memText() {
            return mod == 3 ? regName(rmReg, 8, hasRex) : mem;
        }
    }

    /**
     * Consumes ModRM/SIB/displacement and renders the r/m operand.
     * Returns null (cursor.truncated set) when bytes run out.
     */
    private static ModRm readModRm(Cursor c) {
        if (!c.need(1)) {
            return null;
        }
        int m = c.u8();
        ModRm r = new ModRm();
        r.mod = (m >> 6) & 3;
        r.reg = ((m >> 3) & 7) | ((c.rex & 0x04) != 0 ? 8 : 0);
        int rm = m & 7;
        r.hasRex = c.rex != 0;
        if (r.mod == 3) {
            r.rmReg = rm | ((c.rex & 0x01) != 0 ? 8 : 0);
            return r;
        }
        StringBuilder mem = new StringBuilder("[");
        boolean wrote = false;
        if (!c.is64 && c.p67) {
            // 16-bit addressing forms.
            String[] forms = {"bx+si", "bx+di", "bp+si", "bp+di", "si", "di", "bp", "bx"};
            long disp = 0;
            boolean hasDisp = false;
            if (r.mod == 0 && rm == 6) {
                disp = c.immUnsigned(2);
                hasDisp = true;
                mem.append(hex(disp));
                wrote = true;
            } else {
                mem.append(forms[rm]);
                wrote = true;
                if (r.mod == 1) {
                    disp = c.immSigned(1);
                    hasDisp = true;
                } else if (r.mod == 2) {
                    disp = c.immSigned(2);
                    hasDisp = true;
                }
            }
            if (c.truncated) {
                return null;
            }
            if (hasDisp && !(r.mod == 0 && rm == 6) && disp != 0) {
                mem.append(disp < 0 ? "-" : "+").append(hex(Math.abs(disp)));
            }
            mem.append(']');
            r.mem = mem.toString();
            return r;
        }
        int addrSize = c.addrSize();
        long disp = 0;
        boolean hasDisp = false;
        boolean ripRelative = false;
        if (rm == 4) {
            // SIB byte.
            if (!c.need(1)) {
                return null;
            }
            int sib = c.u8();
            int scale = 1 << ((sib >> 6) & 3);
            int index = ((sib >> 3) & 7) | ((c.rex & 0x02) != 0 ? 8 : 0);
            int base = (sib & 7) | ((c.rex & 0x01) != 0 ? 8 : 0);
            boolean noBase = r.mod == 0 && (sib & 7) == 5;
            if (!noBase) {
                mem.append(regName(base, addrSize, true));
                wrote = true;
            }
            // index == rsp (4 without REX.X) means "no index".
            if (!(index == 4)) {
                if (wrote) {
                    mem.append('+');
                }
                mem.append(regName(index, addrSize, true));
                if (scale != 1) {
                    mem.append('*').append(scale);
                }
                wrote = true;
            }
            if (noBase) {
                disp = c.immSigned(4);
                hasDisp = true;
            } else if (r.mod == 1) {
                disp = c.immSigned(1);
                hasDisp = true;
            } else if (r.mod == 2) {
                disp = c.immSigned(4);
                hasDisp = true;
            }
        } else if (r.mod == 0 && rm == 5) {
            disp = c.immSigned(4);
            hasDisp = true;
            ripRelative = c.is64;
            if (ripRelative) {
                mem.append("rip");
                wrote = true;
            }
        } else {
            int base = rm | ((c.rex & 0x01) != 0 ? 8 : 0);
            mem.append(regName(base, addrSize, true));
            wrote = true;
            if (r.mod == 1) {
                disp = c.immSigned(1);
                hasDisp = true;
            } else if (r.mod == 2) {
                disp = c.immSigned(4);
                hasDisp = true;
            }
        }
        if (c.truncated) {
            return null;
        }
        if (hasDisp) {
            if (!wrote) {
                mem.append(hex(disp & 0xFFFFFFFFL));
            } else if (disp != 0 || ripRelative) {
                mem.append(disp < 0 ? "-" : "+").append(hex(Math.abs(disp)));
            }
        }
        mem.append(']');
        r.mem = mem.toString();
        return r;
    }

    private static Decoded done(Cursor c, String text) {
        Decoded d = new Decoded();
        if (c.truncated) {
            d.truncated = true;
            d.length = Math.max(1, c.b.length - c.start);
            return d;
        }
        d.length = c.p - c.start;
        if (d.length > 15) {
            // Longer than any legal x86 instruction: resync as db.
            d.length = 1;
            d.text = "db " + hex(c.b[c.start] & 0xFF) + "  (over-long encoding, lite)";
            return d;
        }
        if (d.length < 1) {
            d.length = 1;
        }
        d.text = c.prefix + text;
        return d;
    }

    private static Decoded db(Cursor c, int op) {
        return done(c, "db " + hex(op));
    }

    /** Branch target as a file offset, given the relative displacement. */
    private static String relTarget(Cursor c, long rel) {
        long target = c.fileOff + (c.p - c.start) + rel;
        return hex(target);
    }

    private static Decoded decodeOne(byte[] b, int start, long fileOff, boolean is64) {
        Cursor c = new Cursor(b, start, fileOff, is64);
        // Legacy prefixes, then an optional REX (64-bit). A legacy
        // prefix after REX cancels the REX on real hardware.
        while (true) {
            int v = c.peek();
            if (v < 0) {
                c.truncated = true;
                return done(c, "");
            }
            if (v == 0xF0 || v == 0xF2 || v == 0xF3 || v == 0x2E || v == 0x36
                    || v == 0x3E || v == 0x26 || v == 0x64 || v == 0x65
                    || v == 0x66 || v == 0x67) {
                c.u8();
                c.rex = 0;
                if (v == 0x66) {
                    c.p66 = true;
                } else if (v == 0x67) {
                    c.p67 = true;
                } else if (v == 0xF0) {
                    c.prefix += "lock ";
                } else if (v == 0xF2) {
                    c.prefix += "repne ";
                } else if (v == 0xF3) {
                    c.prefix += "rep ";
                } else if (v == 0x64) {
                    c.prefix += "fs: ";
                } else if (v == 0x65) {
                    c.prefix += "gs: ";
                }
                // Other segment overrides are length-only here.
                continue;
            }
            if (is64 && v >= 0x40 && v <= 0x4F) {
                c.rex = c.u8();
                continue;
            }
            break;
        }
        if (!c.need(1)) {
            return done(c, "");
        }
        int op = c.u8();
        int size = c.opSize();

        // ALU block 0x00..0x3D (low 3 bits 0..5).
        if (op < 0x40 && (op & 7) < 6) {
            String name = ALU[(op >> 3) & 7];
            int form = op & 7;
            if (form == 4) {
                long imm = c.immUnsigned(1);
                return done(c, name + " al, " + hex(imm));
            }
            if (form == 5) {
                long imm = c.immSigned(c.immSize());
                return done(c, name + " " + accName(size) + ", " + hex(imm));
            }
            int sz = (form & 1) == 0 ? 1 : size;
            ModRm m = readModRm(c);
            if (m == null) {
                return done(c, "");
            }
            if (form < 2) {
                return done(c, name + " " + m.rmText(sz) + ", " + m.regText(sz));
            }
            return done(c, name + " " + m.regText(sz) + ", " + m.rmText(sz));
        }

        // 32-bit-only inc/dec reg (REX in 64-bit, handled above).
        if (!is64 && op >= 0x40 && op <= 0x47) {
            return done(c, "inc " + regName(op - 0x40, size, false));
        }
        if (!is64 && op >= 0x48 && op <= 0x4F) {
            return done(c, "dec " + regName(op - 0x48, size, false));
        }
        if (op >= 0x50 && op <= 0x57) {
            int idx = (op - 0x50) | ((c.rex & 0x01) != 0 ? 8 : 0);
            return done(c, "push " + regName(idx, c.p66 ? 2 : (is64 ? 8 : 4), true));
        }
        if (op >= 0x58 && op <= 0x5F) {
            int idx = (op - 0x58) | ((c.rex & 0x01) != 0 ? 8 : 0);
            return done(c, "pop " + regName(idx, c.p66 ? 2 : (is64 ? 8 : 4), true));
        }
        if (op >= 0x70 && op <= 0x7F) {
            long rel = c.immSigned(1);
            return done(c, "j" + CC[op - 0x70] + " " + relTarget(c, rel));
        }
        if (op >= 0x91 && op <= 0x97) {
            int idx = (op - 0x90) | ((c.rex & 0x01) != 0 ? 8 : 0);
            return done(c, "xchg " + accName(size) + ", " + regName(idx, size, c.rex != 0));
        }
        if (op >= 0xB0 && op <= 0xB7) {
            int idx = (op - 0xB0) | ((c.rex & 0x01) != 0 ? 8 : 0);
            long imm = c.immUnsigned(1);
            return done(c, "mov " + regName(idx, 1, c.rex != 0) + ", " + hex(imm));
        }
        if (op >= 0xB8 && op <= 0xBF) {
            int idx = (op - 0xB8) | ((c.rex & 0x01) != 0 ? 8 : 0);
            long imm = size == 8 ? c.immUnsigned(8) : c.immUnsigned(size);
            return done(c, "mov " + regName(idx, size, c.rex != 0) + ", " + hexUnsigned(imm));
        }

        switch (op) {
            case 0x0F:
                return decode0F(c);
            case 0x63: {
                ModRm m = readModRm(c);
                if (m == null) {
                    return done(c, "");
                }
                if (is64) {
                    return done(c, "movsxd " + m.regText(size) + ", " + m.rmText(4));
                }
                return done(c, "arpl " + m.rmText(2) + ", " + m.regText(2));
            }
            case 0x68: {
                long imm = c.immSigned(c.immSize());
                return done(c, "push " + hex(imm));
            }
            case 0x69: {
                ModRm m = readModRm(c);
                if (m == null) {
                    return done(c, "");
                }
                long imm = c.immSigned(c.immSize());
                return done(c, "imul " + m.regText(size) + ", " + m.rmText(size)
                        + ", " + hex(imm));
            }
            case 0x6A: {
                long imm = c.immSigned(1);
                return done(c, "push " + hex(imm));
            }
            case 0x6B: {
                ModRm m = readModRm(c);
                if (m == null) {
                    return done(c, "");
                }
                long imm = c.immSigned(1);
                return done(c, "imul " + m.regText(size) + ", " + m.rmText(size)
                        + ", " + hex(imm));
            }
            case 0x80:
            case 0x81:
            case 0x83: {
                ModRm m = readModRm(c);
                if (m == null) {
                    return done(c, "");
                }
                int sz = op == 0x80 ? 1 : size;
                long imm = op == 0x81 ? c.immSigned(c.immSize()) : c.immSigned(1);
                String name = ALU[m.reg & 7];
                return done(c, name + " " + m.rmText(sz) + ", " + hex(imm));
            }
            case 0x82: {
                if (is64) {
                    return db(c, op);
                }
                ModRm m = readModRm(c);
                if (m == null) {
                    return done(c, "");
                }
                long imm = c.immSigned(1);
                return done(c, ALU[m.reg & 7] + " " + m.rmText(1) + ", " + hex(imm));
            }
            case 0x84:
            case 0x85: {
                ModRm m = readModRm(c);
                if (m == null) {
                    return done(c, "");
                }
                int sz = op == 0x84 ? 1 : size;
                return done(c, "test " + m.rmText(sz) + ", " + m.regText(sz));
            }
            case 0x86:
            case 0x87: {
                ModRm m = readModRm(c);
                if (m == null) {
                    return done(c, "");
                }
                int sz = op == 0x86 ? 1 : size;
                return done(c, "xchg " + m.rmText(sz) + ", " + m.regText(sz));
            }
            case 0x88:
            case 0x89:
            case 0x8A:
            case 0x8B: {
                ModRm m = readModRm(c);
                if (m == null) {
                    return done(c, "");
                }
                int sz = (op & 1) == 0 ? 1 : size;
                if (op < 0x8A) {
                    return done(c, "mov " + m.rmText(sz) + ", " + m.regText(sz));
                }
                return done(c, "mov " + m.regText(sz) + ", " + m.rmText(sz));
            }
            case 0x8C: {
                ModRm m = readModRm(c);
                if (m == null) {
                    return done(c, "");
                }
                return done(c, "mov " + m.rmText(2) + ", " + SEG[m.reg & 7]);
            }
            case 0x8D: {
                ModRm m = readModRm(c);
                if (m == null) {
                    return done(c, "");
                }
                return done(c, "lea " + m.regText(size) + ", " + m.memText());
            }
            case 0x8E: {
                ModRm m = readModRm(c);
                if (m == null) {
                    return done(c, "");
                }
                return done(c, "mov " + SEG[m.reg & 7] + ", " + m.rmText(2));
            }
            case 0x8F: {
                ModRm m = readModRm(c);
                if (m == null) {
                    return done(c, "");
                }
                if ((m.reg & 7) != 0) {
                    return done(c, "pop " + m.rmText(is64 ? 8 : 4) + "  (/ " + (m.reg & 7) + ", lite)");
                }
                return done(c, "pop " + m.rmText(c.p66 ? 2 : (is64 ? 8 : 4)));
            }
            case 0x90:
                if (c.prefix.contains("rep")) {
                    c.prefix = "";
                    return done(c, "pause");
                }
                if ((c.rex & 0x01) != 0) {
                    return done(c, "xchg " + accName(size) + ", r8"
                            + (size == 4 ? "d" : size == 2 ? "w" : ""));
                }
                return done(c, "nop");
            case 0x98:
                return done(c, size == 8 ? "cdqe" : size == 2 ? "cbw" : "cwde");
            case 0x99:
                return done(c, size == 8 ? "cqo" : size == 2 ? "cwd" : "cdq");
            case 0x9A: {
                if (is64) {
                    return db(c, op);
                }
                long off = c.immUnsigned(c.p66 ? 2 : 4);
                long seg = c.immUnsigned(2);
                return done(c, "callf " + hex(seg) + ":" + hex(off));
            }
            case 0x9C:
                return done(c, is64 ? "pushfq" : "pushfd");
            case 0x9D:
                return done(c, is64 ? "popfq" : "popfd");
            case 0x9E:
                return done(c, "sahf");
            case 0x9F:
                return done(c, "lahf");
            case 0xA0:
            case 0xA1:
            case 0xA2:
            case 0xA3: {
                long addr = c.immUnsigned(c.addrSize());
                int sz = (op & 1) == 0 ? 1 : size;
                String mem = sizePtr(sz) + " [" + hexUnsigned(addr) + "]";
                if (op < 0xA2) {
                    return done(c, "mov " + accName(sz) + ", " + mem);
                }
                return done(c, "mov " + mem + ", " + accName(sz));
            }
            case 0xA4:
            case 0xA5:
            case 0xA6:
            case 0xA7:
            case 0xAA:
            case 0xAB:
            case 0xAC:
            case 0xAD:
            case 0xAE:
            case 0xAF: {
                String[] names = {"movs", "movs", "cmps", "cmps", "", "",
                        "stos", "stos", "lods", "lods", "scas", "scas"};
                int sz = (op & 1) == 0 ? 1 : size;
                String suffix = sz == 1 ? "b" : sz == 2 ? "w" : sz == 4 ? "d" : "q";
                return done(c, names[op - 0xA4] + suffix);
            }
            case 0xA8: {
                long imm = c.immUnsigned(1);
                return done(c, "test al, " + hex(imm));
            }
            case 0xA9: {
                long imm = c.immSigned(c.immSize());
                return done(c, "test " + accName(size) + ", " + hex(imm));
            }
            case 0xC0:
            case 0xC1: {
                ModRm m = readModRm(c);
                if (m == null) {
                    return done(c, "");
                }
                long imm = c.immUnsigned(1);
                int sz = op == 0xC0 ? 1 : size;
                return done(c, SHIFT[m.reg & 7] + " " + m.rmText(sz) + ", " + hex(imm));
            }
            case 0xC2: {
                long imm = c.immUnsigned(2);
                return done(c, "ret " + hex(imm));
            }
            case 0xC3:
                return done(c, "ret");
            case 0xC4:
            case 0xC5: {
                if (is64) {
                    // VEX prefix: length is heuristic in lite mode.
                    int vexBytes = op == 0xC4 ? 2 : 1;
                    if (!c.need(vexBytes + 1)) {
                        return done(c, "");
                    }
                    c.p += vexBytes;
                    int vexOp = c.u8();
                    ModRm m = readModRm(c);
                    if (m == null) {
                        return done(c, "");
                    }
                    return done(c, "vex 0x" + Integer.toHexString(vexOp)
                            + " " + m.rmText(size) + "  (SSE/AVX, lite length)");
                }
                ModRm m = readModRm(c);
                if (m == null) {
                    return done(c, "");
                }
                return done(c, (op == 0xC4 ? "les " : "lds ")
                        + m.regText(size) + ", " + m.memText());
            }
            case 0xC6:
            case 0xC7: {
                ModRm m = readModRm(c);
                if (m == null) {
                    return done(c, "");
                }
                int sz = op == 0xC6 ? 1 : size;
                long imm = op == 0xC6 ? c.immUnsigned(1) : c.immSigned(c.immSize());
                return done(c, "mov " + m.rmText(sz) + ", " + hex(imm));
            }
            case 0xC8: {
                long frame = c.immUnsigned(2);
                long level = c.immUnsigned(1);
                return done(c, "enter " + hex(frame) + ", " + hex(level));
            }
            case 0xC9:
                return done(c, "leave");
            case 0xCA: {
                long imm = c.immUnsigned(2);
                return done(c, "retf " + hex(imm));
            }
            case 0xCB:
                return done(c, "retf");
            case 0xCC:
                return done(c, "int3");
            case 0xCD: {
                long imm = c.immUnsigned(1);
                return done(c, "int " + hex(imm));
            }
            case 0xCE:
                return is64 ? db(c, op) : done(c, "into");
            case 0xCF:
                return done(c, is64 ? "iretq" : "iretd");
            case 0xD0:
            case 0xD1:
            case 0xD2:
            case 0xD3: {
                ModRm m = readModRm(c);
                if (m == null) {
                    return done(c, "");
                }
                int sz = (op & 1) == 0 ? 1 : size;
                String count = op < 0xD2 ? "1" : "cl";
                return done(c, SHIFT[m.reg & 7] + " " + m.rmText(sz) + ", " + count);
            }
            case 0xD4:
            case 0xD5: {
                if (is64) {
                    return db(c, op);
                }
                long imm = c.immUnsigned(1);
                return done(c, (op == 0xD4 ? "aam " : "aad ") + hex(imm));
            }
            case 0xD6:
                return is64 ? db(c, op) : done(c, "salc");
            case 0xD7:
                return done(c, "xlat");
            case 0xD8:
            case 0xD9:
            case 0xDA:
            case 0xDB:
            case 0xDC:
            case 0xDD:
            case 0xDE:
            case 0xDF: {
                ModRm m = readModRm(c);
                if (m == null) {
                    return done(c, "");
                }
                return done(c, "x87 " + hex(op) + " /" + (m.reg & 7)
                        + " " + m.rmText(4) + "  (lite)");
            }
            case 0xE0:
            case 0xE1:
            case 0xE2:
            case 0xE3: {
                String[] names = {"loopne", "loope", "loop",
                        is64 && !c.p67 ? "jrcxz" : "jecxz"};
                long rel = c.immSigned(1);
                return done(c, names[op - 0xE0] + " " + relTarget(c, rel));
            }
            case 0xE4:
            case 0xE5:
            case 0xE6:
            case 0xE7: {
                long imm = c.immUnsigned(1);
                int sz = (op & 1) == 0 ? 1 : size;
                if (op < 0xE6) {
                    return done(c, "in " + accName(sz) + ", " + hex(imm));
                }
                return done(c, "out " + hex(imm) + ", " + accName(sz));
            }
            case 0xE8: {
                long rel = c.immSigned(c.immSize());
                return done(c, "call " + relTarget(c, rel));
            }
            case 0xE9: {
                long rel = c.immSigned(c.immSize());
                return done(c, "jmp " + relTarget(c, rel));
            }
            case 0xEA: {
                if (is64) {
                    return db(c, op);
                }
                long off = c.immUnsigned(c.p66 ? 2 : 4);
                long seg = c.immUnsigned(2);
                return done(c, "jmpf " + hex(seg) + ":" + hex(off));
            }
            case 0xEB: {
                long rel = c.immSigned(1);
                return done(c, "jmp " + relTarget(c, rel));
            }
            case 0xEC:
            case 0xED:
            case 0xEE:
            case 0xEF: {
                int sz = (op & 1) == 0 ? 1 : size;
                if (op < 0xEE) {
                    return done(c, "in " + accName(sz) + ", dx");
                }
                return done(c, "out dx, " + accName(sz));
            }
            case 0xF1:
                return done(c, "int1");
            case 0xF4:
                return done(c, "hlt");
            case 0xF5:
                return done(c, "cmc");
            case 0xF6:
            case 0xF7: {
                ModRm m = readModRm(c);
                if (m == null) {
                    return done(c, "");
                }
                int sz = op == 0xF6 ? 1 : size;
                int sub = m.reg & 7;
                if (sub == 0 || sub == 1) {
                    long imm = op == 0xF6 ? c.immUnsigned(1) : c.immSigned(c.immSize());
                    return done(c, "test " + m.rmText(sz) + ", " + hex(imm));
                }
                String operand = sub >= 4
                        ? accName(sz) + ", " + m.rmText(sz) : m.rmText(sz);
                return done(c, GROUP3[sub] + " " + operand);
            }
            case 0xF8:
                return done(c, "clc");
            case 0xF9:
                return done(c, "stc");
            case 0xFA:
                return done(c, "cli");
            case 0xFB:
                return done(c, "sti");
            case 0xFC:
                return done(c, "cld");
            case 0xFD:
                return done(c, "std");
            case 0xFE: {
                ModRm m = readModRm(c);
                if (m == null) {
                    return done(c, "");
                }
                int sub = m.reg & 7;
                if (sub > 1) {
                    return done(c, "db-group fe /" + sub + " " + m.rmText(1) + "  (lite)");
                }
                return done(c, (sub == 0 ? "inc " : "dec ") + m.rmText(1));
            }
            case 0xFF: {
                ModRm m = readModRm(c);
                if (m == null) {
                    return done(c, "");
                }
                int sub = m.reg & 7;
                // inc/dec use the operand size; call/jmp/push default to
                // 64-bit in long mode (0x66 makes them 16-bit).
                int sz = sub <= 1 ? size : (c.p66 ? 2 : (is64 ? 8 : 4));
                if (sub == 7) {
                    return done(c, "db-group ff /7 " + m.rmText(sz) + "  (lite)");
                }
                return done(c, GROUP5[sub] + " " + m.rmText(sz));
            }
            default:
                break;
        }

        // 32-bit-only segment push/pop and BCD adjusts.
        if (!is64) {
            switch (op) {
                case 0x06:
                    return done(c, "push es");
                case 0x07:
                    return done(c, "pop es");
                case 0x0E:
                    return done(c, "push cs");
                case 0x16:
                    return done(c, "push ss");
                case 0x17:
                    return done(c, "pop ss");
                case 0x1E:
                    return done(c, "push ds");
                case 0x1F:
                    return done(c, "pop ds");
                case 0x27:
                    return done(c, "daa");
                case 0x2F:
                    return done(c, "das");
                case 0x37:
                    return done(c, "aaa");
                case 0x3F:
                    return done(c, "aas");
                case 0x60:
                    return done(c, "pushad");
                case 0x61:
                    return done(c, "popad");
                case 0x62: {
                    ModRm m = readModRm(c);
                    if (m == null) {
                        return done(c, "");
                    }
                    return done(c, "bound " + m.regText(size) + ", " + m.memText());
                }
                default:
                    break;
            }
        }
        return db(c, op);
    }

    /** Two-byte 0x0F escape, common forms only. */
    private static Decoded decode0F(Cursor c) {
        if (!c.need(1)) {
            return done(c, "");
        }
        int op = c.u8();
        int size = c.opSize();
        if (op >= 0x80 && op <= 0x8F) {
            long rel = c.immSigned(c.immSize());
            return done(c, "j" + CC[op - 0x80] + " " + relTarget(c, rel));
        }
        if (op >= 0x90 && op <= 0x9F) {
            ModRm m = readModRm(c);
            if (m == null) {
                return done(c, "");
            }
            return done(c, "set" + CC[op - 0x90] + " " + m.rmText(1));
        }
        if (op >= 0x40 && op <= 0x4F) {
            ModRm m = readModRm(c);
            if (m == null) {
                return done(c, "");
            }
            return done(c, "cmov" + CC[op - 0x40] + " " + m.regText(size)
                    + ", " + m.rmText(size));
        }
        switch (op) {
            case 0x05:
                return done(c, "syscall");
            case 0x07:
                return done(c, "sysret");
            case 0x0B:
                return done(c, "ud2");
            case 0x0D: {
                ModRm m = readModRm(c);
                if (m == null) {
                    return done(c, "");
                }
                return done(c, "prefetch " + m.memText());
            }
            case 0x1E: {
                int next = c.peek();
                if (next == 0xFA || next == 0xFB) {
                    c.u8();
                    c.prefix = "";
                    return done(c, next == 0xFA ? "endbr64" : "endbr32");
                }
                ModRm m = readModRm(c);
                if (m == null) {
                    return done(c, "");
                }
                return done(c, "nop " + m.rmText(size) + "  (hint, lite)");
            }
            case 0x1F: {
                ModRm m = readModRm(c);
                if (m == null) {
                    return done(c, "");
                }
                return done(c, "nop " + m.rmText(size));
            }
            case 0x31:
                return done(c, "rdtsc");
            case 0xA2:
                return done(c, "cpuid");
            case 0xA3:
            case 0xAB:
            case 0xB3:
            case 0xBB: {
                String name = op == 0xA3 ? "bt" : op == 0xAB ? "bts"
                        : op == 0xB3 ? "btr" : "btc";
                ModRm m = readModRm(c);
                if (m == null) {
                    return done(c, "");
                }
                return done(c, name + " " + m.rmText(size) + ", " + m.regText(size));
            }
            case 0xAE: {
                ModRm m = readModRm(c);
                if (m == null) {
                    return done(c, "");
                }
                if (m.mod == 3 && (m.reg & 7) >= 5) {
                    String[] fences = {"", "", "", "", "", "lfence", "mfence", "sfence"};
                    return done(c, fences[m.reg & 7]);
                }
                return done(c, "0f ae /" + (m.reg & 7) + " " + m.rmText(size) + "  (lite)");
            }
            case 0xAF: {
                ModRm m = readModRm(c);
                if (m == null) {
                    return done(c, "");
                }
                return done(c, "imul " + m.regText(size) + ", " + m.rmText(size));
            }
            case 0xB0:
            case 0xB1: {
                ModRm m = readModRm(c);
                if (m == null) {
                    return done(c, "");
                }
                int sz = op == 0xB0 ? 1 : size;
                return done(c, "cmpxchg " + m.rmText(sz) + ", " + m.regText(sz));
            }
            case 0xB6:
            case 0xB7:
            case 0xBE:
            case 0xBF: {
                ModRm m = readModRm(c);
                if (m == null) {
                    return done(c, "");
                }
                int srcSize = (op & 1) == 0 ? 1 : 2;
                String name = op < 0xBE ? "movzx" : "movsx";
                return done(c, name + " " + m.regText(size) + ", " + m.rmText(srcSize));
            }
            case 0xBA: {
                ModRm m = readModRm(c);
                if (m == null) {
                    return done(c, "");
                }
                long imm = c.immUnsigned(1);
                String[] names = {"?", "?", "?", "?", "bt", "bts", "btr", "btc"};
                return done(c, names[m.reg & 7] + " " + m.rmText(size) + ", " + hex(imm));
            }
            case 0xC0:
            case 0xC1: {
                ModRm m = readModRm(c);
                if (m == null) {
                    return done(c, "");
                }
                int sz = op == 0xC0 ? 1 : size;
                return done(c, "xadd " + m.rmText(sz) + ", " + m.regText(sz));
            }
            case 0xC8:
            case 0xC9:
            case 0xCA:
            case 0xCB:
            case 0xCC:
            case 0xCD:
            case 0xCE:
            case 0xCF: {
                int idx = (op - 0xC8) | ((c.rex & 0x01) != 0 ? 8 : 0);
                return done(c, "bswap " + regName(idx, size == 2 ? 4 : size, true));
            }
            case 0x38:
            case 0x3A: {
                if (!c.need(1)) {
                    return done(c, "");
                }
                int op3 = c.u8();
                ModRm m = readModRm(c);
                if (m == null) {
                    return done(c, "");
                }
                String extra = "";
                if (op == 0x3A) {
                    long imm = c.immUnsigned(1);
                    extra = ", " + hex(imm);
                }
                return done(c, "0f " + Integer.toHexString(op) + " "
                        + Integer.toHexString(op3) + " " + m.rmText(size)
                        + extra + "  (SSE/AVX, lite)");
            }
            default: {
                // Many remaining 0F opcodes are SSE with a ModRM; consume
                // it so the stream usually stays aligned, labelled lite.
                // A few are known no-ModRM forms.
                if (op == 0xAA || op == 0xA0 || op == 0xA1 || op == 0xA8
                        || op == 0xA9 || op == 0x30 || op == 0x32 || op == 0x33
                        || op == 0x37 || op == 0x77 || op == 0x06 || op == 0x08
                        || op == 0x09) {
                    String name = op == 0xA0 ? "push fs" : op == 0xA1 ? "pop fs"
                            : op == 0xA8 ? "push gs" : op == 0xA9 ? "pop gs"
                            : op == 0x77 ? "emms" : "0f " + Integer.toHexString(op);
                    return done(c, name + "  (lite)");
                }
                ModRm m = readModRm(c);
                if (m == null) {
                    return done(c, "");
                }
                return done(c, "0f " + Integer.toHexString(op) + " "
                        + m.rmText(size) + "  (lite)");
            }
        }
    }

    // ==================================================================
    // 2. Packer / protector detector (heuristic)
    // ==================================================================

    /**
     * Heuristic packer/protector check for PE files (plus a UPX check
     * for ELF). Evidence lines are listed first, then a verdict.
     * Section-name signatures are strong evidence; entropy, few
     * imports, writable+executable sections, TLS callbacks and overlay
     * are only weak signals that also occur in legitimate software
     * (installers, .NET apps, signed binaries). Absence of evidence
     * does not prove a file is unpacked.
     */
    public static String packerDetector(File file) {
        StringBuilder sb = new StringBuilder();
        sb.append("Packer / protector check (heuristic evidence, not proof)\n");
        if (file == null || !file.isFile()) {
            sb.append("File not found.\n");
            return sb.toString();
        }
        long fileLen = file.length();
        byte[] data = readUpTo(file, MAX_LOAD_BYTES);
        if (data.length == 0) {
            sb.append("Could not read the file (empty or unreadable).\n");
            return sb.toString();
        }
        if (fileLen > data.length) {
            sb.append("Note: file is ").append(fileLen).append(" bytes; only the first ")
                    .append(data.length).append(" bytes were analysed (cap).\n");
        }
        double overallEntropy = entropy(data, 0, data.length);
        sb.append("Size: ").append(fileLen).append(" bytes, overall entropy ")
                .append(fmt(overallEntropy)).append(" / 8.000 (sampled)\n");

        boolean isElf = data.length >= 4 && data[0] == 0x7F && data[1] == 'E'
                && data[2] == 'L' && data[3] == 'F';
        Pe pe = isElf ? null : parsePe(data);

        List<String> evidence = new ArrayList<>();
        String identified = null;
        int score = 0;

        if (isElf) {
            sb.append("Format: ELF\n");
            long upxAt = findSignature(data, "upx!");
            if (upxAt >= 0) {
                identified = "UPX";
                evidence.add("STRONG: \"UPX!\" magic at file offset " + hex(upxAt)
                        + " (UPX-packed ELF)");
                score += 10;
            }
            if (findSignature(data, "upx") >= 0 && identified == null) {
                evidence.add("WEAK: \"UPX\" string present (may be a mention, not packing)");
                score += 1;
            }
            if (overallEntropy >= 7.2 && fileLen >= 16384) {
                evidence.add("WEAK: high overall entropy " + fmt(overallEntropy)
                        + " (compressed/encrypted-looking content)");
                score += 2;
            }
            appendVerdict(sb, evidence, identified, score);
            return sb.toString();
        }

        if (pe == null) {
            sb.append("Format: not PE or ELF (or header is malformed/truncated)\n");
            String sig = scanStringSignatures(data, evidence);
            if (sig != null) {
                identified = sig;
                score += 4;
            }
            if (overallEntropy >= 7.2 && fileLen >= 16384) {
                evidence.add("WEAK: high overall entropy " + fmt(overallEntropy));
                score += 2;
            }
            appendVerdict(sb, evidence, identified, score);
            return sb.toString();
        }

        sb.append("Format: PE ").append(pe.is64 ? "64-bit" : "32-bit")
                .append(", machine ").append(machineName(pe.machine))
                .append(", ").append(pe.sections.size()).append(" section(s), entry RVA ")
                .append(hex(pe.entryRva)).append('\n');

        boolean isDotNet = pe.dirRva.length > 14 && pe.dirRva[14] != 0;
        if (isDotNet) {
            evidence.add("NOTE: .NET (CLR) header present; managed assemblies "
                    + "legitimately have few native imports and high-entropy sections");
        }

        // --- Section-name signatures (strong) + per-section signals ---
        Section entrySection = null;
        for (int i = 0; i < pe.sections.size(); i++) {
            Section s = pe.sections.get(i);
            String lower = s.name.toLowerCase(Locale.US);
            String sigName = sectionSignature(lower);
            if (sigName != null) {
                evidence.add("STRONG: section \"" + s.name + "\" is a known "
                        + sigName + " signature");
                if (identified == null) {
                    identified = sigName;
                }
                score += 10;
            }
            long span = Math.max(s.vsize, s.rawSize);
            if (pe.entryRva >= s.va && pe.entryRva < s.va + span && span > 0) {
                entrySection = s;
                if (i == pe.sections.size() - 1 && pe.sections.size() > 1) {
                    evidence.add("WEAK: entry point is in the last section (\""
                            + s.name + "\"), typical of a packer stub");
                    score += 1;
                }
            }
            boolean writable = (s.characteristics & 0x80000000L) != 0;
            boolean executable = (s.characteristics & 0x20000000L) != 0;
            if (writable && executable) {
                evidence.add("MEDIUM: section \"" + s.name
                        + "\" is both writable and executable (self-unpacking code "
                        + "needs this; normal code sections are read+execute)");
                score += 2;
                if (entrySection == s) {
                    evidence.add("MEDIUM: entry point runs inside that "
                            + "writable+executable section");
                    score += 2;
                }
            }
            if (s.rawSize == 0 && s.vsize >= 65536) {
                evidence.add("MEDIUM: section \"" + s.name + "\" has virtual size "
                        + s.vsize + " but no raw data on disk (space reserved for "
                        + "unpacked code, e.g. UPX0-style)");
                score += 2;
            } else if (s.vsize > s.rawSize * 4 && s.vsize >= 262144 && s.rawSize > 0) {
                evidence.add("WEAK: section \"" + s.name + "\" expands "
                        + s.rawSize + " -> " + s.vsize + " bytes in memory");
                score += 1;
            }
            if (s.rawSize >= 4096 && s.rawPtr >= 0 && s.rawPtr < data.length) {
                int avail = (int) Math.min(s.rawSize, data.length - s.rawPtr);
                double e = entropy(data, (int) s.rawPtr, avail);
                if (e >= 7.2) {
                    evidence.add("MEDIUM: section \"" + s.name + "\" entropy "
                            + fmt(e) + " (compressed/encrypted-looking)");
                    score += 2;
                    if (entrySection == s) {
                        score += 1;
                    }
                }
            }
        }
        if (pe.sections.size() <= 2 && fileLen >= 65536 && !isDotNet) {
            evidence.add("WEAK: only " + pe.sections.size()
                    + " section(s) for a " + fileLen + "-byte file");
            score += 1;
        }
        if (overallEntropy >= 7.2 && fileLen >= 16384) {
            evidence.add("WEAK: high overall entropy " + fmt(overallEntropy));
            score += 1;
        }

        // --- String signatures (medium/weak; can be mere mentions) ---
        String stringSig = scanStringSignatures(data, evidence);
        if (stringSig != null && identified == null) {
            identified = stringSig;
            score += 3;
        } else if (stringSig != null) {
            score += 1;
        }

        // --- Imports ---
        List<Import> imports = parseImports(data, pe);
        int funcCount = 0;
        for (Import imp : imports) {
            funcCount += imp.functions.size();
        }
        sb.append("Imports: ").append(imports.size()).append(" DLL(s), ")
                .append(funcCount).append(" function(s)\n");
        if (!isDotNet) {
            if (imports.isEmpty() && fileLen >= 16384) {
                evidence.add("MEDIUM: no imported DLLs at all (a normal Windows "
                        + "program imports at least KERNEL32; drivers/native "
                        + "binaries are an exception)");
                score += 2;
            } else if (imports.size() <= 2 && funcCount <= 10 && fileLen >= 20480) {
                evidence.add("MEDIUM: very few imports (" + imports.size()
                        + " DLL(s), " + funcCount + " function(s)) for a "
                        + fileLen + "-byte file; real imports are often "
                        + "resolved at runtime by a packer stub");
                score += 2;
            }
            if (imports.size() == 1 && funcCount > 0 && funcCount <= 12) {
                boolean resolverOnly = true;
                for (String fn : imports.get(0).functions) {
                    String f = fn.toLowerCase(Locale.US);
                    if (!(f.startsWith("loadlibrary") || f.equals("getprocaddress")
                            || f.startsWith("virtualalloc") || f.startsWith("virtualprotect")
                            || f.equals("exitprocess") || f.equals("getmodulehandlea")
                            || f.equals("getmodulehandlew") || f.startsWith("rtl")
                            || f.startsWith("#"))) {
                        resolverOnly = false;
                        break;
                    }
                }
                if (resolverOnly) {
                    evidence.add("STRONG-ish: the only imports are loader/resolver "
                            + "functions (LoadLibrary/GetProcAddress style), the "
                            + "classic packer-stub pattern");
                    score += 3;
                }
            }
        }

        // --- TLS callbacks ---
        if (pe.dirRva.length > 9 && pe.dirRva[9] != 0 && pe.dirSize[9] != 0) {
            String tlsNote = "NOTE: TLS directory present";
            long tlsOff = rvaToOffset(pe, data.length, pe.dirRva[9]);
            if (tlsOff >= 0) {
                // AddressOfCallBacks is the 4th pointer-sized field.
                int ptrSize = pe.is64 ? 8 : 4;
                long callbacksField = tlsOff + 3L * ptrSize;
                if (callbacksField + ptrSize <= data.length) {
                    long callbacksVa = pe.is64
                            ? u64(data, (int) callbacksField)
                            : u32(data, (int) callbacksField);
                    if (callbacksVa != 0) {
                        long callbacksRva = callbacksVa - pe.imageBase;
                        long callbacksOff = callbacksRva >= 0
                                ? rvaToOffset(pe, data.length, callbacksRva) : -1;
                        long first = -1;
                        if (callbacksOff >= 0 && callbacksOff + ptrSize <= data.length) {
                            first = pe.is64 ? u64(data, (int) callbacksOff)
                                    : u32(data, (int) callbacksOff);
                        }
                        if (first > 0) {
                            tlsNote = "MEDIUM: TLS callback(s) present (code runs "
                                    + "before the entry point; used by some "
                                    + "protectors, also by some legitimate C++/.NET code)";
                            score += 1;
                        } else {
                            tlsNote = "NOTE: TLS directory present but no callback "
                                    + "pointer could be verified";
                        }
                    }
                }
            }
            evidence.add(tlsNote);
        }

        // --- Overlay (data past the last section, excluding signature) ---
        long imageEnd = 0;
        for (Section s : pe.sections) {
            if (s.rawSize > 0) {
                imageEnd = Math.max(imageEnd, s.rawPtr + s.rawSize);
            }
        }
        long certStart = -1;
        long certSize = 0;
        if (pe.dirRva.length > 4 && pe.dirRva[4] != 0) {
            // Certificate table "RVA" is really a file offset.
            certStart = pe.dirRva[4];
            certSize = pe.dirSize[4];
        }
        if (imageEnd > 0 && fileLen > imageEnd) {
            long overlay = fileLen - imageEnd;
            if (certStart >= imageEnd && certSize > 0) {
                overlay -= Math.min(certSize, overlay);
                evidence.add("NOTE: Authenticode signature present ("
                        + certSize + " bytes, not counted as overlay)");
            }
            if (overlay > 0) {
                evidence.add("WEAK: " + overlay + " byte(s) of overlay data after "
                        + "the last section (installers and self-extractors do "
                        + "this too; some packers append the payload here)");
                score += 1;
            }
        }

        appendVerdict(sb, evidence, identified, score);
        return sb.toString();
    }

    private static void appendVerdict(StringBuilder sb, List<String> evidence,
                                      String identified, int score) {
        sb.append("\nEvidence:\n");
        if (evidence.isEmpty()) {
            sb.append("- none found\n");
        } else {
            for (String e : evidence) {
                sb.append("- ").append(e).append('\n');
            }
        }
        sb.append("\nVerdict: ");
        if (identified != null && score >= 10) {
            sb.append("Likely packed/protected with ").append(identified)
                    .append(" (signature evidence above).");
        } else if (score >= 6) {
            sb.append("Likely packed/protected")
                    .append(identified != null ? " (possibly " + identified + ")" : "")
                    .append(" based on combined heuristic signals.");
        } else if (score >= 3) {
            sb.append("Suspicious / possibly packed")
                    .append(identified != null ? " (possibly " + identified + ")" : "")
                    .append(", but the signals also occur in legitimate software.");
        } else {
            sb.append("No strong packer/protector evidence found. "
                    + "This does not prove the file is unpacked.");
        }
        sb.append("\nScore: ").append(score)
                .append(" (heuristic points; signatures weigh most)\n");
    }

    /** Known packer/protector section names (lowercase) -> product. */
    private static String sectionSignature(String lowerName) {
        if (lowerName.equals("upx0") || lowerName.equals("upx1")
                || lowerName.equals("upx2") || lowerName.equals(".upx0")
                || lowerName.equals(".upx1")) {
            return "UPX";
        }
        if (lowerName.equals(".themida") || lowerName.equals("themida")) {
            return "Themida";
        }
        if (lowerName.equals(".vmp0") || lowerName.equals(".vmp1")
                || lowerName.equals(".vmp2") || lowerName.equals(".vmp")) {
            return "VMProtect";
        }
        if (lowerName.equals("aspack") || lowerName.equals(".aspack")) {
            return "ASPack";
        }
        if (lowerName.equals(".adata")) {
            return "ASPack (adata section)";
        }
        if (lowerName.equals("mpress1") || lowerName.equals("mpress2")
                || lowerName.equals(".mpress")) {
            return "MPRESS";
        }
        if (lowerName.equals("petite") || lowerName.equals(".petite")) {
            return "Petite";
        }
        if (lowerName.equals(".nsp0") || lowerName.equals(".nsp1")
                || lowerName.equals(".nsp2") || lowerName.equals("nspack")
                || lowerName.equals(".nspack")) {
            return "NsPack";
        }
        if (lowerName.equals(".winlice") || lowerName.equals("winlicense")
                || lowerName.equals(".winlicense")) {
            return "WinLicense";
        }
        if (lowerName.equals(".enigma1") || lowerName.equals(".enigma2")
                || lowerName.equals("enigma") || lowerName.equals(".enigma")) {
            return "Enigma Protector";
        }
        if (lowerName.equals(".obsidium") || lowerName.equals("obsidium")) {
            return "Obsidium";
        }
        if (lowerName.equals(".pec1") || lowerName.equals(".pec2")
                || lowerName.equals("pecompact")) {
            return "PECompact";
        }
        if (lowerName.equals(".fsg") || lowerName.equals("fsg")) {
            return "FSG";
        }
        if (lowerName.equals(".mew") || lowerName.equals("mew")) {
            return "MEW";
        }
        if (lowerName.equals(".rlpack") || lowerName.equals("rlpack")) {
            return "RLPack";
        }
        if (lowerName.startsWith(".yoda") || lowerName.equals("yoda")) {
            return "yoda's Protector";
        }
        return null;
    }

    /**
     * Scans the first/last regions for packer name strings. Returns the
     * first product matched, adding an evidence line per match. String
     * hits are weaker than section names (a file can merely mention a
     * packer), so they never identify on their own at full strength.
     */
    private static String scanStringSignatures(byte[] data, List<String> evidence) {
        String[][] sigs = {
                {"upx!", "UPX"},
                {"themida", "Themida"},
                {"winlicense", "WinLicense"},
                {"vmprotect", "VMProtect"},
                {"aspack", "ASPack"},
                {"mpress", "MPRESS"},
                {"nspack", "NsPack"},
                {"enigma protector", "Enigma Protector"},
                {"obsidium", "Obsidium"},
                {"pecompact", "PECompact"},
                {"exestealth", "ExeStealth"},
                {"rlpack", "RLPack"},
        };
        String first = null;
        for (String[] sig : sigs) {
            long at = findSignature(data, sig[0]);
            if (at >= 0) {
                evidence.add("MEDIUM: \"" + sig[0] + "\" string at file offset "
                        + hex(at) + " (" + sig[1] + " marker; could also be a "
                        + "plain text mention)");
                if (first == null) {
                    first = sig[1];
                }
            }
        }
        return first;
    }

    /**
     * Case-insensitive ASCII search limited to the first and last
     * {@link #MAX_SIGNATURE_SCAN_REGION} bytes (where packer stubs and
     * overlays live). Returns the file offset or -1.
     */
    private static long findSignature(byte[] data, String needleLower) {
        int n = needleLower.length();
        if (n == 0 || data.length < n) {
            return -1;
        }
        long region = Math.min(data.length, MAX_SIGNATURE_SCAN_REGION);
        long hit = findInRange(data, needleLower, 0, (int) region);
        if (hit >= 0) {
            return hit;
        }
        int tailStart = (int) Math.max(0, data.length - region);
        if (tailStart > 0) {
            return findInRange(data, needleLower, tailStart, data.length);
        }
        return -1;
    }

    private static long findInRange(byte[] data, String needleLower, int from, int to) {
        int n = needleLower.length();
        int last = Math.min(to, data.length) - n;
        char first = needleLower.charAt(0);
        for (int i = Math.max(0, from); i <= last; i++) {
            int b = data[i] & 0xFF;
            if (b >= 'A' && b <= 'Z') {
                b += 32;
            }
            if (b != first) {
                continue;
            }
            boolean match = true;
            for (int j = 1; j < n; j++) {
                int c = data[i + j] & 0xFF;
                if (c >= 'A' && c <= 'Z') {
                    c += 32;
                }
                if (c != needleLower.charAt(j)) {
                    match = false;
                    break;
                }
            }
            if (match) {
                return i;
            }
        }
        return -1;
    }

    /** Shannon entropy (bits/byte, 0..8), stride-sampled past the cap. */
    private static double entropy(byte[] data, int off, int len) {
        if (len <= 0 || off >= data.length) {
            return 0;
        }
        int end = (int) Math.min((long) data.length, (long) off + len);
        long total = end - off;
        long step = 1;
        if (total > MAX_ENTROPY_SAMPLE) {
            step = (total + MAX_ENTROPY_SAMPLE - 1) / MAX_ENTROPY_SAMPLE;
        }
        long[] counts = new long[256];
        long sampled = 0;
        for (long i = off; i < end; i += step) {
            counts[data[(int) i] & 0xFF]++;
            sampled++;
        }
        if (sampled == 0) {
            return 0;
        }
        double e = 0;
        for (long count : counts) {
            if (count == 0) {
                continue;
            }
            double p = (double) count / (double) sampled;
            e -= p * (Math.log(p) / Math.log(2));
        }
        return e;
    }

    private static String fmt(double v) {
        return String.format(Locale.US, "%.3f", v);
    }

    private static String machineName(int machine) {
        switch (machine) {
            case 0x14C:
                return "x86";
            case 0x8664:
                return "x86-64";
            case 0xAA64:
                return "ARM64";
            case 0x1C0:
            case 0x1C4:
                return "ARM";
            case 0x200:
                return "IA-64";
            default:
                return "0x" + Integer.toHexString(machine);
        }
    }

    // ==================================================================
    // 3. VirusTotal lookup link (no API key)
    // ==================================================================

    /**
     * Returns the VirusTotal file-report URL for the file's SHA-256:
     * {@code https://www.virustotal.com/gui/file/<sha256>}. No API key
     * and no upload: the user opens the link and sees whether that exact
     * hash is already known. Returns an empty string when the file
     * cannot be read/hashed.
     */
    public static String virusTotalUrl(File file) {
        if (file == null || !file.isFile()) {
            return "";
        }
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            InputStream in = new FileInputStream(file);
            try {
                byte[] buf = new byte[64 * 1024];
                int read;
                while ((read = in.read(buf)) > 0) {
                    digest.update(buf, 0, read);
                }
            } finally {
                in.close();
            }
            byte[] hash = digest.digest();
            StringBuilder sb = new StringBuilder("https://www.virustotal.com/gui/file/");
            for (byte value : hash) {
                sb.append(String.format(Locale.US, "%02x", value & 0xFF));
            }
            return sb.toString();
        } catch (Exception e) {
            return "";
        }
    }

    // ==================================================================
    // 4. PE resource extraction
    // ==================================================================

    /**
     * Extracts every leaf of the PE resource directory tree into
     * {@code destDir}. File names are {@code TYPE_id_lang.ext} (named
     * entries keep their sanitised name in place of the id; deeper or
     * shallower trees join whatever path components exist). Names are
     * sanitised and the canonical destination is verified inside
     * {@code destDir} (zip-slip safe), existing files are never
     * overwritten (a {@code _2}, {@code _3}... suffix is added), and
     * count/size caps apply. Returns how many files were written;
     * 0 when the file is not a PE, has no resources, or destDir cannot
     * be created. A partial count is returned if caps stop the walk.
     */
    public static int extractPeResources(File file, File destDir) {
        if (file == null || !file.isFile() || destDir == null) {
            return 0;
        }
        byte[] data = readUpTo(file, MAX_LOAD_BYTES);
        Pe pe = parsePe(data);
        if (pe == null || pe.dirRva.length <= 2 || pe.dirRva[2] == 0) {
            return 0;
        }
        long resOff = rvaToOffset(pe, data.length, pe.dirRva[2]);
        if (resOff < 0) {
            return 0;
        }
        try {
            if (!destDir.isDirectory() && !destDir.mkdirs() && !destDir.isDirectory()) {
                return 0;
            }
        } catch (SecurityException e) {
            return 0;
        }
        ResourceState state = new ResourceState();
        state.data = data;
        state.pe = pe;
        state.resBase = resOff;
        try {
            state.destCanonical = destDir.getCanonicalFile();
        } catch (IOException e) {
            return 0;
        }
        walkResources(state, resOff, 0, new ArrayList<String>());
        return state.written;
    }

    private static final class ResourceState {
        byte[] data;
        Pe pe;
        long resBase;
        File destCanonical;
        int written;
        int visited;
        long totalBytes;
        final Set<Long> visitedDirs = new HashSet<>();
    }

    private static void walkResources(ResourceState st, long dirOff, int depth,
                                      List<String> path) {
        if (depth > MAX_RESOURCE_DEPTH || st.written >= MAX_RESOURCE_FILES
                || st.visited > MAX_RESOURCE_ENTRIES_VISITED) {
            return;
        }
        if (dirOff < 0 || dirOff + 16 > st.data.length) {
            return;
        }
        if (!st.visitedDirs.add(dirOff)) {
            return; // cycle in a hostile resource tree
        }
        int named = u16(st.data, (int) dirOff + 12);
        int ids = u16(st.data, (int) dirOff + 14);
        int entries = Math.min(named + ids, MAX_RESOURCE_DIR_ENTRIES);
        for (int i = 0; i < entries; i++) {
            if (st.written >= MAX_RESOURCE_FILES
                    || st.visited > MAX_RESOURCE_ENTRIES_VISITED) {
                return;
            }
            long entryOff = dirOff + 16 + (long) i * 8;
            if (entryOff + 8 > st.data.length) {
                return;
            }
            st.visited++;
            long nameField = u32(st.data, (int) entryOff);
            long targetField = u32(st.data, (int) entryOff + 4);
            String component;
            if ((nameField & 0x80000000L) != 0) {
                component = resourceName(st, nameField & 0x7FFFFFFFL);
                if (component.length() == 0) {
                    component = "named";
                }
            } else {
                long id = nameField & 0xFFFFL;
                component = depth == 0 ? resourceTypeName((int) id) : Long.toString(id);
            }
            List<String> childPath = new ArrayList<>(path);
            childPath.add(component);
            if ((targetField & 0x80000000L) != 0) {
                long childDir = st.resBase + (targetField & 0x7FFFFFFFL);
                walkResources(st, childDir, depth + 1, childPath);
            } else {
                long dataEntryOff = st.resBase + targetField;
                writeResourceLeaf(st, dataEntryOff, childPath);
            }
        }
    }

    /** Reads a length-prefixed UTF-16 resource name, sanitised. */
    private static String resourceName(ResourceState st, long nameRelOff) {
        long off = st.resBase + nameRelOff;
        if (off < 0 || off + 2 > st.data.length) {
            return "";
        }
        int chars = Math.min(u16(st.data, (int) off), 128);
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < chars; i++) {
            long p = off + 2 + (long) i * 2;
            if (p + 2 > st.data.length) {
                break;
            }
            sb.append((char) u16(st.data, (int) p));
        }
        return sanitiseComponent(sb.toString());
    }

    private static void writeResourceLeaf(ResourceState st, long dataEntryOff,
                                          List<String> path) {
        if (dataEntryOff < 0 || dataEntryOff + 16 > st.data.length) {
            return;
        }
        long dataRva = u32(st.data, (int) dataEntryOff);
        long size = u32(st.data, (int) dataEntryOff + 4);
        if (size > MAX_RESOURCE_BYTES
                || st.totalBytes + size > MAX_TOTAL_RESOURCE_BYTES) {
            return;
        }
        long dataOff = rvaToOffset(st.pe, st.data.length, dataRva);
        if (dataOff < 0 || dataOff + size > st.data.length) {
            return;
        }
        StringBuilder name = new StringBuilder();
        for (int i = 0; i < path.size(); i++) {
            if (i > 0) {
                name.append('_');
            }
            name.append(sanitiseComponent(path.get(i)));
        }
        if (name.length() == 0) {
            name.append("resource");
        }
        String ext = ".bin";
        if (!path.isEmpty() && "MANIFEST".equals(path.get(0))) {
            ext = ".xml";
        } else if (!path.isEmpty() && "HTML".equals(path.get(0))) {
            ext = ".html";
        }
        try {
            File out = null;
            for (int attempt = 1; attempt <= 100; attempt++) {
                String candidate = attempt == 1
                        ? name + ext : name + "_" + attempt + ext;
                File f = new File(st.destCanonical, candidate);
                // Zip-slip guard: the real path must stay in destDir.
                String canonical = f.getCanonicalPath();
                String destPath = st.destCanonical.getCanonicalPath();
                String destPrefix = destPath.endsWith(File.separator)
                        ? destPath : destPath + File.separator;
                if (!canonical.startsWith(destPrefix)) {
                    return;
                }
                if (!f.exists()) {
                    out = f;
                    break;
                }
            }
            if (out == null) {
                return;
            }
            OutputStream os = new FileOutputStream(out);
            try {
                os.write(st.data, (int) dataOff, (int) size);
            } finally {
                os.close();
            }
            st.written++;
            st.totalBytes += size;
        } catch (IOException | SecurityException e) {
            // Skip this leaf; the returned count stays honest.
        }
    }

    private static String resourceTypeName(int id) {
        switch (id) {
            case 1:
                return "CURSOR";
            case 2:
                return "BITMAP";
            case 3:
                return "ICON";
            case 4:
                return "MENU";
            case 5:
                return "DIALOG";
            case 6:
                return "STRING";
            case 7:
                return "FONTDIR";
            case 8:
                return "FONT";
            case 9:
                return "ACCELERATOR";
            case 10:
                return "RCDATA";
            case 11:
                return "MESSAGETABLE";
            case 12:
                return "GROUP_CURSOR";
            case 14:
                return "GROUP_ICON";
            case 16:
                return "VERSION";
            case 17:
                return "DLGINCLUDE";
            case 19:
                return "PLUGPLAY";
            case 20:
                return "VXD";
            case 21:
                return "ANICURSOR";
            case 22:
                return "ANIICON";
            case 23:
                return "HTML";
            case 24:
                return "MANIFEST";
            default:
                return "TYPE" + id;
        }
    }

    /** Keeps [A-Za-z0-9._-], replaces the rest, never yields "." or "..". */
    private static String sanitiseComponent(String s) {
        if (s == null) {
            return "x";
        }
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < s.length() && sb.length() < 80; i++) {
            char ch = s.charAt(i);
            if ((ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z')
                    || (ch >= '0' && ch <= '9') || ch == '-' || ch == '_') {
                sb.append(ch);
            } else {
                sb.append('_');
            }
        }
        String out = sb.toString();
        if (out.length() == 0 || out.equals(".") || out.equals("..")) {
            return "x";
        }
        return out;
    }

    // ==================================================================
    // 5. DLL dependency tree
    // ==================================================================

    /**
     * Lists the PE imports of {@code file} as a tree. Each imported DLL
     * found in {@code searchDir} (case-insensitive, top level only;
     * when {@code searchDir} is null the folder containing {@code file}
     * is used) is expanded recursively to depth {@link #MAX_DLL_DEPTH},
     * cycle-safe. Known Windows system DLLs are marked [system] and
     * api-ms-win / ext-ms contract DLLs likewise; a non-system DLL
     * that is not found is marked [missing]. A system DLL that is also
     * present in searchDir is still expanded (that copy is what would
     * actually load from that folder) and marked as found there.
     */
    public static String dllDependencyTree(File file, File searchDir) {
        StringBuilder sb = new StringBuilder();
        sb.append("DLL dependency tree (depth <= ").append(MAX_DLL_DEPTH)
                .append(", searched folder only, no system folders scanned)\n");
        if (file == null || !file.isFile()) {
            sb.append("File not found.\n");
            return sb.toString();
        }
        byte[] data = readUpTo(file, MAX_LOAD_BYTES);
        Pe pe = parsePe(data);
        if (pe == null) {
            sb.append(file.getName()).append(" is not a PE file (or its header "
                    + "is malformed/truncated); no import tree.\n");
            return sb.toString();
        }
        File dir = searchDir;
        if (dir == null) {
            dir = file.getAbsoluteFile().getParentFile();
        }
        Map<String, File> found = indexSearchDir(dir);
        sb.append(file.getName()).append(" (PE ")
                .append(pe.is64 ? "64-bit" : "32-bit").append(")\n");
        sb.append("Search folder: ")
                .append(dir == null ? "(none)" : dir.getAbsolutePath())
                .append(" (").append(found.size()).append(" file(s) indexed)\n\n");

        List<Import> imports = parseImports(data, pe);
        if (imports.isEmpty()) {
            sb.append("(no imported DLLs found)\n");
            return sb.toString();
        }
        Set<String> path = new HashSet<>();
        path.add(baseName(file.getName()).toLowerCase(Locale.US));
        Set<String> expanded = new HashSet<>();
        int[] nodeCount = new int[1];
        for (int i = 0; i < imports.size(); i++) {
            appendDll(sb, imports.get(i).dll, 1, "", i == imports.size() - 1,
                    found, path, expanded, nodeCount);
            if (nodeCount[0] >= MAX_DLL_NODES) {
                sb.append("... (node cap ").append(MAX_DLL_NODES).append(" reached)\n");
                break;
            }
        }
        sb.append("\n[system] = known Windows DLL, expected in System32/WinSxS, "
                + "not required in the search folder.\n");
        sb.append("[missing] = not found in the search folder and not a known "
                + "system DLL; it may still exist elsewhere on the target machine.\n");
        return sb.toString();
    }

    private static void appendDll(StringBuilder sb, String dllName, int depth,
                                  String prefix, boolean last,
                                  Map<String, File> found, Set<String> path,
                                  Set<String> expanded, int[] nodeCount) {
        if (nodeCount[0] >= MAX_DLL_NODES) {
            return;
        }
        nodeCount[0]++;
        String base = baseName(dllName);
        String key = base.toLowerCase(Locale.US);
        boolean system = isSystemDll(key);
        File local = found.get(key);
        sb.append(prefix).append(last ? "\\-- " : "+-- ").append(base);
        if (system) {
            sb.append(" [system]");
        }
        if (path.contains(key)) {
            sb.append(" [cycle - already in this branch]\n");
            return;
        }
        if (local == null) {
            sb.append(system ? " (not in search folder)\n" : " [missing]\n");
            return;
        }
        sb.append(" [found in search folder]\n");
        if (expanded.contains(key)) {
            sb.append(prefix).append(last ? "    " : "|   ")
                    .append("(dependencies already shown above)\n");
            return;
        }
        byte[] data = readUpTo(local, MAX_LOAD_BYTES);
        Pe pe = parsePe(data);
        String childPrefix = prefix + (last ? "    " : "|   ");
        if (pe == null) {
            sb.append(childPrefix).append("(found file is not a valid PE; "
                    + "its imports cannot be listed)\n");
            expanded.add(key);
            return;
        }
        List<Import> imports = parseImports(data, pe);
        if (depth >= MAX_DLL_DEPTH) {
            if (!imports.isEmpty()) {
                sb.append(childPrefix).append("(").append(imports.size())
                        .append(" more import(s) not expanded - depth limit)\n");
            }
            expanded.add(key);
            return;
        }
        if (imports.isEmpty()) {
            sb.append(childPrefix).append("(no imported DLLs)\n");
            expanded.add(key);
            return;
        }
        path.add(key);
        for (int i = 0; i < imports.size(); i++) {
            appendDll(sb, imports.get(i).dll, depth + 1, childPrefix,
                    i == imports.size() - 1, found, path, expanded, nodeCount);
            if (nodeCount[0] >= MAX_DLL_NODES) {
                break;
            }
        }
        path.remove(key);
        expanded.add(key);
    }

    /** Top-level file index of a folder, lowercase name -> file. */
    private static Map<String, File> indexSearchDir(File dir) {
        Map<String, File> map = new HashMap<>();
        if (dir == null || !dir.isDirectory()) {
            return map;
        }
        File[] files;
        try {
            files = dir.listFiles();
        } catch (SecurityException e) {
            return map;
        }
        if (files == null) {
            return map;
        }
        for (File f : files) {
            if (map.size() >= MAX_SEARCH_DIR_FILES) {
                break;
            }
            try {
                if (f.isFile()) {
                    String key = f.getName().toLowerCase(Locale.US);
                    if (!map.containsKey(key)) {
                        map.put(key, f);
                    }
                }
            } catch (SecurityException e) {
                // Skip unreadable entries.
            }
        }
        return map;
    }

    private static String baseName(String dllName) {
        if (dllName == null) {
            return "?";
        }
        String s = dllName.replace('\\', '/');
        int slash = s.lastIndexOf('/');
        if (slash >= 0) {
            s = s.substring(slash + 1);
        }
        s = s.trim();
        return s.length() == 0 ? "?" : s;
    }

    /** Known Windows system DLLs (lowercase, with .dll). */
    private static boolean isSystemDll(String lowerBase) {
        if (lowerBase.startsWith("api-ms-win-") || lowerBase.startsWith("ext-ms-win-")
                || lowerBase.startsWith("api-ms-") || lowerBase.startsWith("ext-ms-")) {
            return true;
        }
        switch (lowerBase) {
            case "kernel32.dll":
            case "kernelbase.dll":
            case "ntdll.dll":
            case "user32.dll":
            case "gdi32.dll":
            case "gdi32full.dll":
            case "advapi32.dll":
            case "shell32.dll":
            case "ole32.dll":
            case "oleaut32.dll":
            case "combase.dll":
            case "rpcrt4.dll":
            case "sechost.dll":
            case "ws2_32.dll":
            case "wininet.dll":
            case "winhttp.dll":
            case "crypt32.dll":
            case "bcrypt.dll":
            case "ncrypt.dll":
            case "msvcrt.dll":
            case "ucrtbase.dll":
            case "msvcp140.dll":
            case "vcruntime140.dll":
            case "vcruntime140_1.dll":
            case "mscoree.dll":
            case "comctl32.dll":
            case "comdlg32.dll":
            case "shlwapi.dll":
            case "version.dll":
            case "winmm.dll":
            case "setupapi.dll":
            case "cfgmgr32.dll":
            case "powrprof.dll":
            case "userenv.dll":
            case "profapi.dll":
            case "dwmapi.dll":
            case "uxtheme.dll":
            case "imm32.dll":
            case "msctf.dll":
            case "wintrust.dll":
            case "imagehlp.dll":
            case "dbghelp.dll":
            case "psapi.dll":
            case "iphlpapi.dll":
            case "dnsapi.dll":
            case "secur32.dll":
            case "sspicli.dll":
            case "cryptbase.dll":
            case "clbcatq.dll":
            case "wintypes.dll":
            case "windows.storage.dll":
            case "msvcr100.dll":
            case "msvcr110.dll":
            case "msvcr120.dll":
            case "msvcp100.dll":
            case "msvcp110.dll":
            case "msvcp120.dll":
                return true;
            default:
                return false;
        }
    }

    // ==================================================================
    // Minimal PE parser (own code, bounds-checked)
    // ==================================================================

    private static final class Section {
        String name = "";
        long vsize;
        long va;
        long rawSize;
        long rawPtr;
        long characteristics;
    }

    private static final class Pe {
        boolean is64;
        int machine;
        long imageBase;
        long entryRva;
        long sizeOfHeaders;
        long[] dirRva = new long[16];
        long[] dirSize = new long[16];
        final List<Section> sections = new ArrayList<>();
    }

    private static final class Import {
        String dll = "";
        final List<String> functions = new ArrayList<>();
    }

    /**
     * Parses DOS + PE headers, data directories and the section table.
     * Returns null when the MZ/PE signatures or basic bounds fail.
     * Truncated section tables yield the sections that fit.
     */
    private static Pe parsePe(byte[] data) {
        if (data == null || data.length < 64) {
            return null;
        }
        if (data[0] != 'M' || data[1] != 'Z') {
            return null;
        }
        long peOff = u32(data, 0x3C);
        if (peOff < 64 || peOff + 24 > data.length || peOff > 16L * 1024 * 1024) {
            return null;
        }
        int p = (int) peOff;
        if (data[p] != 'P' || data[p + 1] != 'E' || data[p + 2] != 0 || data[p + 3] != 0) {
            return null;
        }
        Pe pe = new Pe();
        int coff = p + 4;
        pe.machine = u16(data, coff);
        int numSections = Math.min(u16(data, coff + 2), MAX_SECTIONS);
        int optSize = u16(data, coff + 16);
        int opt = coff + 20;
        if (optSize >= 2 && opt + 2 <= data.length) {
            int magic = u16(data, opt);
            if (magic == 0x20B) {
                pe.is64 = true;
            } else if (magic == 0x10B) {
                pe.is64 = false;
            } else {
                pe.is64 = pe.machine == 0x8664 || pe.machine == 0xAA64;
            }
            if (opt + 20 <= data.length) {
                pe.entryRva = u32(data, opt + 16);
            }
            if (pe.is64) {
                if (opt + 32 <= data.length) {
                    pe.imageBase = u64(data, opt + 24);
                }
                if (opt + 64 <= data.length) {
                    pe.sizeOfHeaders = u32(data, opt + 60);
                }
            } else {
                if (opt + 32 <= data.length) {
                    pe.imageBase = u32(data, opt + 28);
                }
                if (opt + 64 <= data.length) {
                    pe.sizeOfHeaders = u32(data, opt + 60);
                }
            }
            int numDirsOff = opt + (pe.is64 ? 108 : 92);
            int dirsOff = opt + (pe.is64 ? 112 : 96);
            int numDirs = 0;
            if (numDirsOff + 4 <= data.length && numDirsOff + 4 <= opt + optSize) {
                numDirs = (int) Math.min(u32(data, numDirsOff), 16);
            }
            for (int i = 0; i < numDirs; i++) {
                int d = dirsOff + i * 8;
                if (d + 8 > data.length || d + 8 > opt + optSize) {
                    break;
                }
                pe.dirRva[i] = u32(data, d);
                pe.dirSize[i] = u32(data, d + 4);
            }
        } else {
            pe.is64 = pe.machine == 0x8664 || pe.machine == 0xAA64;
        }
        int sectionTable = opt + optSize;
        for (int i = 0; i < numSections; i++) {
            int s = sectionTable + i * 40;
            if (s + 40 > data.length) {
                break;
            }
            Section section = new Section();
            section.name = fixedName(data, s, 8);
            section.vsize = u32(data, s + 8);
            section.va = u32(data, s + 12);
            section.rawSize = u32(data, s + 16);
            section.rawPtr = u32(data, s + 20);
            section.characteristics = u32(data, s + 36);
            pe.sections.add(section);
        }
        return pe;
    }

    /** Maps an RVA to a file offset, or -1 when unmapped/out of bounds. */
    private static long rvaToOffset(Pe pe, int dataLength, long rva) {
        if (rva < 0) {
            return -1;
        }
        if (rva < pe.sizeOfHeaders && rva < dataLength) {
            return rva;
        }
        for (Section s : pe.sections) {
            long span = Math.max(s.vsize, s.rawSize);
            if (span == 0) {
                continue;
            }
            if (rva >= s.va && rva < s.va + span) {
                long off = s.rawPtr + (rva - s.va);
                return off >= 0 && off < dataLength ? off : -1;
            }
        }
        // Some linkers emit RVAs that are already file offsets in the
        // header area even when SizeOfHeaders is understated.
        if (rva < 4096 && rva < dataLength) {
            return rva;
        }
        return -1;
    }

    /**
     * Parses the import directory: DLL names plus function names
     * (ordinals as "#n"). All walks are capped; malformed entries stop
     * that walk instead of throwing.
     */
    private static List<Import> parseImports(byte[] data, Pe pe) {
        List<Import> out = new ArrayList<>();
        if (pe.dirRva.length <= 1 || pe.dirRva[1] == 0) {
            return out;
        }
        long descOff = rvaToOffset(pe, data.length, pe.dirRva[1]);
        if (descOff < 0) {
            return out;
        }
        int totalFuncs = 0;
        for (int i = 0; i < MAX_IMPORT_DLLS; i++) {
            long d = descOff + (long) i * 20;
            if (d + 20 > data.length) {
                break;
            }
            long oftRva = u32(data, (int) d);
            long nameRva = u32(data, (int) d + 12);
            long ftRva = u32(data, (int) d + 16);
            if (oftRva == 0 && nameRva == 0 && ftRva == 0) {
                break;
            }
            Import imp = new Import();
            long nameOff = rvaToOffset(pe, data.length, nameRva);
            imp.dll = nameOff >= 0 ? cString(data, (int) nameOff) : "(unreadable name)";
            if (imp.dll.length() == 0) {
                imp.dll = "(empty name)";
            }
            long thunkRva = oftRva != 0 ? oftRva : ftRva;
            long thunkOff = thunkRva != 0 ? rvaToOffset(pe, data.length, thunkRva) : -1;
            int entrySize = pe.is64 ? 8 : 4;
            long ordinalFlag = pe.is64 ? Long.MIN_VALUE : 0x80000000L;
            if (thunkOff >= 0) {
                for (int j = 0; j < MAX_IMPORT_FUNCS_PER_DLL
                        && totalFuncs < MAX_IMPORT_FUNCS_TOTAL; j++) {
                    long t = thunkOff + (long) j * entrySize;
                    if (t + entrySize > data.length) {
                        break;
                    }
                    long value = pe.is64 ? u64(data, (int) t) : u32(data, (int) t);
                    if (value == 0) {
                        break;
                    }
                    if ((value & ordinalFlag) != 0) {
                        imp.functions.add("#" + (value & 0xFFFFL));
                    } else {
                        long hintNameOff = rvaToOffset(pe, data.length,
                                value & 0x7FFFFFFFL);
                        String fn = hintNameOff >= 0 && hintNameOff + 2 < data.length
                                ? cString(data, (int) hintNameOff + 2) : "";
                        imp.functions.add(fn.length() == 0 ? "(unreadable)" : fn);
                    }
                    totalFuncs++;
                }
            }
            out.add(imp);
        }
        return out;
    }

    // ==================================================================
    // Low-level helpers
    // ==================================================================

    private static int u16(byte[] data, int off) {
        if (off < 0 || off + 2 > data.length) {
            return 0;
        }
        return (data[off] & 0xFF) | ((data[off + 1] & 0xFF) << 8);
    }

    private static long u32(byte[] data, int off) {
        if (off < 0 || off + 4 > data.length) {
            return 0;
        }
        return (data[off] & 0xFFL) | ((data[off + 1] & 0xFFL) << 8)
                | ((data[off + 2] & 0xFFL) << 16) | ((data[off + 3] & 0xFFL) << 24);
    }

    private static long u64(byte[] data, int off) {
        if (off < 0 || off + 8 > data.length) {
            return 0;
        }
        long v = 0;
        for (int i = 7; i >= 0; i--) {
            v = (v << 8) | (data[off + i] & 0xFFL);
        }
        return v;
    }

    /** Fixed-width NUL-padded ASCII name (section names). */
    private static String fixedName(byte[] data, int off, int width) {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < width && off + i < data.length; i++) {
            int b = data[off + i] & 0xFF;
            if (b == 0) {
                break;
            }
            sb.append(b >= 32 && b < 127 ? (char) b : '?');
        }
        return sb.toString();
    }

    /** NUL-terminated printable-ASCII string, capped. */
    private static String cString(byte[] data, int off) {
        if (off < 0 || off >= data.length) {
            return "";
        }
        StringBuilder sb = new StringBuilder();
        for (int i = off; i < data.length && sb.length() < MAX_NAME_CHARS; i++) {
            int b = data[i] & 0xFF;
            if (b == 0) {
                break;
            }
            sb.append(b >= 32 && b < 127 ? (char) b : '?');
        }
        return sb.toString();
    }

    /** Reads up to {@code cap} bytes from the start of the file. */
    private static byte[] readUpTo(File file, long cap) {
        try {
            long len = Math.min(file.length(), cap);
            if (len <= 0) {
                return new byte[0];
            }
            byte[] data = new byte[(int) len];
            InputStream in = new FileInputStream(file);
            try {
                int done = 0;
                while (done < data.length) {
                    int read = in.read(data, done, data.length - done);
                    if (read <= 0) {
                        break;
                    }
                    done += read;
                }
                if (done < data.length) {
                    byte[] trimmed = new byte[done];
                    System.arraycopy(data, 0, trimmed, 0, done);
                    return trimmed;
                }
                return data;
            } finally {
                in.close();
            }
        } catch (IOException | SecurityException | OutOfMemoryError e) {
            return new byte[0];
        }
    }

    /** Reads a slice at {@code offset}; empty array on failure. */
    private static byte[] readSlice(File file, long offset, int length) {
        if (length <= 0) {
            return new byte[0];
        }
        RandomAccessFile raf = null;
        try {
            raf = new RandomAccessFile(file, "r");
            long available = raf.length() - offset;
            if (available <= 0) {
                return new byte[0];
            }
            int want = (int) Math.min(length, available);
            byte[] data = new byte[want];
            raf.seek(offset);
            raf.readFully(data);
            return data;
        } catch (IOException | SecurityException e) {
            return new byte[0];
        } finally {
            if (raf != null) {
                try {
                    raf.close();
                } catch (IOException e) {
                    // Nothing useful to do on close failure.
                }
            }
        }
    }
}
