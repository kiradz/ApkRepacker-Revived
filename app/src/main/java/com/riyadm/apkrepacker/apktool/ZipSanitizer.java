package com.riyadm.apkrepacker.apktool;

import java.io.*;
import java.nio.*;
import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.zip.*;

/**
 * Writes a clean copy of an APK that uses anti-analysis tricks: fake "encrypted" flags, bogus
 * compression methods and junk chunks inside the binary manifest. The input is never changed.
 */
public final class ZipSanitizer {
    private static final int MAX_ENTRY = 128 << 20;
    private static final long MAX_TOTAL = 1L << 30;

    private ZipSanitizer() {}

    /** Writes the clean copy to {@code out} and returns what was repaired. */
    public static List<String> sanitize(File apk, File out) throws IOException {
        List<String> notes = new ArrayList<>();
        try (RandomAccessFile in = new RandomAccessFile(apk, "r");
             ZipOutputStream zip = new ZipOutputStream(new BufferedOutputStream(new FileOutputStream(out)))) {
            long len = in.length();
            ByteBuffer tail = read(in, Math.max(0, len - 65557), (int) Math.min(len, 65557));
            int e = tail.limit() - 22;
            while (e >= 0 && tail.getInt(e) != 0x06054b50) e--;
            if (e < 0) throw new IOException("Not a ZIP file: no end record");
            int count = tail.getShort(e + 10) & 0xffff;
            long pos = tail.getInt(e + 16) & 0xffffffffL;
            if (count == 0xffff || pos == 0xffffffffL) throw new IOException("ZIP64 is not supported");
            Set<String> seen = new HashSet<>();
            long total = 0;
            for (int i = 0; i < count; i++) {
                ByteBuffer c = read(in, pos, 46);
                if (c.getInt(0) != 0x02014b50) throw new IOException("Broken ZIP directory at entry " + i);
                int flags = c.getShort(8) & 0xffff, method = c.getShort(10) & 0xffff;
                long csize = c.getInt(20) & 0xffffffffL, usize = c.getInt(24) & 0xffffffffL;
                int nameLen = c.getShort(28) & 0xffff;
                long local = c.getInt(42) & 0xffffffffL;
                String name = new String(read(in, pos + 46, nameLen).array(), StandardCharsets.UTF_8);
                pos += 46 + nameLen + (c.getShort(30) & 0xffff) + (c.getShort(32) & 0xffff);
                if (!seen.add(name)) { notes.add("Skipped duplicate entry: " + name); continue; }
                if ((flags & 1) != 0) notes.add("Removed fake encryption flag: " + name);
                if (csize > MAX_ENTRY) throw new IOException("Entry too large to repair: " + name);
                ByteBuffer l = read(in, local, 30);
                long start = local + 30 + (l.getShort(26) & 0xffff) + (l.getShort(28) & 0xffff);
                byte[] raw = read(in, start, (int) csize).array();
                byte[] data = raw;
                boolean stored = method == 0;
                if (method != 0) {
                    try {
                        data = inflate(raw);
                        if (method != 8) notes.add("Fixed bogus compression method " + method + ": " + name);
                    } catch (IOException ex) {
                        if (method == 8) { notes.add("Skipped unreadable entry: " + name); continue; }
                        stored = true; // Android treats unknown methods as stored
                        notes.add("Read as stored (method " + method + "): " + name);
                    }
                }
                if (data.length != usize) notes.add("Fixed wrong size: " + name);
                if (name.equals("AndroidManifest.xml")) data = cleanManifest(data, notes);
                else if (name.equals("resources.arsc")) data = cleanTable(data, notes);
                total += data.length;
                if (total > MAX_TOTAL) throw new IOException("Archive expands to more than 1 GB");
                ZipEntry z = new ZipEntry(name);
                if (stored) {
                    CRC32 crc = new CRC32();
                    crc.update(data);
                    z.setMethod(ZipEntry.STORED);
                    z.setSize(data.length);
                    z.setCrc(crc.getValue());
                }
                zip.putNextEntry(z);
                zip.write(data);
                zip.closeEntry();
            }
        }
        return notes;
    }

    /** Drops chunks of unknown types (padding that Android skips) from a binary XML. */
    static byte[] cleanManifest(byte[] m, List<String> notes) {
        if (m.length < 8) return m;
        ByteBuffer b = ByteBuffer.wrap(m).order(ByteOrder.LITTLE_ENDIAN);
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        out.write(m, 0, 8);
        int p = 8, dropped = 0;
        long droppedBytes = 0;
        while (p + 8 <= m.length) {
            int type = b.getShort(p) & 0xffff, size = b.getInt(p + 4);
            if (size < 8 || size > m.length - p) break;
            if (type == 0x0001 || type == 0x0180 || (type >= 0x0100 && type <= 0x0104)) {
                out.write(m, p, size);
            } else {
                dropped++;
                droppedBytes += size;
            }
            p += size;
        }
        if (dropped == 0) return m;
        notes.add("Removed " + dropped + " junk manifest chunk(s), " + droppedBytes + " bytes");
        byte[] result = out.toByteArray();
        ByteBuffer.wrap(result).order(ByteOrder.LITTLE_ENDIAN).putInt(4, result.length);
        return result;
    }

    /**
     * Removes decoy chunks from resources.arsc. Android reads one global string pool and, per
     * package, the two pools named by the header offsets; apktool takes pools in file order, so
     * extra ones make it look names up in the wrong pool.
     */
    static byte[] cleanTable(byte[] t, List<String> notes) {
        ByteBuffer b = ByteBuffer.wrap(t).order(ByteOrder.LITTLE_ENDIAN);
        if (t.length < 12 || b.getShort(0) != 0x0002) return t;
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        int header = b.getShort(2) & 0xffff;
        out.write(t, 0, header);
        int[] dropped = {0};
        boolean globalPool = false;
        for (int p = header; p + 8 <= t.length; ) {
            int type = b.getShort(p) & 0xffff, size = b.getInt(p + 4);
            if (size < 8 || size > t.length - p) return t; // not understood: leave as is
            if (type == 0x0001 && !globalPool) {
                out.write(t, p, size);
                globalPool = true;
            } else if (type == 0x0200) {
                byte[] pkg = cleanPackage(t, p, size, dropped);
                if (pkg == null) return t;
                out.write(pkg, 0, pkg.length);
            } else {
                dropped[0]++;
            }
            p += size;
        }
        byte[] result = out.toByteArray();
        boolean renamed = restoreTypeNames(result, notes);
        if (dropped[0] == 0) return renamed ? result : t;
        notes.add("Removed " + dropped[0] + " decoy chunk(s) from resources.arsc");
        ByteBuffer.wrap(result).order(ByteOrder.LITTLE_ENDIAN).putInt(4, result.length);
        return result;
    }

    private static final List<String> TYPES = Arrays.asList("anim", "animator", "array", "attr",
            "^attr-private", "bool", "color", "dimen", "drawable", "font", "fraction", "id", "integer",
            "interpolator", "layout", "menu", "mipmap", "navigation", "plurals", "raw", "string",
            "style", "transition", "xml");

    /**
     * Obfuscated type names make apktool drop styles and attributes. The real type is guessed from
     * the values and written over the fake name (only when the fake name is long enough).
     */
    private static boolean restoreTypeNames(byte[] t, List<String> notes) {
        ByteBuffer b = ByteBuffer.wrap(t).order(ByteOrder.LITTLE_ENDIAN);
        boolean changed = false;
        try {
            int p = b.getShort(2) & 0xffff;
            while (p < t.length) {
                if (b.getShort(p) == 0x0200) changed |= restorePackage(b, p, notes);
                p += b.getInt(p + 4);
            }
        } catch (IndexOutOfBoundsException e) {
            notes.add("Resource type names were left as they are");
        }
        return changed;
    }

    private static boolean restorePackage(ByteBuffer b, int start, List<String> notes) {
        Map<Integer, Map<String, Integer>> votes = new TreeMap<>();
        int end = start + b.getInt(start + 4);
        for (int p = start + (b.getShort(start + 2) & 0xffff); p < end; p += b.getInt(p + 4)) {
            if (b.getShort(p) != 0x0201) continue;
            int id = b.get(p + 8) & 0xff, flags = b.get(p + 9), count = b.getInt(p + 12);
            if ((flags & 3) != 0) continue; // sparse or 16-bit offsets: other configs decide
            int header = b.getShort(p + 2) & 0xffff, entries = p + b.getInt(p + 16);
            for (int i = 0; i < count; i++) {
                int offset = b.getInt(p + header + 4 * i);
                if (offset == -1) continue;
                String guess = guess(b, entries + offset);
                if (guess != null) votes.computeIfAbsent(id, k -> new HashMap<>()).merge(guess, 1, Integer::sum);
            }
        }
        int pool = start + b.getInt(start + 268);
        if ((b.getInt(pool + 16) & 0x100) != 0) return false; // only UTF-16 type pools
        int names = b.getInt(pool + 8), strings = pool + b.getInt(pool + 20);
        Set<String> used = new HashSet<>();
        for (int i = 0; i < names; i++) used.add(typeName(b, strings + b.getInt(pool + 28 + 4 * i)));
        int restored = 0;
        for (Map.Entry<Integer, Map<String, Integer>> v : votes.entrySet()) {
            int i = v.getKey() - 1;
            if (i < 0 || i >= names) continue;
            int at = strings + b.getInt(pool + 28 + 4 * i);
            String old = typeName(b, at);
            String best = Collections.max(v.getValue().entrySet(), Map.Entry.comparingByValue()).getKey();
            if (TYPES.contains(old) || best.length() > old.length() || !used.add(best)) continue;
            b.putShort(at, (short) best.length());
            for (int c = 0; c <= best.length(); c++) {
                b.putShort(at + 2 + 2 * c, (short) (c < best.length() ? best.charAt(c) : 0));
            }
            restored++;
        }
        if (restored > 0) notes.add("Restored " + restored + " obfuscated resource type name(s)");
        return restored > 0;
    }

    private static String typeName(ByteBuffer b, int at) {
        StringBuilder s = new StringBuilder();
        int n = b.getShort(at) & 0x7fff;
        for (int i = 0; i < n; i++) s.append(b.getChar(at + 2 + 2 * i));
        return s.toString();
    }

    private static String guess(ByteBuffer b, int e) {
        int flags = b.getShort(e + 2) & 0xffff;
        if ((flags & 0x0008) != 0) return null; // compact entry
        if ((flags & 0x0001) != 0) {
            if (b.getInt(e + 12) == 0) return null;
            int key = b.getInt(e + (b.getShort(e) & 0xffff));
            if (key == 0x01000000) return "attr";
            if (key >= 0x01000004 && key <= 0x01000009) return "plurals";
            if ((key >>> 24) == 0x02) return "array";
            return "style";
        }
        int type = b.get(e + (b.getShort(e) & 0xffff) + 3) & 0xff;
        if (type >= 0x1c && type <= 0x1f) return "color";
        if (type == 0x05) return "dimen";
        if (type == 0x12) return "bool";
        if (type == 0x10) return "integer";
        return null;
    }

    private static byte[] cleanPackage(byte[] t, int start, int length, int[] dropped) {
        ByteBuffer b = ByteBuffer.wrap(t, start, length).slice().order(ByteOrder.LITTLE_ENDIAN);
        int header = b.getShort(2) & 0xffff;
        if (header < 284 || header > length) return null;
        int typeStrings = b.getInt(268), keyStrings = b.getInt(276);
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        out.write(t, start, header);
        int newTypeStrings = 0, newKeyStrings = 0;
        for (int p = header; p + 8 <= length; ) {
            int type = b.getShort(p) & 0xffff, size = b.getInt(p + 4);
            if (size < 8 || size > length - p) return null;
            boolean keep = type == 0x0001 ? p == typeStrings || p == keyStrings
                    : type >= 0x0201 && type <= 0x0206;
            if (keep) {
                if (p == typeStrings) newTypeStrings = out.size();
                if (p == keyStrings) newKeyStrings = out.size();
                out.write(t, start + p, size);
            } else {
                dropped[0]++;
            }
            p += size;
        }
        if (newTypeStrings == 0 || newKeyStrings == 0) return null;
        byte[] result = out.toByteArray();
        ByteBuffer r = ByteBuffer.wrap(result).order(ByteOrder.LITTLE_ENDIAN);
        r.putInt(4, result.length);
        r.putInt(268, newTypeStrings);
        r.putInt(276, newKeyStrings);
        return result;
    }

    private static ByteBuffer read(RandomAccessFile in, long pos, int n) throws IOException {
        if (pos < 0 || n < 0 || pos + n > in.length()) throw new IOException("ZIP offset out of range");
        byte[] buf = new byte[n];
        in.seek(pos);
        in.readFully(buf);
        return ByteBuffer.wrap(buf).order(ByteOrder.LITTLE_ENDIAN);
    }

    private static byte[] inflate(byte[] raw) throws IOException {
        Inflater inf = new Inflater(true);
        try {
            inf.setInput(raw);
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            byte[] buf = new byte[65536];
            while (!inf.finished()) {
                int n = inf.inflate(buf);
                if (n == 0 && !inf.finished()) throw new IOException("Truncated data");
                out.write(buf, 0, n);
                if (out.size() > MAX_ENTRY) throw new IOException("Entry too large");
            }
            return out.toByteArray();
        } catch (DataFormatException e) {
            throw new IOException(e);
        } finally {
            inf.end();
        }
    }
}
