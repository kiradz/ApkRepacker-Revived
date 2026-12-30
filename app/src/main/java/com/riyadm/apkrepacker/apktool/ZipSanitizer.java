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
