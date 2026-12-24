package org.remnantix.core;

import java.lang.invoke.MethodHandles;
import java.lang.invoke.VarHandle;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;

/** Little-endian numbers and the time formats of Windows. */
public final class Bytes {

    /** FILETIME ticks (100 ns) per second. */
    public static final long TICKS = 10_000_000L;
    /** Seconds between 1601-01-01 and 1970-01-01. */
    public static final long EPOCH = 11_644_473_600L;

    private static final VarHandle SHORT = MethodHandles.byteArrayViewVarHandle(short[].class, ByteOrder.LITTLE_ENDIAN);
    private static final VarHandle INT = MethodHandles.byteArrayViewVarHandle(int[].class, ByteOrder.LITTLE_ENDIAN);
    private static final VarHandle LONG = MethodHandles.byteArrayViewVarHandle(long[].class, ByteOrder.LITTLE_ENDIAN);

    private Bytes() {
    }

    public static int u8(byte[] b, int at) {
        return b[at] & 0xFF;
    }

    public static int u16(byte[] b, int at) {
        return (short) SHORT.get(b, at) & 0xFFFF;
    }

    public static int i32(byte[] b, int at) {
        return (int) INT.get(b, at);
    }

    public static long u32(byte[] b, int at) {
        return i32(b, at) & 0xFFFFFFFFL;
    }

    public static long i64(byte[] b, int at) {
        return (long) LONG.get(b, at);
    }

    public static boolean is(byte[] b, int at, String ascii) {
        if (at + ascii.length() > b.length) {
            return false;
        }
        for (int i = 0; i < ascii.length(); i++) {
            if (b[at + i] != (byte) ascii.charAt(i)) {
                return false;
            }
        }
        return true;
    }

    public static boolean isZero(byte[] b, int from, int to) {
        for (int i = from; i < to; i++) {
            if (b[i] != 0) {
                return false;
            }
        }
        return true;
    }

    public static String utf16(byte[] b, int at, int length) {
        int n = Math.max(0, Math.min(length, b.length - at));
        return new String(b, at, n & ~1, StandardCharsets.UTF_16LE);
    }

    /** FILETIME to seconds since 1970. */
    public static double unix(long ticks) {
        return (ticks / TICKS - EPOCH) + (ticks % TICKS) / (double) TICKS;
    }
}
