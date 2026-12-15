package goosestack;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.Arrays;

/** Little-endian words. Offsets and lengths in this class count words, not bytes. */
final class Packet {
    static final int MAGIC = 0x40535347; // GSS@ (runtime compiler paths)
    static final int MAX_BYTES = 64 << 20;
    // Keep ordinary batches at their previous target. Bigger frames are for
    // one large function, not larger batches of thousands of smaller ones.
    static final int BATCH_WORDS = (16 << 20) / Integer.BYTES;
    static final String LIMIT = "packet limit";
    private ByteBuffer data = ByteBuffer.allocate(65536).order(ByteOrder.LITTLE_ENDIAN);

    int size() {
        return data.position() / 4;
    }

    void set(int pos, int value) {
        data.putInt(pos * 4, value);
    }

    void truncate(int pos) {
        data.position(pos * 4);
    }

    void put(int value) {
        if (!data.hasRemaining()) {
            if (data.capacity() == MAX_BYTES) {
                throw new Snapshot.Unsupported(LIMIT);
            }
            int pos = data.position();
            data = ByteBuffer.wrap(Arrays.copyOf(data.array(), 2 * pos))
                .order(ByteOrder.LITTLE_ENDIAN).position(pos);
        }
        data.putInt(value);
    }

    void wide(long value) {
        put((int) value);
        put((int) (value >>> 32));
    }

    byte[] bytes() {
        return data.array();
    }
}
