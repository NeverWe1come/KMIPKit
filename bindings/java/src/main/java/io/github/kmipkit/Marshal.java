package io.github.kmipkit;

import static java.lang.foreign.ValueLayout.ADDRESS;
import static java.lang.foreign.ValueLayout.JAVA_BOOLEAN;
import static java.lang.foreign.ValueLayout.JAVA_BYTE;
import static java.lang.foreign.ValueLayout.JAVA_INT;
import static java.lang.foreign.ValueLayout.JAVA_LONG;

import java.lang.foreign.Arena;
import java.lang.foreign.MemoryLayout;
import java.lang.foreign.MemorySegment;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;

/**
 * What one call to the library is given: the C structures and everything
 * they point to, made from Java values, and freed when the call is over.
 *
 * <p>The ABI only reads what it is given during the call (docs/c-abi.md), so
 * everything here lives exactly as long as the call. The texts and bytes are
 * erased before they are freed, because some are secrets (a password, a key,
 * a plaintext); the items and attribute lists made for the call are freed
 * with the library's own functions, which erase theirs.
 *
 * <p>Used by one thread, inside a try-with-resources.
 */
final class Marshal implements AutoCloseable {
    private static final long ID_TEXT = Layouts.offset(Structs.KMIP_ID, "text");
    private static final long ID_KIND = Layouts.offset(Structs.KMIP_ID, "kind");
    private static final long ID_NUMBER = Layouts.offset(Structs.KMIP_ID, "number");
    private static final long BYTES_DATA = Layouts.offset(Structs.KMIP_BYTES, "data");
    private static final long BYTES_LEN = Layouts.offset(Structs.KMIP_BYTES, "len");
    private static final long DATA_DATA = Layouts.offset(Structs.KMIP_DATA, "data");
    private static final long DATA_LEN = Layouts.offset(Structs.KMIP_DATA, "len");
    private static final long DATA_KIND = Layouts.offset(Structs.KMIP_DATA, "kind");
    private static final long DATA_NUMBER = Layouts.offset(Structs.KMIP_DATA, "number");
    /** Every list of the ABI is {@code items} then {@code count}. */
    static final long LIST_ITEMS = Layouts.offset(Structs.KMIP_U32_LIST, "items");
    static final long LIST_COUNT = Layouts.offset(Structs.KMIP_U32_LIST, "count");

    private final Arena arena = Arena.ofConfined();
    private final List<MemorySegment> secrets = new ArrayList<>();
    private final List<MemorySegment> items = new ArrayList<>();
    private final List<MemorySegment> attributeLists = new ArrayList<>();

    /** Zeroed memory for a structure, which is "nothing given" in the ABI. */
    MemorySegment allocate(MemoryLayout layout) {
        return arena.allocate(layout);
    }

    /** A place for one pointer the library writes: an output of a call. */
    MemorySegment pointer() {
        return arena.allocate(ADDRESS);
    }

    /** The arena of the call, for what the library returns by value. */
    Arena arena() {
        return arena;
    }

    /** C text: UTF-8 ending with a zero byte, erased when the call ends. */
    MemorySegment cText(String text) {
        if (text == null) {
            return MemorySegment.NULL;
        }
        byte[] utf8 = text.getBytes(StandardCharsets.UTF_8);
        MemorySegment segment = arena.allocate(utf8.length + 1L);
        MemorySegment.copy(utf8, 0, segment, JAVA_BYTE, 0, utf8.length);
        secrets.add(segment);
        return segment;
    }

    /** A copy of the bytes, erased when the call ends. Empty is not null. */
    MemorySegment cBytes(byte[] bytes) {
        if (bytes == null) {
            return MemorySegment.NULL;
        }
        // One byte at least, so that empty has an address and is not "none".
        MemorySegment segment = arena.allocate(Math.max(bytes.length, 1));
        MemorySegment.copy(bytes, 0, segment, JAVA_BYTE, 0, bytes.length);
        secrets.add(segment);
        return segment;
    }

    /** The C item of {@code item}, freed when the call ends; NULL for null. */
    MemorySegment cItem(Item item) {
        if (item == null) {
            return MemorySegment.NULL;
        }
        MemorySegment pointer = item.toNative();
        items.add(pointer);
        return pointer;
    }

    /** The C list of {@code attributes}, freed when the call ends. */
    MemorySegment cAttributes(Attributes attributes) {
        if (attributes == null) {
            return MemorySegment.NULL;
        }
        MemorySegment pointer = attributes.toNative();
        attributeLists.add(pointer);
        return pointer;
    }

    // ---- The fields of the generated structures, by kind.

    void id(MemorySegment structure, long offset, Id id) {
        if (id == null) {
            return;
        }
        structure.set(ADDRESS, offset + ID_TEXT, cText(id.text()));
        structure.set(JAVA_INT, offset + ID_KIND, id.kind().number());
        structure.set(JAVA_INT, offset + ID_NUMBER, id.number());
    }

    void ids(MemorySegment structure, long offset, List<Id> ids) {
        if (ids == null) {
            return;
        }
        MemorySegment array = arena.allocate(Structs.KMIP_ID, Math.max(ids.size(), 1));
        for (int index = 0; index < ids.size(); index++) {
            id(array, index * Structs.KMIP_ID.byteSize(), ids.get(index));
        }
        list(structure, offset, array, ids.size());
    }

    void bytes(MemorySegment structure, long offset, byte[] bytes) {
        if (bytes == null) {
            return;
        }
        structure.set(ADDRESS, offset + BYTES_DATA, cBytes(bytes));
        structure.set(JAVA_LONG, offset + BYTES_LEN, bytes.length);
    }

    void bytesList(MemorySegment structure, long offset, List<byte[]> list) {
        if (list == null) {
            return;
        }
        MemorySegment array = arena.allocate(Structs.KMIP_BYTES, Math.max(list.size(), 1));
        for (int index = 0; index < list.size(); index++) {
            bytes(array, index * Structs.KMIP_BYTES.byteSize(), list.get(index));
        }
        list(structure, offset, array, list.size());
    }

    void text(MemorySegment structure, long offset, String text) {
        structure.set(ADDRESS, offset, cText(text));
    }

    void texts(MemorySegment structure, long offset, List<String> texts) {
        if (texts == null) {
            return;
        }
        MemorySegment array = arena.allocate(ADDRESS, Math.max(texts.size(), 1));
        for (int index = 0; index < texts.size(); index++) {
            array.setAtIndex(ADDRESS, index, cText(texts.get(index)));
        }
        list(structure, offset, array, texts.size());
    }

    void attributes(MemorySegment structure, long offset, Attributes attributes) {
        structure.set(ADDRESS, offset, cAttributes(attributes));
    }

    void item(MemorySegment structure, long offset, Item item) {
        structure.set(ADDRESS, offset, cItem(item));
    }

    void items(MemorySegment structure, long offset, List<Item> list) {
        if (list == null) {
            return;
        }
        list(structure, offset, itemArray(list), list.size());
    }

    /** A C array of the items, which are freed when the call ends. */
    MemorySegment itemArray(List<Item> list) {
        MemorySegment array = arena.allocate(ADDRESS, Math.max(list.size(), 1));
        for (int index = 0; index < list.size(); index++) {
            array.setAtIndex(ADDRESS, index, cItem(list.get(index)));
        }
        return array;
    }

    void data(MemorySegment structure, long offset, OperationData data) {
        if (data == null) {
            return;
        }
        if (data.bytes() != null) {
            structure.set(ADDRESS, offset + DATA_DATA, cBytes(data.bytes()));
            structure.set(JAVA_LONG, offset + DATA_LEN, data.bytes().length);
        }
        structure.set(JAVA_INT, offset + DATA_KIND, data.kind().number());
        structure.set(JAVA_INT, offset + DATA_NUMBER, data.number());
    }

    void integer(MemorySegment structure, long offset, int value) {
        structure.set(JAVA_INT, offset, value);
    }

    void longInteger(MemorySegment structure, long offset, long value) {
        structure.set(JAVA_LONG, offset, value);
    }

    void bool(MemorySegment structure, long offset, boolean value) {
        structure.set(JAVA_BOOLEAN, offset, value);
    }

    void optionalInteger(MemorySegment structure, long offset, Integer value) {
        if (value != null) {
            structure.set(ADDRESS, offset, arena.allocateFrom(JAVA_INT, value));
        }
    }

    void optionalLong(MemorySegment structure, long offset, Long value) {
        if (value != null) {
            structure.set(ADDRESS, offset, arena.allocateFrom(JAVA_LONG, value));
        }
    }

    void optionalBool(MemorySegment structure, long offset, Boolean value) {
        if (value != null) {
            MemorySegment cell = arena.allocate(JAVA_BOOLEAN);
            cell.set(JAVA_BOOLEAN, 0, value);
            structure.set(ADDRESS, offset, cell);
        }
    }

    void integers(MemorySegment structure, long offset, List<Integer> values) {
        if (values == null) {
            return;
        }
        MemorySegment array = arena.allocate(JAVA_INT, Math.max(values.size(), 1));
        for (int index = 0; index < values.size(); index++) {
            array.setAtIndex(JAVA_INT, index, values.get(index));
        }
        list(structure, offset, array, values.size());
    }

    private static void list(MemorySegment structure, long offset, MemorySegment array, int count) {
        structure.set(ADDRESS, offset + LIST_ITEMS, array);
        structure.set(JAVA_LONG, offset + LIST_COUNT, count);
    }

    @Override
    public void close() {
        for (MemorySegment item : items) {
            Native.kmip_item_free(item);
        }
        for (MemorySegment list : attributeLists) {
            Native.kmip_attributes_free(list);
        }
        for (MemorySegment secret : secrets) {
            secret.fill((byte) 0);
        }
        arena.close();
    }
}
