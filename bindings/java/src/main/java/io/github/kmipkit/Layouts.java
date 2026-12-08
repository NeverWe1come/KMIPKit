package io.github.kmipkit;

import java.lang.foreign.MemoryLayout;
import java.lang.foreign.StructLayout;
import java.util.ArrayList;
import java.util.List;

/** How the generated layouts are made: C structures, with C's padding. */
final class Layouts {
    private Layouts() {}

    /**
     * A C structure with these fields in this order: each starts where its
     * alignment allows, and the whole is a multiple of its largest alignment,
     * as a C compiler lays it out.
     */
    static StructLayout struct(String name, MemoryLayout... fields) {
        List<MemoryLayout> members = new ArrayList<>();
        long offset = 0;
        long alignment = 1;
        for (MemoryLayout field : fields) {
            long align = field.byteAlignment();
            if (offset % align != 0) {
                long padding = align - offset % align;
                members.add(MemoryLayout.paddingLayout(padding));
                offset += padding;
            }
            members.add(field);
            offset += field.byteSize();
            alignment = Math.max(alignment, align);
        }
        if (offset % alignment != 0) {
            members.add(MemoryLayout.paddingLayout(alignment - offset % alignment));
        }
        return MemoryLayout.structLayout(members.toArray(MemoryLayout[]::new)).withName(name);
    }

    /** Where the field {@code name} starts in the structure. */
    static long offset(StructLayout layout, String name) {
        return layout.byteOffset(MemoryLayout.PathElement.groupElement(name));
    }
}
