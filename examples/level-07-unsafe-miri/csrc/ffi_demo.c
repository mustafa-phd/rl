#include "ffi_demo.h"

size_t c_frame_header_size(void) {
    return sizeof(CFrameHeader);
}

size_t c_frame_header_offset_length(void) {
    return offsetof(CFrameHeader, length);
}

size_t c_frame_header_offset_flags(void) {
    return offsetof(CFrameHeader, flags);
}

int32_t c_frame_header_checksum(const CFrameHeader *hdr) {
    if (hdr == NULL) {
        return -1;
    }
    uint32_t acc = (uint32_t)hdr->tag + hdr->length + (uint32_t)hdr->flags;
    return (int32_t)(acc & 0x7FFFFFFFu);
}

int32_t c_sum_bytes(const uint8_t *ptr, size_t len) {
    if (len == 0) {
        return 0;
    }
    if (ptr == NULL) {
        return -1;
    }
    uint32_t sum = 0;
    for (size_t i = 0; i < len; i++) {
        sum += ptr[i];
    }
    return (int32_t)(sum & 0x7FFFFFFFu);
}
