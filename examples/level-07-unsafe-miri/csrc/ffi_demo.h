#ifndef RL_LEVEL07_FFI_DEMO_H
#define RL_LEVEL07_FFI_DEMO_H

#include <stddef.h>
#include <stdint.h>

typedef struct CFrameHeader {
    uint8_t tag;
    uint32_t length;
    uint16_t flags;
} CFrameHeader;

size_t c_frame_header_size(void);
size_t c_frame_header_offset_length(void);
size_t c_frame_header_offset_flags(void);
int32_t c_frame_header_checksum(const CFrameHeader *hdr);
int32_t c_sum_bytes(const uint8_t *ptr, size_t len);

#endif
