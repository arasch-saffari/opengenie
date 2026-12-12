#include "opengenie.h"

enum {
    SYNC_FIRST = 0x55,
    SYNC_SECOND = 0xaa,
    HEADER_SIZE = 4,
    BATTERY_SELECTOR = 0x0002,
    FIRMWARE_TEXT_SELECTOR = 0x0024
};

static bool valid_body_size(size_t size)
{
    return size >= 1 && size <= GENIE_SYNC_MAX_BODY_SIZE;
}

static uint8_t frame_checksum(const uint8_t *body, size_t body_size)
{
    unsigned sum = (unsigned)body_size;
    for (size_t i = 0; i < body_size; ++i) {
        sum += body[i];
    }
    return (uint8_t)sum;
}

size_t genie_sync_encode(const uint8_t *body, size_t body_size,
                         uint8_t *frame, size_t frame_capacity)
{
    if (body == NULL || frame == NULL || !valid_body_size(body_size) ||
        frame_capacity < HEADER_SIZE + body_size) {
        return 0;
    }

    frame[0] = SYNC_FIRST;
    frame[1] = SYNC_SECOND;
    frame[2] = frame_checksum(body, body_size);
    frame[3] = (uint8_t)body_size;
    for (size_t i = 0; i < body_size; ++i) {
        frame[HEADER_SIZE + i] = body[i];
    }
    return HEADER_SIZE + body_size;
}

enum genie_sync_result genie_sync_apply(struct genie_display_fields *fields,
                                        const uint8_t *frame, size_t size)
{
    if (fields == NULL || frame == NULL || size < HEADER_SIZE ||
        frame[0] != SYNC_FIRST || frame[1] != SYNC_SECOND) {
        return GENIE_SYNC_INVALID_FRAME;
    }

    const uint8_t *body = frame + HEADER_SIZE;
    size_t body_size = frame[3];
    if (!valid_body_size(body_size) || size != HEADER_SIZE + body_size ||
        body_size < 3 || frame[2] != frame_checksum(body, body_size)) {
        return GENIE_SYNC_INVALID_FRAME;
    }

    uint16_t selector = (uint16_t)((uint16_t)body[2] << 8 | body[1]);
    switch (selector) {
    case BATTERY_SELECTOR:
        if (body_size < 5) {
            return GENIE_SYNC_INVALID_FRAME;
        }
        fields->battery_raw = body[4];
        return GENIE_SYNC_BATTERY_UPDATED;
    case FIRMWARE_TEXT_SELECTOR:
        if (body_size < 3 + GENIE_FIRMWARE_TEXT_SIZE) {
            return GENIE_SYNC_INVALID_FRAME;
        }
        for (size_t i = 0; i < GENIE_FIRMWARE_TEXT_SIZE; ++i) {
            fields->firmware_text[i] = body[3 + i];
        }
        return GENIE_SYNC_FIRMWARE_TEXT_UPDATED;
    default:
        return GENIE_SYNC_IGNORED_SELECTOR;
    }
}

uint16_t genie_battery_percent(const struct genie_display_fields *fields)
{
    return (uint16_t)(10u * fields->battery_raw);
}
