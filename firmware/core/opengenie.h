#ifndef OPENGENIE_H
#define OPENGENIE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

enum {
    GENIE_RAMP_BLOCK_SIZE = 0x4c,
    GENIE_SYNC_MAX_BODY_SIZE = 0x2e,
    GENIE_SYNC_MAX_FRAME_SIZE = 4 + GENIE_SYNC_MAX_BODY_SIZE,
    GENIE_FIRMWARE_TEXT_SIZE = 10
};

struct genie_ramp_fields {
    uint16_t at_0c;
    uint16_t at_10;
    uint16_t at_14;
    uint16_t at_30;
};

struct genie_ramps {
    struct genie_ramp_fields acceleration;
    struct genie_ramp_fields deceleration;
};

/* Returns false and leaves ramps untouched for unsupported inputs. */
bool genie_select_ramps(const uint8_t *block, size_t size, uint8_t state_948,
                        uint8_t mode_949, uint8_t state_94a,
                        struct genie_ramps *ramps);

struct genie_timer_state {
    uint32_t control;
    uint32_t compare;
    uint16_t prescaler;
    uint32_t period;
    uint32_t cached_half_interval;
};

/* Updates a simulated register snapshot. A zero override selects interval. */
void genie_update_timer(struct genie_timer_state *state, int32_t interval,
                        uint32_t clock_word, int32_t interval_override);

struct genie_display_fields {
    uint8_t battery_raw;
    uint8_t firmware_text[GENIE_FIRMWARE_TEXT_SIZE];
};

enum genie_sync_result {
    GENIE_SYNC_INVALID_FRAME,
    GENIE_SYNC_IGNORED_SELECTOR,
    GENIE_SYNC_BATTERY_UPDATED,
    GENIE_SYNC_FIRMWARE_TEXT_UPDATED
};

/* Body and frame buffers must not overlap. Returns 0 on invalid input. */
size_t genie_sync_encode(const uint8_t *body, size_t body_size,
                         uint8_t *frame, size_t frame_capacity);

/* Accepts exactly one complete frame. Invalid frames leave fields intact. */
enum genie_sync_result genie_sync_apply(struct genie_display_fields *fields,
                                        const uint8_t *frame, size_t size);

uint16_t genie_battery_percent(const struct genie_display_fields *fields);

#endif
