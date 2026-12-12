#include "opengenie.h"

static uint16_t read_halfword(const uint8_t *bytes)
{
    return (uint16_t)((uint16_t)bytes[1] << 8 | bytes[0]);
}

bool genie_select_ramps(const uint8_t *block, size_t size, uint8_t state_948,
                        uint8_t mode_949, uint8_t state_94a,
                        struct genie_ramps *ramps)
{
    if (block == NULL || ramps == NULL || size != GENIE_RAMP_BLOCK_SIZE) {
        return false;
    }

    bool first_group = mode_949 >= 1 && mode_949 <= 3;
    const uint8_t *group;
    uint16_t acceleration_at_14;
    if (state_948 == 1 && state_94a == 0) {
        group = block + (first_group ? 0x16 : 0x32);
        acceleration_at_14 = read_halfword(group + 4);
    } else if (state_94a == 1) {
        group = block + (first_group ? 0x24 : 0x40);
        acceleration_at_14 = read_halfword(group);
    } else {
        return false;
    }

    uint16_t common = read_halfword(group);
    uint16_t second = read_halfword(group + 2);
    ramps->acceleration = (struct genie_ramp_fields){
        common, second, acceleration_at_14, read_halfword(group + 8)
    };
    ramps->deceleration = (struct genie_ramp_fields){
        common, second, read_halfword(group + 6), read_halfword(group + 10)
    };
    return true;
}

void genie_update_timer(struct genie_timer_state *state, int32_t interval,
                        uint32_t clock_word, int32_t interval_override)
{
    int32_t effective_interval = interval_override != 0 ? interval_override : interval;
    uint32_t half_interval = (uint32_t)(effective_interval / 2);
    uint32_t prescaler = (uint32_t)(((uint64_t)clock_word * 0x431bde83u) >> 50);
    if (half_interval > 0x7ff8u) {
        half_interval = (uint32_t)(((uint64_t)half_interval * 0x51eb851fu) >> 37);
        prescaler *= 100u;
    }

    if (half_interval != state->cached_half_interval) {
        state->period = 2u * half_interval + 1u;
        if (state->compare > state->period) {
            state->compare = state->period - 10u;
        }
    }
    state->control |= 1u;
    state->prescaler = (uint16_t)(prescaler - 1u);
    state->cached_half_interval = half_interval;
}
