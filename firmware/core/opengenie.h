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

enum genie_menu_screen {
    GENIE_MENU_RECORDING_MODE = 0,
    GENIE_MENU_ABOUT = 1,
    GENIE_MENU_SETTINGS = 2,
    GENIE_MENU_AUTO_START_SETTINGS = 5,
    GENIE_MENU_HELP = 6,
    GENIE_MENU_TIMELAPSE = 21,
    GENIE_MENU_VIDEO = 22,
    GENIE_MENU_FACTORY_RESET_WARNING = 23
};

enum genie_menu_event {
    GENIE_MENU_PREVIOUS = 2,
    GENIE_MENU_NEXT = 3,
    GENIE_MENU_BACK = 4,
    GENIE_MENU_ACTIVATE = 5
};

struct genie_about_view {
    bool show_mini_fields;
    char battery_percent[6];
    char firmware_text[GENIE_FIRMWARE_TEXT_SIZE + 1];
};

struct genie_menu {
    enum genie_menu_screen screen;
    struct genie_about_view about;
    uint8_t selected_row;
};

/* Returns the selected row on either navigable list, or NULL. */
const char *genie_menu_selection(const struct genie_menu *menu);

/*
 * A zero-initialized menu starts in Recording mode. Status is the stock byte
 * at 0x2000a412. About values are valid on that screen.
 * Returns true when the event changes the screen or selected row.
 */
bool genie_menu_handle_event(struct genie_menu *menu, uint8_t event,
                             uint8_t status,
                             const struct genie_display_fields *fields);

#endif
