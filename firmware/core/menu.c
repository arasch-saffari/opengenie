#include "opengenie.h"

enum { NO_DESTINATION = -1 };

struct menu_row {
    const char *label;
    int destination;
};

static const struct menu_row recording_mode_rows[] = {
    {"Timelapse", GENIE_MENU_TIMELAPSE},
    {"Video", GENIE_MENU_VIDEO},
    {"Auto start", GENIE_MENU_AUTO_START_SETTINGS},
    {"Settings", GENIE_MENU_SETTINGS},
};

static const struct menu_row settings_rows[] = {
    {"Help", GENIE_MENU_HELP},
    {"About", GENIE_MENU_ABOUT},
    {"Camera model", NO_DESTINATION},
    {"Auto off", NO_DESTINATION},
    {"Screen Auto Off", NO_DESTINATION},
    {"Sound", NO_DESTINATION},
    {"Time", NO_DESTINATION},
    {"Units", NO_DESTINATION},
    {"Frame rate", NO_DESTINATION},
    {"Date", NO_DESTINATION},
    {"Shutter signal", NO_DESTINATION},
    {"Auto focus", NO_DESTINATION},
    {"Load factory defaults", GENIE_MENU_FACTORY_RESET_WARNING},
};

static const struct menu_row *menu_rows(enum genie_menu_screen screen, size_t *count)
{
    switch (screen) {
    case GENIE_MENU_RECORDING_MODE:
        *count = sizeof(recording_mode_rows) / sizeof(recording_mode_rows[0]);
        return recording_mode_rows;
    case GENIE_MENU_SETTINGS:
        *count = sizeof(settings_rows) / sizeof(settings_rows[0]);
        return settings_rows;
    default:
        *count = 0;
        return NULL;
    }
}

const char *genie_menu_selection(const struct genie_menu *menu)
{
    size_t count;
    const struct menu_row *rows = menu_rows(menu->screen, &count);
    return menu->selected_row < count ? rows[menu->selected_row].label : NULL;
}

static void format_battery(char *text, uint16_t percent)
{
    char digits[4];
    size_t count = 0;
    do {
        digits[count++] = (char)('0' + percent % 10u);
        percent /= 10u;
    } while (percent != 0u);

    for (size_t width = count; width < 3; ++width) {
        *text++ = ' ';
    }
    while (count != 0) {
        *text++ = digits[--count];
    }
    *text++ = '%';
    *text = '\0';
}

static void snapshot_about(struct genie_about_view *about, uint8_t status,
                           const struct genie_display_fields *fields)
{
    about->show_mini_fields = status != 0;
    about->battery_percent[0] = '\0';
    about->firmware_text[0] = '\0';
    if (about->show_mini_fields) {
        format_battery(about->battery_percent, genie_battery_percent(fields));
        size_t length = 0;
        while (length < GENIE_FIRMWARE_TEXT_SIZE && fields->firmware_text[length] != 0) {
            ((unsigned char *)about->firmware_text)[length] = fields->firmware_text[length];
            ++length;
        }
        about->firmware_text[length] = '\0';
    }
}

static bool menu_back(struct genie_menu *menu)
{
    switch (menu->screen) {
    case GENIE_MENU_ABOUT:
    case GENIE_MENU_HELP:
    case GENIE_MENU_FACTORY_RESET_WARNING:
        menu->screen = GENIE_MENU_SETTINGS;
        break;
    case GENIE_MENU_SETTINGS:
    case GENIE_MENU_AUTO_START_SETTINGS:
    case GENIE_MENU_TIMELAPSE:
    case GENIE_MENU_VIDEO:
        menu->screen = GENIE_MENU_RECORDING_MODE;
        break;
    default:
        return false;
    }
    menu->selected_row = 0;
    return true;
}

bool genie_menu_handle_event(struct genie_menu *menu, uint8_t event,
                             uint8_t status,
                             const struct genie_display_fields *fields)
{
    if (status == 1) {
        return false;
    }
    if (event == GENIE_MENU_BACK) {
        return menu_back(menu);
    }

    size_t count;
    const struct menu_row *rows = menu_rows(menu->screen, &count);
    const uint8_t row = menu->selected_row;
    if (row >= count) {
        return false;
    }
    switch (event) {
    case GENIE_MENU_PREVIOUS:
        if (row == 0) {
            return false;
        }
        --menu->selected_row;
        return true;
    case GENIE_MENU_NEXT:
        if ((size_t)row + 1 == count) {
            return false;
        }
        ++menu->selected_row;
        return true;
    case GENIE_MENU_ACTIVATE:
        if (rows[row].destination == NO_DESTINATION) {
            return false;
        }
        menu->screen = (enum genie_menu_screen)rows[row].destination;
        menu->selected_row = 0;
        if (menu->screen == GENIE_MENU_ABOUT) {
            snapshot_about(&menu->about, status, fields);
        }
        return true;
    default:
        return false;
    }
}
