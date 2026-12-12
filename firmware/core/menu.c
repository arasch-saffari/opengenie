#include "opengenie.h"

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

bool genie_menu_handle_event(struct genie_menu *menu, uint8_t event,
                             bool about_selected, uint8_t status,
                             const struct genie_display_fields *fields)
{
    if (status == 1) {
        return false;
    }

    if (menu->screen == GENIE_MENU_ABOUT && event == GENIE_MENU_BACK) {
        menu->screen = GENIE_MENU_SETTINGS;
        return true;
    }

    if (menu->screen != GENIE_MENU_SETTINGS || event != GENIE_MENU_ACTIVATE ||
        !about_selected) {
        return false;
    }

    menu->screen = GENIE_MENU_ABOUT;
    struct genie_about_view *about = &menu->about;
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
    return true;
}
