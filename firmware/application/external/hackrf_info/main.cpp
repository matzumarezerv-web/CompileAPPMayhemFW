#include "ui.hpp"
#include "ui_navigation.hpp"
#include "external_app.hpp"
#include "hackrf_info.hpp"

namespace ui::external_app::hackrf_info {

void initialize_app(ui::NavigationView& nav) {
    nav.push<HackRFInfoView>();
}

}  // namespace ui::external_app::hackrf_info

extern "C" {

__attribute__((section(".external_app.app_hackrf_info.application_information"), used)) application_information_t _application_information_hackrf_info = {
    /*.memory_location = */ (uint8_t*)0x00000000,
    /*.externalAppEntry = */ ui::external_app::hackrf_info::initialize_app,
    /*.header_version = */ CURRENT_HEADER_VERSION,
    /*.app_version = */ VERSION_MD5,

    /*.app_name = */ "HackRF Info",
    /*.bitmap_data = */ {
        0x00, 0x00,
        0x48, 0x12,
        0x48, 0x12,
        0xFE, 0x7F,
        0x02, 0x40,
        0x03, 0xC0,
        0x02, 0x40,
        0x03, 0xC0,
        0x02, 0x40,
        0x03, 0xC0,
        0x02, 0x40,
        0xFE, 0x7F,
        0x48, 0x12,
        0x48, 0x12,
        0x00, 0x00,
        0x00, 0x00,
    },
    /*.icon_color = */ ui::Color::cyan().v,
    /*.menu_location = */ app_location_t::UTILITIES,
    /*.desired_menu_position = */ -1,

    /*.m4_app_tag = portapack::spi_flash::image_tag_none */ {0, 0, 0, 0},
    /*.m4_app_offset = */ 0x00000000,  // will be filled at compile time
};
}
