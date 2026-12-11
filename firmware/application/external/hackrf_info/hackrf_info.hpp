#ifndef __UI_HACKRF_INFO_H__
#define __UI_HACKRF_INFO_H__

#include <array>

#include "ui.hpp"
#include "ui_widget.hpp"
#include "ui_navigation.hpp"
#include "event_m0.hpp"
#include "message.hpp"
#include "string_format.hpp"

namespace ui::external_app::hackrf_info {

// ВАЖНО для external-приложений: никаких глобальных/статических объектов
// с конструкторами и никакой кучи в больших объёмах. Всё состояние живёт
// внутри View (создаётся через nav.push<>()), иначе Hard Fault.
class HackRFInfoView : public View {
   public:
    HackRFInfoView(NavigationView& nav);

    void focus() override;
    std::string title() const override { return "HackRF Info"; };

   private:
    static constexpr uint8_t kPages = 3;
    static constexpr size_t kRows = 7;

    void set_page(uint8_t page);
    void refresh();
    void on_frame_sync();

    NavigationView& nav_;
    uint8_t page_{0};
    uint16_t frames_{0};

    Text text_page_{{0, 4, 30 * 8, 16}, ""};

    std::array<Text, kRows> rows_{{
        Text{{0, 40 + 0 * 24, 30 * 8, 16}, ""},
        Text{{0, 40 + 1 * 24, 30 * 8, 16}, ""},
        Text{{0, 40 + 2 * 24, 30 * 8, 16}, ""},
        Text{{0, 40 + 3 * 24, 30 * 8, 16}, ""},
        Text{{0, 40 + 4 * 24, 30 * 8, 16}, ""},
        Text{{0, 40 + 5 * 24, 30 * 8, 16}, ""},
        Text{{0, 40 + 6 * 24, 30 * 8, 16}, ""},
    }};

    Button button_prev_{{0, 270, 72, 32}, "<"};
    Button button_next_{{168, 270, 72, 32}, ">"};

    MessageHandlerRegistration message_handler_frame_sync_{
        Message::ID::DisplayFrameSync,
        [this](const Message* const) { this->on_frame_sync(); }};
};

}  // namespace ui::external_app::hackrf_info

#endif /*__UI_HACKRF_INFO_H__*/
