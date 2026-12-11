#include "hackrf_info.hpp"

#include "portapack.hpp"
#include "external_app.hpp"
#include "ch.h"
#include "hal.h"

// ---------------------------------------------------------------------------
// Переключатели. Если при сборке какой-то символ не нашёлся / не
// скомпилировался в вашей ветке nightly — поставьте 0 у этого флага.
// ---------------------------------------------------------------------------
#define HI_USE_RTOS 1     // chTimeNow(), chCoreStatus(), chHeapStatus()
#define HI_USE_CLOCK 1    // portapack::clock_manager.get_reference()
#define HI_USE_CHIPID 1   // LPC_CREG->CHIPID

#ifndef VERSION_STRING
#define VERSION_STRING "unknown"
#endif

using namespace portapack;

namespace ui::external_app::hackrf_info {

namespace {

std::string two(uint32_t v) {
    return to_string_dec_uint(v, 2, '0');
}

std::string hms(uint32_t s) {
    return two(s / 3600) + ":" + two((s / 60) % 60) + ":" + two(s % 60);
}

std::string mhz(uint32_t hz) {
    return to_string_dec_uint(hz / 1000000) + "." +
           to_string_dec_uint((hz % 1000000) / 1000, 3, '0') + " MHz";
}

}  // namespace

HackRFInfoView::HackRFInfoView(NavigationView& nav)
    : nav_{nav} {
    add_children({&text_page_, &button_prev_, &button_next_});
    for (auto& r : rows_) {
        add_child(&r);
    }

    button_prev_.on_select = [this](Button&) {
        set_page(page_ == 0 ? (kPages - 1) : (page_ - 1));
    };
    button_next_.on_select = [this](Button&) {
        set_page((page_ + 1) % kPages);
    };

    set_page(0);
}

void HackRFInfoView::focus() {
    button_next_.focus();
}

void HackRFInfoView::set_page(uint8_t page) {
    page_ = page;
    frames_ = 0;
    refresh();
}

void HackRFInfoView::on_frame_sync() {
    // DisplayFrameSync ~60 Гц -> обновляем раз в секунду
    if (++frames_ >= 60) {
        frames_ = 0;
        refresh();
    }
}

void HackRFInfoView::refresh() {
    for (auto& r : rows_) {
        r.set("");
    }

    text_page_.set("[" + to_string_dec_uint(page_ + 1) + "/" +
                   to_string_dec_uint(kPages) + "] " +
                   (page_ == 0 ? "System" : page_ == 1 ? "Hardware" : "Memory"));

    switch (page_) {
        case 0: {
            rows_[0].set(std::string{"FW: "} + VERSION_STRING);
            rows_[1].set("App ver: 0x" + to_string_hex((uint32_t)VERSION_MD5, 8));
            rows_[2].set(std::string{"Date: "} + __DATE__);
            rows_[3].set(std::string{"Time: "} + __TIME__);
#if HI_USE_RTOS
            rows_[4].set("Uptime: " + hms((uint32_t)chTimeNow() / CH_FREQUENCY));
#endif
            rows_[5].set("Target: HackRF One + PortaPack");
            break;
        }
        case 1: {
            rows_[0].set("MCU: LPC43xx (M4 + M0)");
#if HI_USE_CHIPID
            rows_[1].set("ChipID: 0x" + to_string_hex((uint32_t)LPC_CREG->CHIPID, 8));
#endif
#if HI_USE_CLOCK
            const auto& ref = clock_manager.get_reference();
            rows_[2].set("Ref clk: " + mhz((uint32_t)ref.frequency));
            rows_[3].set("Ref src: " + to_string_dec_uint((uint32_t)ref.source));
#endif
            rows_[4].set("RF: RFFC507x+MAX2837");
            rows_[5].set("Clk gen: Si5351C");
            break;
        }
        case 2: {
#if HI_USE_RTOS
            size_t largest = 0;
            size_t chunks = chHeapStatus(nullptr, &largest);
            rows_[0].set("Core free: " + to_string_dec_uint((uint32_t)chCoreStatus()) + " B");
            rows_[1].set("Heap largest: " + to_string_dec_uint((uint32_t)largest) + " B");
            rows_[2].set("Heap chunks: " + to_string_dec_uint((uint32_t)chunks));
            rows_[3].set("Ticks: " + to_string_dec_uint((uint32_t)chTimeNow()));
#endif
            break;
        }
        default:
            break;
    }
}

}  // namespace ui::external_app::hackrf_info
