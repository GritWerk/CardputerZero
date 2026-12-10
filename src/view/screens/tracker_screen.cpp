/*
 * SPDX-FileCopyrightText: 2026 Bruce CardputerZero Community
 *
 * SPDX-License-Identifier: AGPL-3.0-only
 */

#include "tracker_screen.h"

#include "linux_input.h"
#include "theme.h"
#include "tracker/tracker_classifier.h"
#include "tracker/tracker_history.h"
#include "ui_const.h"

#include <cerrno>
#include <cstdarg>
#include <cstdio>
#include <cstring>
#include <time.h>

namespace screen {
namespace {

constexpr uint32_t kTickMs = 500;
constexpr uint64_t kSaveIntervalMs = 30000;
constexpr int32_t kRowTop = 34;
constexpr int32_t kRowHeight = 15;
constexpr int32_t kFooterTop = 95;

constexpr const char* kStatusStarting = "starting";
constexpr const char* kStatusListening = "listening";
constexpr const char* kStatusStopped = "listener stopped";
constexpr const char* kEmptyText = "No trackers heard yet";
constexpr const char* kFooterText = "No GPS: a tag that sits nearby can also show here";

uint64_t mono_now_ms() {
    timespec ts{};
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return static_cast<uint64_t>(ts.tv_sec) * 1000u + static_cast<uint64_t>(ts.tv_nsec) / 1000000u;
}

void log_line(const char* fmt, ...) {
    va_list args;
    va_start(args, fmt);
    std::fputs("[tracker] ", stderr);
    std::vfprintf(stderr, fmt, args);
    std::fputc('\n', stderr);
    va_end(args);
}

bool starts_with(const std::string& s, const char* prefix) {
    return s.rfind(prefix, 0) == 0;
}

bool contains(const std::string& s, const char* needle) {
    return s.find(needle) != std::string::npos;
}

const model::ToolAction* find_tracker_action(int category_index, int item_index) {
    const auto& catalog = model::tool_catalog();
    if (category_index >= 0 && static_cast<size_t>(category_index) < catalog.size()) {
        const auto& actions = catalog[static_cast<size_t>(category_index)].actions;
        if (item_index >= 0 && static_cast<size_t>(item_index) < actions.size() &&
            actions[static_cast<size_t>(item_index)].tracker_view) {
            return &actions[static_cast<size_t>(item_index)];
        }
    }
    for (const auto& category : catalog) {
        for (const auto& action : category.actions) {
            if (action.tracker_view) {
                return &action;
            }
        }
    }
    return nullptr;
}

} // namespace

TrackerScreen::TrackerScreen(viewmodel::BaseViewModel& view_model, app::AssetManager& assets)
    : BaseScreen(view_model, assets) {
    init();
}

TrackerScreen::~TrackerScreen() {
    runner_.stop();
    if (tick_) {
        lv_timer_delete(tick_);
        tick_ = nullptr;
    }
    persist_history(mono_now_ms(), true);
    if (sudo_group_) {
        lv_group_delete(sudo_group_);
        sudo_group_ = nullptr;
    }
}

void TrackerScreen::build_content(lv_obj_t* content) {
    content_root_ = content;
    category_index_ = view_model().active_category();
    item_index_ = view_model().active_item();
    if (const model::ToolAction* action = find_tracker_action(category_index_, item_index_)) {
        action_ = *action;
    }

    history_path_ = platform::tracker::default_history_path();
    if (!history_path_.empty()) {
        platform::tracker::HistoryLoad load = platform::tracker::HistoryLoad::Absent;
        platform::tracker::load_history(history_path_, table_,
                                        platform::tracker::system_history_clock(), load);
        save_gate_ = platform::tracker::HistorySaveGate(load);
    }

    build_view();
    toast_ = std::make_unique<view::widgets::Toast>(root(), view_model());
    toast_->build();
    tick_ = lv_timer_create(&TrackerScreen::tick_cb, kTickMs, this);
    last_save_ms_ = mono_now_ms();
    start_listener();
}

void TrackerScreen::build_view() {
    title_ = lv_label_create(content_root_);
    lv_obj_set_style_text_font(title_, &lv_font_montserrat_14, 0);
    lv_label_set_text(title_, "Tracker Detect");
    lv_obj_align(title_, LV_ALIGN_TOP_LEFT, 8, 1);

    status_ = lv_label_create(content_root_);
    lv_obj_set_width(status_, view::kScreenWidth - 16);
    lv_label_set_long_mode(status_, LV_LABEL_LONG_MODE_DOTS);
    lv_obj_set_style_text_font(status_, &lv_font_montserrat_12, 0);
    lv_obj_align(status_, LV_ALIGN_TOP_LEFT, 8, 18);

    for (size_t i = 0; i < kVisibleRows; ++i) {
        lv_obj_t* row = lv_label_create(content_root_);
        lv_obj_set_size(row, view::kScreenWidth - 8, kRowHeight);
        lv_label_set_long_mode(row, LV_LABEL_LONG_MODE_DOTS);
        lv_obj_set_style_text_font(row, &lv_font_montserrat_12, 0);
        lv_obj_set_style_pad_hor(row, 4, 0);
        lv_obj_set_style_radius(row, 4, 0);
        lv_obj_align(row, LV_ALIGN_TOP_LEFT, 4, kRowTop + static_cast<int32_t>(i) * kRowHeight);
        row_labels_[i] = row;
    }

    footer_ = lv_label_create(content_root_);
    lv_obj_set_width(footer_, view::kScreenWidth - 16);
    lv_label_set_long_mode(footer_, LV_LABEL_LONG_MODE_DOTS);
    lv_obj_set_style_text_font(footer_, &lv_font_montserrat_12, 0);
    lv_label_set_text(footer_, kFooterText);
    lv_obj_align(footer_, LV_ALIGN_TOP_LEFT, 8, kFooterTop);
}

// --- listener ---------------------------------------------------------------

void TrackerScreen::start_listener() {
    if (runner_.running()) {
        return;
    }
    phase_ = Phase::Starting;
    error_text_.clear();
    used_password_ = false;
    apply_nav();
    refresh();

    const bool needs_root = model::action_needs_root(action_);
    pending_argv_ = needs_root ? model::sudo_argv_with_password(action_) : action_.argv;
    const bool passwordless = needs_root && model::sudo_passwordless();

    if (needs_root && !passwordless) {
        show_sudo_dialog();
        return;
    }
    launch_listener(model::launch_argv(action_), "");
}

void TrackerScreen::launch_listener(const std::vector<std::string>& argv,
                                    const std::string& stdin_payload) {
    splitter_ = platform::tracker::LineSplitter{};
    sudo_refused_ = false;
    sudo_rejected_ = false;
    if (!runner_.start(argv, &TrackerScreen::process_cb, this, stdin_payload)) {
        phase_ = Phase::Stopped;
        error_text_ = "Failed to launch the listener";
        apply_nav();
        refresh();
    }
}

void TrackerScreen::process_cb(void* owner, const std::string& text, bool exited) {
    auto* self = static_cast<TrackerScreen*>(owner);
    if (!self) {
        return;
    }
    self->on_listener_output(text);
    if (exited) {
        self->on_listener_exit();
    }
}

void TrackerScreen::on_listener_output(const std::string& text) {
    if (text.empty()) {
        return;
    }
    lines_.clear();
    splitter_.feed(text, lines_);
    const int64_t wall_s = static_cast<int64_t>(time(nullptr));
    for (const auto& line : lines_) {
        handle_line(line, wall_s);
    }
}

void TrackerScreen::handle_line(const std::string& line, int64_t wall_s) {
    namespace tr = platform::tracker;
    if (starts_with(line, "S ready")) {
        phase_ = Phase::Listening;
        return;
    }
    if (starts_with(line, "tracker listener:")) {
        error_text_ = line;
        return;
    }
    if (contains(line, "a password is required") || contains(line, "a terminal is required")) {
        sudo_refused_ = true;
    }
    if (contains(line, "incorrect password") || contains(line, "Sorry, try again")) {
        sudo_rejected_ = true;
    }

    tr::Report r;
    if (!tr::parse_line(line, r)) {
        return;
    }
    const tr::Classification c = tr::classify(r.ad.data(), r.ad.size());
    const tr::DeviceKey key{r.addr, r.addr_type};

    size_t before_count = 0;
    int64_t before_last = 0;
    if (const tr::DeviceEntry* e = table_.find(key)) {
        before_count = e->sightings.size();
        if (before_count > 0) {
            before_last = e->sightings.back();
        }
    }
    table_.on_report(r, c, wall_s);
    if (const tr::DeviceEntry* e = table_.find(key);
        e && !e->sightings.empty() && (before_count == 0 || e->sightings.back() != before_last) &&
        tr::history_wall_valid(wall_s)) {
        history_dirty_ = true;
    }

    if (hunting_ && key == hunt_key_) {
        hunt_.on_report(r.mono_ms, r.rssi);
    }
}

void TrackerScreen::on_listener_exit() {
    const bool rejected = used_password_ && sudo_rejected_;
    if (rejected || (!used_password_ && sudo_refused_)) {
        show_sudo_dialog();
        return;
    }
    phase_ = Phase::Stopped;
    apply_nav();
    refresh();
}

// --- view -------------------------------------------------------------------

void TrackerScreen::tick_cb(lv_timer_t* timer) {
    auto* self = static_cast<TrackerScreen*>(lv_timer_get_user_data(timer));
    if (self) {
        self->refresh();
    }
}

void TrackerScreen::refresh() {
    namespace tr = platform::tracker;
    const uint64_t now = mono_now_ms();
    const int64_t wall_s = static_cast<int64_t>(time(nullptr));

    const std::vector<const tr::DeviceEntry*> entries = tr::live_tracker_rows(table_, now);
    rows_.clear();
    any_tier_ = false;
    std::vector<tr::DeviceKey> keys;
    keys.reserve(entries.size());
    std::vector<tr::TierRow> tiers;
    tiers.reserve(entries.size());
    for (const tr::DeviceEntry* e : entries) {
        const tr::Tier tier = tr::follow_tier(*e, wall_s);
        const bool tiered = tier != tr::Tier::None;
        any_tier_ = any_tier_ || tiered;
        rows_.push_back({e->key, tr::row_text(*e, tier, now), tiered});
        keys.push_back(e->key);
        tiers.push_back({e, tier});
    }
    if (const tr::DeviceEntry* risen = alerts_.next_rise(tiers); risen && toast_) {
        toast_->show(tr::toast_text(*risen), view::widgets::ToastTone::Warning);
    }

    selected_ = tr::follow_selection(keys, selected_key_, has_selection_, selected_);
    if (!rows_.empty()) {
        selected_key_ = rows_[selected_].key;
        has_selection_ = true;
    }

    const char* word = phase_ == Phase::Listening ? kStatusListening
                       : phase_ == Phase::Stopped ? kStatusStopped
                                                  : kStatusStarting;
    if (status_) {
        lv_label_set_text(status_, tr::status_text(word, rows_.size(), table_.device_count()).c_str());
    }
    render_rows();
    persist_history(now, false);
}

void TrackerScreen::render_rows() {
    if (!title_) {
        return;
    }
    const auto pal = view::palette(view_model().is_dark_mode());
    lv_obj_set_style_text_color(title_, pal.text, 0);
    lv_obj_set_style_text_color(status_, pal.text_disabled, 0);
    lv_obj_set_style_text_color(footer_, pal.text_disabled, 0);

    auto set_slot = [&](size_t slot, const std::string& text, bool dim, bool selected) {
        lv_obj_t* row = row_labels_[slot];
        lv_obj_clear_flag(row, LV_OBJ_FLAG_HIDDEN);
        lv_label_set_text(row, text.c_str());
        if (selected) {
            lv_obj_set_style_bg_opa(row, LV_OPA_COVER, 0);
            lv_obj_set_style_bg_color(row, pal.primary, 0);
            lv_obj_set_style_text_color(row, lv_color_white(), 0);
        } else {
            lv_obj_set_style_bg_opa(row, LV_OPA_TRANSP, 0);
            lv_obj_set_style_text_color(row, dim ? pal.text_disabled : pal.text, 0);
        }
    };

    size_t slot = 0;
    if (phase_ == Phase::Stopped && !error_text_.empty()) {
        set_slot(slot++, error_text_, true, false);
    }
    if (rows_.empty()) {
        set_slot(slot++, kEmptyText, true, false);
    } else {
        const size_t visible = kVisibleRows - slot;
        first_row_ = platform::tracker::first_visible_row(selected_, first_row_, visible, rows_.size());
        for (size_t i = first_row_; i < rows_.size() && slot < kVisibleRows; ++i) {
            set_slot(slot++, rows_[i].text, false, i == selected_);
        }
    }
    for (; slot < kVisibleRows; ++slot) {
        lv_obj_add_flag(row_labels_[slot], LV_OBJ_FLAG_HIDDEN);
    }

    if (any_tier_) {
        lv_obj_clear_flag(footer_, LV_OBJ_FLAG_HIDDEN);
    } else {
        lv_obj_add_flag(footer_, LV_OBJ_FLAG_HIDDEN);
    }
}

void TrackerScreen::apply_nav() {
    if (sudo_modal_) {
        return;
    }
    configure_common_nav(view::NAV_BACK, back_cb, this);
    nav_bar().set_icon(1, view::NAV_UP, up_cb, this);
    nav_bar().set_icon(2, phase_ == Phase::Stopped ? view::NAV_RUN : view::NAV_SELECT, select_cb, this);
    nav_bar().set_icon(3, view::NAV_DOWN, down_cb, this);
}

void TrackerScreen::persist_history(uint64_t now_mono_ms, bool force) {
    if (!history_dirty_ || history_path_.empty()) {
        return;
    }
    if (!force && now_mono_ms - last_save_ms_ < kSaveIntervalMs) {
        return;
    }
    last_save_ms_ = now_mono_ms;
    const platform::tracker::HistoryClock clock = platform::tracker::system_history_clock();
    if (!platform::tracker::history_wall_valid(clock.wall_s)) {
        return;
    }
    if (save_gate_.needs_set_aside()) {
        const std::string aside = platform::tracker::rejected_history_path(history_path_);
        const bool moved = std::rename(history_path_.c_str(), aside.c_str()) == 0;
        const int err = errno;
        save_gate_.set_aside_result(moved);
        if (!moved && !save_failure_logged_) {
            save_failure_logged_ = true;
            log_line("cannot move refused history to %s: %s; not saving this session", aside.c_str(),
                     std::strerror(err));
        }
    }
    if (!save_gate_.may_save(clock.wall_s)) {
        return;
    }
    if (platform::tracker::save_history(history_path_, table_, clock)) {
        history_dirty_ = false;
    } else if (!save_failure_logged_) {
        save_failure_logged_ = true;
        log_line("cannot save history to %s; retrying every 30 s", history_path_.c_str());
    }
}

// --- navigation -------------------------------------------------------------

void TrackerScreen::move_selection(int delta) {
    if (rows_.empty()) {
        return;
    }
    const int count = static_cast<int>(rows_.size());
    int next = (static_cast<int>(selected_) + delta) % count;
    if (next < 0) {
        next += count;
    }
    selected_ = static_cast<size_t>(next);
    selected_key_ = rows_[selected_].key;
    has_selection_ = true;
    render_rows();
}

void TrackerScreen::select_current() {
    if (phase_ == Phase::Stopped && !runner_.running()) {
        start_listener();
    }
}

void TrackerScreen::handle_back() {
    runner_.stop();
    persist_history(mono_now_ms(), true);
    view_model().go_back();
}

// --- sudo password prompt (mirrors BleScanScreen) ---------------------------

void TrackerScreen::show_sudo_dialog() {
    if (sudo_modal_) {
        return;
    }
    platform::set_text_input_mode(true);

    sudo_modal_ = lv_obj_create(root());
    lv_obj_set_size(sudo_modal_, view::kScreenWidth, view::kScreenHeight);
    lv_obj_set_pos(sudo_modal_, 0, 0);
    lv_obj_set_style_bg_color(sudo_modal_, lv_obj_get_style_bg_color(root(), LV_PART_MAIN), 0);
    lv_obj_set_style_bg_opa(sudo_modal_, LV_OPA_COVER, LV_PART_MAIN);
    lv_obj_set_style_border_width(sudo_modal_, 0, 0);
    lv_obj_set_style_pad_all(sudo_modal_, 0, 0);
    lv_obj_clear_flag(sudo_modal_, LV_OBJ_FLAG_SCROLLABLE);

    auto* title = lv_label_create(sudo_modal_);
    lv_obj_set_style_text_font(title, &lv_font_montserrat_14, 0);
    lv_label_set_text(title, "Sudo password needed");
    lv_obj_align(title, LV_ALIGN_TOP_MID, 0, 10);

    sudo_ta_ = lv_textarea_create(sudo_modal_);
    lv_obj_set_size(sudo_ta_, LV_PCT(88), 34);
    lv_obj_align(sudo_ta_, LV_ALIGN_TOP_MID, 0, 34);
    lv_textarea_set_one_line(sudo_ta_, true);
    lv_textarea_set_password_mode(sudo_ta_, true);
    lv_obj_set_style_text_font(sudo_ta_, &lv_font_montserrat_14, 0);
    lv_obj_add_event_cb(sudo_ta_, sudo_submit_cb, LV_EVENT_READY, this);

    auto* hint = lv_label_create(sudo_modal_);
    lv_obj_set_style_text_font(hint, &lv_font_montserrat_12, 0);
    lv_label_set_text(hint, "device default is often 'pi'");
    lv_obj_align_to(hint, sudo_ta_, LV_ALIGN_OUT_BOTTOM_MID, 0, 10);

    auto* keys = lv_label_create(sudo_modal_);
    lv_obj_set_style_text_font(keys, &lv_font_montserrat_12, 0);
    lv_label_set_text(keys, "ESC cancel   Enter OK");
    lv_obj_align_to(keys, hint, LV_ALIGN_OUT_BOTTOM_MID, 0, 8);

    nav_bar().set_icon(0, view::NAV_BACK, sudo_cancel_cb, this);
    nav_bar().set_icon(2, view::NAV_RUN, sudo_submit_cb, this);
    nav_bar().set_enabled(1, false);
    nav_bar().set_enabled(3, false);
    nav_bar().set_enabled(4, false);

    sudo_group_ = lv_group_create();
    lv_group_add_obj(sudo_group_, sudo_ta_);
    lv_group_focus_obj(sudo_ta_);
    for (lv_indev_t* indev = lv_indev_get_next(nullptr); indev;
         indev = lv_indev_get_next(indev)) {
        if (lv_indev_get_type(indev) == LV_INDEV_TYPE_KEYPAD) {
            lv_indev_set_group(indev, sudo_group_);
        }
    }
}

void TrackerScreen::close_sudo_dialog() {
    if (!sudo_modal_) {
        return;
    }
    for (lv_indev_t* indev = lv_indev_get_next(nullptr); indev;
         indev = lv_indev_get_next(indev)) {
        if (lv_indev_get_type(indev) == LV_INDEV_TYPE_KEYPAD) {
            lv_indev_set_group(indev, nullptr);
        }
    }
    lv_group_delete(sudo_group_);
    sudo_group_ = nullptr;
    lv_obj_delete(sudo_modal_);
    sudo_modal_ = nullptr;
    sudo_ta_ = nullptr;
    platform::set_text_input_mode(false);
    nav_bar().set_enabled(4, true);
}

void TrackerScreen::submit_sudo_dialog() {
    if (!sudo_modal_) {
        return;
    }
    const std::string password = lv_textarea_get_text(sudo_ta_);
    if (password.empty()) {
        return;
    }
    close_sudo_dialog();
    apply_nav();
    used_password_ = true;
    launch_listener(pending_argv_, password + "\n");
}

// --- nav callbacks ----------------------------------------------------------

void TrackerScreen::back_cb(lv_event_t* event) {
    auto* self = static_cast<TrackerScreen*>(lv_event_get_user_data(event));
    if (self) {
        self->handle_back();
    }
}

void TrackerScreen::up_cb(lv_event_t* event) {
    auto* self = static_cast<TrackerScreen*>(lv_event_get_user_data(event));
    if (self) {
        self->move_selection(-1);
    }
}

void TrackerScreen::down_cb(lv_event_t* event) {
    auto* self = static_cast<TrackerScreen*>(lv_event_get_user_data(event));
    if (self) {
        self->move_selection(1);
    }
}

void TrackerScreen::select_cb(lv_event_t* event) {
    auto* self = static_cast<TrackerScreen*>(lv_event_get_user_data(event));
    if (self) {
        self->select_current();
    }
}

void TrackerScreen::sudo_submit_cb(lv_event_t* event) {
    auto* self = static_cast<TrackerScreen*>(lv_event_get_user_data(event));
    if (self) {
        self->submit_sudo_dialog();
    }
}

void TrackerScreen::sudo_cancel_cb(lv_event_t* event) {
    auto* self = static_cast<TrackerScreen*>(lv_event_get_user_data(event));
    if (self) {
        self->close_sudo_dialog();
        self->handle_back();
    }
}

} // namespace screen
