/*
 * SPDX-FileCopyrightText: 2026 Bruce CardputerZero Community
 *
 * SPDX-License-Identifier: AGPL-3.0-only
 */

#pragma once

#include "base_screen.h"
#include "process_runner.h"
#include "tool_catalog.h"
#include "toast.h"
#include "tracker/hunt_filter.h"
#include "tracker/tracker_line.h"
#include "tracker/tracker_table.h"
#include "tracker/tracker_view_model.h"

#include <array>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>
#include <vector>

namespace screen {

class TrackerScreen : public BaseScreen {
public:
    TrackerScreen(viewmodel::BaseViewModel& view_model, app::AssetManager& assets);
    ~TrackerScreen() override;

private:
    static constexpr size_t kVisibleRows = 4;

    enum class Phase { Starting, Listening, Stopped };

    struct RowView {
        platform::tracker::DeviceKey key;
        std::string text;
        bool tiered = false;
    };

    void build_content(lv_obj_t* content) override;
    void build_view();

    void start_listener();
    void launch_listener(const std::vector<std::string>& argv, const std::string& stdin_payload);
    static void process_cb(void* owner, const std::string& text, bool exited);
    void on_listener_output(const std::string& text);
    void on_listener_exit();
    void handle_line(const std::string& line, int64_t wall_s);

    static void tick_cb(lv_timer_t* timer);
    void refresh();
    void render_rows();
    void apply_nav();
    void persist_history(uint64_t now_mono_ms, bool force);
    void log_history_retry(const platform::tracker::HistoryRetry& r);

    void open_hunt();
    void close_hunt();
    void build_hunt_view();
    void release_hunt_view();
    static void hunt_tick_cb(lv_timer_t* timer);
    void render_hunt(const platform::tracker::HuntReading& r);
    void draw_hunt_plot(lv_color_t line_color, lv_color_t background);

    void move_selection(int delta);
    void pin_current();
    void select_current();
    void handle_back();
    void leave_screen();

    void show_sudo_dialog();
    void close_sudo_dialog();
    void submit_sudo_dialog();

    static void back_cb(lv_event_t* event);
    static void up_cb(lv_event_t* event);
    static void down_cb(lv_event_t* event);
    static void select_cb(lv_event_t* event);
    static void key_cb(lv_event_t* event);
    static void sudo_submit_cb(lv_event_t* event);
    static void sudo_cancel_cb(lv_event_t* event);

    int category_index_ = -1;
    int item_index_ = -1;
    Phase phase_ = Phase::Starting;

    model::ToolAction action_{"Tracker Detect", "", {}, true};
    platform::ProcessRunner runner_;
    platform::tracker::LineSplitter splitter_;
    std::vector<std::string> lines_;
    std::string error_text_;
    std::string last_unparsed_;
    bool used_password_ = false;
    bool sudo_refused_ = false;
    bool sudo_rejected_ = false;
    std::vector<std::string> pending_argv_;

    platform::tracker::DeviceTable table_;
    platform::tracker::TierAlerts alerts_;
    platform::tracker::WallStepWatch wall_watch_;
    std::string history_path_;
    std::string boot_id_;
    platform::tracker::HistorySaveGate save_gate_;
    bool history_dirty_ = false;
    bool save_failure_logged_ = false;
    uint64_t last_save_ms_ = 0;

    bool hunting_ = false;
    platform::tracker::DeviceKey hunt_key_;
    platform::tracker::HuntFilter hunt_;
    platform::tracker::HuntRing hunt_ring_;
    std::string hunt_title_;

    std::vector<RowView> rows_;
    bool any_tier_ = false;
    size_t selected_ = 0;
    size_t first_row_ = 0;
    platform::tracker::DeviceKey selected_key_;
    bool has_selection_ = false;
    bool selection_moved_ = false;
    platform::tracker::RowPin pin_;
    platform::tracker::KeyQuietGate pin_gate_;

    lv_obj_t* content_root_ = nullptr;
    lv_obj_t* title_ = nullptr;
    lv_obj_t* status_ = nullptr;
    std::array<lv_obj_t*, kVisibleRows> row_labels_{};
    lv_obj_t* footer_ = nullptr;
    lv_obj_t* key_sink_ = nullptr;
    lv_group_t* key_group_ = nullptr;
    lv_timer_t* tick_ = nullptr;
    std::unique_ptr<view::widgets::Toast> toast_;

    lv_obj_t* hunt_root_ = nullptr;
    lv_obj_t* hunt_title_label_ = nullptr;
    lv_obj_t* hunt_state_ = nullptr;
    lv_obj_t* hunt_number_ = nullptr;
    lv_obj_t* hunt_peak_ = nullptr;
    lv_obj_t* hunt_track_ = nullptr;
    lv_obj_t* hunt_fill_ = nullptr;
    lv_obj_t* hunt_mark_ = nullptr;
    lv_obj_t* hunt_trend_ = nullptr;
    lv_obj_t* hunt_span_ = nullptr;
    lv_obj_t* hunt_canvas_ = nullptr;
    lv_draw_buf_t* hunt_pixels_ = nullptr;
    lv_timer_t* hunt_tick_ = nullptr;

    lv_obj_t* sudo_modal_ = nullptr;
    lv_obj_t* sudo_ta_ = nullptr;
    lv_group_t* sudo_group_ = nullptr;
};

} // namespace screen
