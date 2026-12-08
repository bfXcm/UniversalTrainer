use crate::theme::{
    self, COLOR_ACCENT_AMBER, COLOR_ACCENT_CYAN, COLOR_ACCENT_EMERALD, COLOR_TEXT_MUTED,
    COLOR_TEXT_PRIMARY, COLOR_TEXT_SECONDARY,
};
use crate::ui_actions::UiActions;
use crate::{TrainerApp, ui_dock, ui_expert, ui_wizard};
use eframe::egui;
use trainer_core::engine::EngineDetector;
use trainer_core::{AddressTarget, Architecture, ValueType, Waypoint};

pub fn render_app(app: &mut TrainerApp, ui: &mut egui::Ui) {
    app.poll_hotkey_recorder();
    app.poll_runtime_daemon();
    app.poll_async_workers();
    app.poll_coordinates();
    app.poll_watch_values();
    app.poll_live_candidates_if_due();
    ui.ctx()
        .request_repaint_after(std::time::Duration::from_millis(50));

    let mut actions = UiActions::default();

    // 1. 顶部全局工具栏 (使用 egui::Sides 保证 920px 下左右严格分离不重叠)
    render_top_toolbar(app, ui, &mut actions);

    // 2. 最底部状态条 —— 必须在底部停靠栏之前注册，确保贴底不越界
    ui_dock::render_status_footer(app, ui);

    // 3. 左侧进程列表面板（单击仅选中预览，绝不断开当前已挂载目标）
    let mut trigger_connect = false;
    if app.sidebar_open {
        render_process_sidebar(app, ui, &mut trigger_connect);
    }
    if trigger_connect {
        app.connect_selected();
    }

    // 4. 底部可折叠停靠面板（监视与锁定表格 / 邻域结构观察）—— 必须在 CentralPanel 之前注册
    ui_dock::render_bottom_dock(app, ui, &mut actions);

    // 5. 中央主工作区
    egui::CentralPanel::default()
        .frame(
            egui::Frame::new()
                .fill(theme::COLOR_BG_CANVAS)
                .inner_margin(egui::Margin::same(10)),
        )
        .show(ui, |ui| {
            if let Some(details) = app.details.clone() {
                let engine_type = EngineDetector::detect_with_exe_path(
                    &details.modules,
                    Some(&details.identity.exe_path),
                );
                if app.ui_mode == 0 {
                    ui_wizard::render_wizard_mode(app, ui, engine_type, &mut actions);
                } else {
                    ui_expert::render_expert_mode(app, ui, &details, engine_type, &mut actions);
                }
            } else {
                render_standby_view(ui, &mut actions);
            }
        });

    // 6. 统一执行本帧收集的 UI 动作并向后台守护同步最新采集路由与热键
    apply_ui_actions(app, actions);
}

fn render_top_toolbar(app: &mut TrainerApp, ui: &mut egui::Ui, actions: &mut UiActions) {
    egui::Panel::top("toolbar")
        .min_size(38.0)
        .frame(
            egui::Frame::new()
                .fill(theme::COLOR_BG_PANEL)
                .stroke(egui::Stroke::new(1.0, theme::COLOR_BORDER_DEFAULT))
                .inner_margin(egui::Margin::symmetric(10, 6)),
        )
        .show(ui, |ui| {
            let mut want_refresh = false;
            let mut next_mode = app.ui_mode;
            let cur_mode = app.ui_mode;
            let mut sidebar_open = app.sidebar_open;
            let is_paused = app.runtime_daemon.is_target_paused();
            let details_ref = app.details.as_ref();

            egui::Sides::new().show(
                ui,
                |ui| {
                    let sidebar_btn = if sidebar_open {
                        "隐藏进程栏"
                    } else {
                        "显示进程栏"
                    };
                    if ui.button(sidebar_btn).clicked() {
                        sidebar_open = !sidebar_open;
                    }
                    if !sidebar_open && ui.button("刷新").clicked() {
                        want_refresh = true;
                    }

                    ui.separator();
                    ui.strong(
                        egui::RichText::new("UniversalTrainer")
                            .color(COLOR_ACCENT_CYAN)
                            .size(14.0),
                    );
                    ui.separator();

                    if let Some(details) = details_ref {
                        let arch_text = match details.identity.architecture {
                            Architecture::X64 => "x64",
                            Architecture::X86 => "x86",
                            Architecture::Arm64 => "ARM64",
                            Architecture::Unknown => "未知",
                        };
                        let engine = EngineDetector::detect_with_exe_path(
                            &details.modules,
                            Some(&details.identity.exe_path),
                        );
                        theme::status_dot(ui, COLOR_ACCENT_EMERALD, true);
                        ui.add(
                            egui::Label::new(
                                egui::RichText::new(format!(
                                    "PID {} [{}] | {}",
                                    details.identity.pid,
                                    arch_text,
                                    engine.display_name()
                                ))
                                .color(COLOR_TEXT_PRIMARY)
                                .strong(),
                            )
                            .truncate(),
                        )
                        .on_hover_text(format!(
                            "{}\n{}",
                            details.identity.exe_path,
                            engine.memory_hint()
                        ));

                        if is_paused {
                            theme::status_badge(ui, "已暂停目标进程", COLOR_ACCENT_AMBER);
                            if ui.button("恢复运行").clicked() {
                                actions.toggle_process_pause = true;
                            }
                        }
                    } else {
                        theme::status_dot(ui, COLOR_TEXT_MUTED, false);
                        ui.add(
                            egui::Label::new(
                                egui::RichText::new("未连接目标进程").color(COLOR_TEXT_MUTED),
                            )
                            .truncate(),
                        );
                    }
                },
                |ui| {
                    if theme::tab_button(ui, cur_mode == 1, "专家逆向模式").clicked() {
                        next_mode = 1;
                    }
                    if theme::tab_button(ui, cur_mode == 0, "快捷键采集向导").clicked() {
                        next_mode = 0;
                    }
                },
            );

            app.sidebar_open = sidebar_open;
            app.ui_mode = next_mode;
            if want_refresh {
                app.refresh_processes();
            }
        });
}

fn render_process_sidebar(app: &mut TrainerApp, ui: &mut egui::Ui, trigger_connect: &mut bool) {
    egui::Panel::left("processes")
        .resizable(true)
        .default_size(254.0)
        .size_range(195.0..=370.0)
        .frame(
            egui::Frame::new()
                .fill(theme::COLOR_BG_PANEL)
                .stroke(egui::Stroke::new(1.0, theme::COLOR_BORDER_DEFAULT))
                .inner_margin(egui::Margin::symmetric(8, 8)),
        )
        .show(ui, |ui| {
            let attached_pid = app.attached_pid();
            let connect_label = match (attached_pid, app.selected_pid) {
                (Some(att), Some(sel)) if att != sel => "切换连接",
                (Some(_), Some(_)) => "重连",
                _ => "连接",
            };

            egui::Sides::new().show(
                ui,
                |ui| {
                    ui.strong(
                        egui::RichText::new("目标进程")
                            .color(COLOR_TEXT_PRIMARY)
                            .size(13.0),
                    );
                },
                |ui| {
                    if theme::primary_button(ui, connect_label, app.selected_pid.is_some())
                        .clicked()
                    {
                        *trigger_connect = true;
                    }
                    if ui.button("刷新").clicked() {
                        app.refresh_processes();
                    }
                },
            );
            ui.add_space(4.0);

            ui.horizontal(|ui| {
                let has_filter = !app.process_filter.is_empty();
                if has_filter {
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui.button("清空").on_hover_text("清空搜索过滤").clicked() {
                            app.process_filter.clear();
                        }
                        let edit_w = ui.available_width().max(40.0);
                        ui.add(
                            egui::TextEdit::singleline(&mut app.process_filter)
                                .hint_text("搜索窗口名、进程名或 PID...")
                                .desired_width(edit_w)
                                .clip_text(true),
                        );
                    });
                } else {
                    let edit_w = ui.available_width().max(40.0);
                    ui.add(
                        egui::TextEdit::singleline(&mut app.process_filter)
                            .hint_text("搜索窗口名、进程名或 PID...")
                            .desired_width(edit_w)
                            .clip_text(true),
                    );
                }
            });

            ui.horizontal_wrapped(|ui| {
                ui.checkbox(&mut app.only_windowed_processes, "仅窗口应用/游戏")
                    .on_hover_text("默认过滤掉无可见主窗口的系统后台服务进程");
            });

            let matched_processes = app.filtered_sidebar_processes();
            let count_text = if app.only_windowed_processes {
                format!(
                    "可见应用 ({} / 总 {})",
                    matched_processes.len(),
                    app.processes.len()
                )
            } else {
                format!(
                    "匹配结果 ({} / 总 {})",
                    matched_processes.len(),
                    app.processes.len()
                )
            };
            ui.label(
                egui::RichText::new(count_text)
                    .color(COLOR_TEXT_MUTED)
                    .size(11.5),
            );
            ui.separator();

            if matched_processes.is_empty() {
                ui.add_space(10.0);
                ui.label(egui::RichText::new("未找到匹配进程").color(COLOR_TEXT_MUTED));
                if app.only_windowed_processes && !app.processes.is_empty() {
                    ui.add_space(4.0);
                    if ui.button("显示全部后台进程").clicked() {
                        app.only_windowed_processes = false;
                    }
                }
                return;
            }

            let row_height = ui.spacing().interact_size.y + 2.0;
            let total_rows = matched_processes.len();
            egui::ScrollArea::vertical()
                .id_salt("process_list_scroll")
                .auto_shrink([false, false])
                .scroll_bar_visibility(egui::scroll_area::ScrollBarVisibility::AlwaysVisible)
                .show_rows(ui, row_height, total_rows, |ui, row_range| {
                    for &(pid, ref display_name) in &matched_processes[row_range] {
                        let is_connected = attached_pid == Some(pid);
                        let is_selected = app.selected_pid == Some(pid);

                        let text = if is_connected {
                            format!("[已连] {display_name} ({pid})")
                        } else {
                            format!("{display_name} ({pid})")
                        };
                        let label_text = if is_connected {
                            egui::RichText::new(&text)
                                .color(COLOR_ACCENT_EMERALD)
                                .strong()
                        } else if is_selected {
                            egui::RichText::new(&text).color(COLOR_ACCENT_CYAN).strong()
                        } else {
                            egui::RichText::new(&text).color(COLOR_TEXT_PRIMARY)
                        };

                        let resp = ui
                            .add(
                                egui::Button::selectable(is_selected || is_connected, label_text)
                                    .truncate(),
                            )
                            .on_hover_text(format!(
                                "{text}\n双击或点击右上角“{connect_label}”挂载"
                            ));
                        // 单击仅改变待选 PID，绝不断开当前正在守护/采集的已连接进程
                        if resp.clicked() {
                            app.selected_pid = Some(pid);
                        }
                        if resp.double_clicked() {
                            app.selected_pid = Some(pid);
                            *trigger_connect = true;
                        }
                    }
                });
        });
}

fn render_standby_view(ui: &mut egui::Ui, actions: &mut UiActions) {
    egui::ScrollArea::vertical()
        .id_salt("standby_scroll")
        .auto_shrink([false, false])
        .show(ui, |ui| {
            ui.add_space(28.0);
            ui.vertical_centered(|ui| {
                theme::card_frame().show(ui, |ui| {
                    ui.set_max_width(660.0);
                    ui.vertical_centered(|ui| {
                        ui.heading(
                            egui::RichText::new("UniversalTrainer")
                                .color(COLOR_ACCENT_CYAN)
                                .strong(),
                        );
                        ui.add_space(4.0);
                        ui.label(
                            egui::RichText::new(
                                "支持游戏内免切屏快捷键采集、多类型内存收敛、二分法排假与跨重启指针解析",
                            )
                            .color(COLOR_TEXT_SECONDARY),
                        );
                        ui.add_space(16.0);

                        ui.columns(3, |columns| {
                            columns[0].vertical(|ui| {
                                ui.strong("1. 双击挂载游戏");
                                ui.label(
                                    egui::RichText::new(
                                        "左侧默认列出有窗口的应用与游戏，双击即可挂载并识别引擎。",
                                    )
                                    .size(12.0)
                                    .color(COLOR_TEXT_MUTED),
                                );
                            });
                            columns[1].vertical(|ui| {
                                ui.strong("2. 游戏内按快捷键采集");
                                ui.label(
                                    egui::RichText::new(
                                        "全屏或最小化下直接按 Alt+1~6（或小键盘）拍基准并按增减方向收敛，配提示音反馈。",
                                    )
                                    .size(12.0)
                                    .color(COLOR_TEXT_MUTED),
                                );
                            });
                            columns[2].vertical(|ui| {
                                ui.strong("3. 二分排假与锁定");
                                ui.label(
                                    egui::RichText::new(
                                        "遇到 UI 显示假副本可一键二分试改定位真地址，所有试改均支持多步原字节撤销。",
                                    )
                                    .size(12.0)
                                    .color(COLOR_TEXT_MUTED),
                                );
                            });
                        });

                        ui.add_space(16.0);
                        ui.separator();
                        ui.add_space(8.0);

                        if std::path::Path::new("helper-target.exe").exists() {
                            if theme::primary_button(
                                ui,
                                "启动自带测试靶场 (helper-target.exe)",
                                true,
                            )
                            .clicked()
                            {
                                actions.launch_helper = true;
                            }
                        } else {
                            ui.label(
                                egui::RichText::new(
                                    "提示：启动目标游戏后，点击左侧“刷新”并双击游戏名称即可开始采集。",
                                )
                                .color(COLOR_TEXT_MUTED)
                                .size(12.0),
                            );
                        }
                    });
                });
            });
        });
}

fn apply_ui_actions(app: &mut TrainerApp, mut actions: UiActions) {
    if actions.launch_helper {
        let _ = std::process::Command::new("helper-target.exe").spawn();
        std::thread::sleep(std::time::Duration::from_millis(200));
        app.refresh_processes();
    }

    if let Some(preset) = actions.set_hotkey_preset {
        app.apply_hotkey_preset(preset);
    }
    if let Some(action) = actions.start_recording_hotkey {
        app.begin_hotkey_recording(action);
    }
    if actions.cancel_recording_hotkey {
        app.cancel_hotkey_recording();
    }
    if actions.reset_hotkey_profile {
        app.apply_hotkey_preset(trainer_core::CaptureHotkeyPreset::CompactAlt);
    }
    if actions.feedback_prefs_changed {
        app.save_and_apply_feedback_prefs();
    }
    if actions.toggle_process_pause {
        app.runtime_daemon.toggle_process_pause();
    }

    if let Some(preset) = actions.wizard_preset_to_set {
        app.select_wizard_preset(preset);
    }
    if let Some(initial_exact) = actions.action_scan_trigger_start {
        app.execute_action_start_scan(initial_exact);
    }
    if let Some((act, p1, p2)) = actions.action_scan_apply {
        app.execute_action_apply_step(act, p1, p2);
    }
    if actions.action_scan_undo {
        app.execute_action_undo_step();
    }
    if actions.action_scan_reset {
        app.execute_action_reset();
    }
    if actions.action_cancel_capture {
        app.runtime_daemon.cancel_capture();
        app.status = String::from("已发送中止采集信号...");
    }

    if actions.bisect_start {
        app.start_bisection_trial();
    }
    if let Some(outcome) = actions.bisect_outcome {
        app.record_bisection_outcome(outcome);
    }
    if actions.bisect_abort {
        app.abort_bisection_trial();
    }

    if let Some((addr, vt, freeze_val, desc)) = actions.lock_candidate_with_value {
        app.lock_candidate_to_watch(addr, vt, freeze_val, desc);
    }

    if let Some(mod_name) = actions.new_selected_module {
        app.selected_module_name = mod_name;
        actions.need_resolve = true;
        actions.need_pointer_preview = true;
    }

    if actions.need_resolve {
        app.resolve_current_offset();
    }
    if actions.need_pointer_preview {
        app.update_pointer_path_preview();
    }
    if actions.codec_changed {
        app.update_codec_preview();
    }
    if let Some((target, desc, vt)) = actions.add_watch_target {
        app.add_watch_entry(target, desc, vt);
        app.bottom_dock_open = true;
        app.bottom_dock_tab = 0;
    }
    if let Some((addr, desc, vt)) = actions.add_watch_from_expert_scan {
        app.add_expert_scan_result_to_watch(addr, desc, vt);
        app.bottom_dock_open = true;
        app.bottom_dock_tab = 0;
    }
    if let Some((target, vt, cur_val, desc)) = actions.bind_guardian_target {
        app.bind_guardian_from_target(target, vt, cur_val, &desc);
    }
    if let Some(id) = actions.remove_watch_id {
        app.watch_entries.retain(|w| w.id != id);
    }
    if let Some(id) = actions.write_watch_id {
        app.write_watch_entry_once(id);
    }
    if actions.add_manual_watch {
        app.add_manual_watch_from_ui();
    }
    if actions.add_resolved_static_watch {
        app.add_resolved_static_to_watch();
    }
    if actions.add_resolved_pointer_watch {
        app.add_resolved_pointer_to_watch();
    }

    if actions.browse_open_utt
        && let Some(p) = crate::file_dialog::pick_open_utt(&app.table_file_path_input)
    {
        app.table_file_path_input = p.to_string_lossy().to_string();
        app.import_table_from_file();
    }
    if actions.browse_save_utt
        && let Some(p) = crate::file_dialog::pick_save_utt(&app.table_file_path_input)
    {
        app.table_file_path_input = p.to_string_lossy().to_string();
        app.export_selected_table();
    }
    if actions.browse_open_utp
        && let Some(p) = crate::file_dialog::pick_open_utp(&app.ptr_scan_file_input)
    {
        app.ptr_scan_file_input = p.to_string_lossy().to_string();
        app.load_pointer_session();
    }
    if actions.browse_save_utp
        && let Some(p) = crate::file_dialog::pick_save_utp(&app.ptr_scan_file_input)
    {
        app.ptr_scan_file_input = p.to_string_lossy().to_string();
        app.save_pointer_session();
    }

    if actions.action_save_table {
        app.save_current_to_table();
    }
    if actions.action_export_table {
        app.export_selected_table();
    }
    if actions.action_import_table {
        app.import_table_from_file();
    }
    if actions.action_apply_table {
        app.apply_selected_table_to_game();
    }
    if actions.action_delete_table {
        app.delete_selected_table();
    }

    if actions.action_aob_scan {
        app.execute_aob_scan();
    }
    if let Some(addr) = actions.action_patch_nop {
        app.apply_nop_patch_at(addr);
    }
    if let Some(idx) = actions.action_revert_patch {
        app.revert_code_patch(idx);
    }
    if let Some(idx) = actions.action_reapply_patch {
        app.reapply_code_patch(idx);
    }
    if actions.action_apply_guardian_cfg
        && let Err(e) = app.apply_guardian_config_from_ui()
    {
        app.guardian_status = format!("守护配置无效: {e}");
        app.guardian_enabled = false;
    }
    if actions.action_apply_sentinel_cfg
        && let Err(e) = app.apply_sentinel_config_from_ui()
    {
        app.sentinel_status = format!("目标配置无效: {e}");
        actions.action_kill_target = false;
    }
    if actions.action_probe_sentinel {
        if let Err(e) = app.apply_sentinel_config_from_ui() {
            app.sentinel_status = format!("目标配置无效: {e}");
        } else {
            app.probe_sentinel_once();
        }
    }
    if actions.action_kill_target {
        app.trigger_target_kill();
    }
    if actions.action_expert_first_scan {
        app.start_expert_first_scan();
    }
    if actions.action_expert_next_scan {
        app.start_expert_next_scan();
    }
    if actions.action_expert_undo_scan {
        app.undo_expert_scan();
    }
    if actions.action_expert_cancel_scan {
        app.cancel_expert_scan();
    }
    if actions.action_expert_reset_scan {
        app.reset_expert_scan();
    }
    if actions.action_cancel_bg_task {
        app.cancel_bg_task();
    }
    if actions.action_expert_page_delta != 0 {
        let next_page =
            (app.expert_scan_page as isize + actions.action_expert_page_delta).max(0) as usize;
        app.expert_scan_page = next_page;
        app.refresh_expert_scan_page();
    }
    if actions.action_toggle_speedhack {
        app.toggle_speedhack_attach();
    }
    if let Some(sp) = actions.action_set_speed {
        app.set_game_speed(sp);
    }
    if let Some(idx) = actions.action_toggle_hook {
        app.toggle_cave_hook(idx);
    }

    if let Some((target, desc)) = actions.trigger_companion_scan {
        if let Some(addr) = app.resolve_address_target(&target) {
            app.execute_companion_scan(addr, desc);
            app.bottom_dock_open = true;
            app.bottom_dock_tab = 1;
        } else {
            app.companion_status = format!("无法解析锚点目标地址: {:?}", target);
            app.bottom_dock_open = true;
            app.bottom_dock_tab = 1;
        }
    }
    if let Some((addr, val, vt)) = actions.quick_test_companion {
        app.apply_quick_field_test(addr, &val, vt);
    }
    if actions.revert_last_quick_write {
        app.revert_last_quick_write();
    }
    if actions.revert_all_quick_writes {
        app.revert_all_quick_writes();
    }
    if let Some(cand) = actions.add_companion_watch {
        app.add_companion_to_watch(&cand);
        app.bottom_dock_open = true;
        app.bottom_dock_tab = 0;
    }

    if actions.radar_action_baseline {
        app.execute_radar_baseline();
    }
    if actions.radar_action_active {
        app.execute_radar_active();
    }
    if actions.radar_action_restored {
        app.execute_radar_restored();
    }
    if actions.radar_action_undo {
        app.execute_radar_undo();
    }
    if actions.radar_action_reset {
        app.reset_radar();
    }
    if let Some(target_type) = actions.radar_target_to_set {
        app.diff_target_type = target_type;
        app.reset_radar();
    }
    if let Some(cand) = actions.boost_radar_cand_to_apply {
        app.apply_radar_candidate_boost(&cand);
        app.bottom_dock_open = true;
        app.bottom_dock_tab = 0;
    }
    if actions.clear_companion_results {
        app.companion_results.clear();
        app.companion_anchor_desc.clear();
        app.companion_status = String::from("就绪：已清空邻域结构观察列表");
    }

    if let Some(prec) = actions.coord_set_precision {
        app.coord_precision = prec;
        app.reset_coord_capture();
    }
    if actions.coord_action_baseline {
        app.coord_baseline();
    }
    if actions.coord_action_active {
        app.coord_active_analyze();
    }
    if actions.coord_action_refine_moved {
        app.coord_refine(true);
    }
    if actions.coord_action_refine_still {
        app.coord_refine(false);
    }
    if actions.coord_action_undo {
        app.coord_undo();
    }
    if let Some(idx) = actions.coord_action_select_candidate {
        app.select_coord_candidate(idx);
    }
    if actions.coord_action_reset {
        app.reset_coord_capture();
    }
    if let Some(raw_f64) = actions.coord_action_teleport_f64 {
        app.teleport_player_to_f64(raw_f64);
    } else if let Some(target) = actions.coord_action_teleport {
        app.teleport_player_to(target);
    }
    if actions.coord_action_save_waypoint
        && let Some(raw_f64) = app.coord_current_raw_f64
    {
        let name = if app.waypoint_name_input.trim().is_empty() {
            format!("传送点 #{}", app.saved_waypoints.len() + 1)
        } else {
            app.waypoint_name_input.trim().to_string()
        };
        let wp = Waypoint::new_precise(name.clone(), raw_f64, app.coord_active_precision, "");
        app.saved_waypoints.push(wp);
        app.waypoint_name_input.clear();
        app.status = format!(
            "已保存路标: {} -> ({:.2}, {:.2}, {:.2})",
            name, raw_f64[0], raw_f64[1], raw_f64[2]
        );
    }
    if let Some(idx) = actions.coord_action_delete_waypoint
        && idx < app.saved_waypoints.len()
    {
        app.saved_waypoints.remove(idx);
    }
    if actions.coord_action_anchor
        && let Some(addr) = app.coord_active_address
    {
        let vt = if app.coord_active_precision == trainer_core::CoordPrecision::Float64x3 {
            ValueType::Float64
        } else {
            ValueType::Float32
        };
        app.anchor_address_and_add_watch(
            addr,
            format!("玩家空间坐标 ({})", app.coord_active_precision.short_tag()),
            vt,
            None,
        );
    }
    for (addr, desc, vt, freeze) in actions.action_anchor_addresses {
        app.anchor_address_and_add_watch(addr, desc, vt, freeze);
    }
    if let Some(entry_id) = actions.action_anchor_entry {
        app.anchor_entry_to_pointer_path(entry_id);
    }

    if actions.ptr_scan_start {
        app.start_pointer_session_scan();
    }
    if actions.ptr_scan_rescan {
        app.rescan_pointer_session();
    }
    if actions.ptr_scan_save {
        app.save_pointer_session();
    }
    if actions.ptr_scan_load {
        app.load_pointer_session();
    }
    if actions.ptr_scan_clear {
        app.clear_pointer_session();
    }
    if let Some(path) = actions.ptr_scan_add_watch {
        let desc = format!("稳定指针 {}", path);
        app.add_watch_entry(AddressTarget::Dynamic(path), desc, app.scan_value_type);
        app.bottom_dock_open = true;
        app.bottom_dock_tab = 0;
    }

    app.sync_hotkey_bindings();
    app.sync_runtime_daemon();
}
