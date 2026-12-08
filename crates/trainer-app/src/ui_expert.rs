use crate::theme::{
    self, COLOR_ACCENT_AMBER, COLOR_ACCENT_CYAN, COLOR_ACCENT_EMERALD, COLOR_TEXT_MUTED,
    COLOR_TEXT_PRIMARY, COLOR_TEXT_SECONDARY,
};
use crate::ui_actions::UiActions;
use crate::{EXPERT_PAGE_SIZE, TrainerApp};
use eframe::egui;
use std::sync::atomic::Ordering;
use trainer_core::codec::StorageType;
use trainer_core::engine::{EngineType, Il2CppClassLocator};
use trainer_core::process::ProcessDetails;
use trainer_core::{AddressTarget, NextScanFilter, ScanMode, ValueType};

pub(crate) fn expert_tab_scroll_id(tab: usize) -> egui::Id {
    egui::Id::new(("expert_tab_scroll", tab))
}

pub fn render_expert_mode(
    app: &mut TrainerApp,
    ui: &mut egui::Ui,
    details: &ProcessDetails,
    engine_type: EngineType,
    actions: &mut UiActions,
) {
    // 顶部固定分段标签栏：使用 egui::Sides 分离左侧 Tab 与右侧内存摘要，彻底杜绝重叠
    egui::Frame::new()
        .fill(theme::COLOR_BG_PANEL)
        .stroke(egui::Stroke::new(1.0, theme::COLOR_BORDER_SUBTLE))
        .corner_radius(egui::CornerRadius::same(5))
        .inner_margin(egui::Margin::symmetric(8, 5))
        .show(ui, |ui| {
            let show_summary = ui.available_width() >= 600.0;
            let tabs = [
                (0, "战力辅助"),
                (1, "内存扫描"),
                (2, "特征码补丁"),
                (3, "指针与模块"),
                (4, "方案工程表"),
            ];
            if show_summary {
                egui::Sides::new().show(
                    ui,
                    |ui| {
                        for (idx, name) in tabs {
                            if theme::tab_button(ui, app.expert_tab == idx, name).clicked() {
                                app.expert_tab = idx;
                            }
                        }
                    },
                    |ui| {
                        ui.add(
                            egui::Label::new(
                                egui::RichText::new(format!(
                                    "{} MiB | {} 模块",
                                    details.committed_bytes / (1024 * 1024),
                                    details.modules.len()
                                ))
                                .color(COLOR_TEXT_MUTED)
                                .size(11.5),
                            )
                            .truncate(),
                        )
                        .on_hover_text(format!(
                            "已提交内存 {} MiB，{} 个区块，{} 个已加载模块",
                            details.committed_bytes / (1024 * 1024),
                            details.committed_region_count,
                            details.modules.len()
                        ));
                    },
                );
            } else {
                ui.horizontal_wrapped(|ui| {
                    for (idx, name) in tabs {
                        if theme::tab_button(ui, app.expert_tab == idx, name).clicked() {
                            app.expert_tab = idx;
                        }
                    }
                });
            }
        });

    ui.add_space(6.0);

    // 架构原则：零双层垂直 ScrollArea 嵌套，避免鼠标滚轮劫持。
    // - Tab 0 / 2 / 4：单一外层垂直 ScrollArea，内部列表直接展开不嵌套滚动。
    // - Tab 1（内存扫描）：宽屏左右分栏（左结果表独立虚拟滚动 / 右参数面板独立滚动）；窄屏上方固定控制 + 下方唯一结果滚动。
    // - Tab 3（指针与模块）：上方固定解析区 + 下方模块清单唯一虚拟化滚动区。
    match app.expert_tab {
        0 => {
            let out = egui::ScrollArea::vertical()
                .id_salt(expert_tab_scroll_id(0))
                .auto_shrink([false, false])
                .scroll_bar_visibility(egui::scroll_area::ScrollBarVisibility::AlwaysVisible)
                .show(ui, |ui| {
                    ui.set_min_width(ui.available_width());
                    render_tab_combat_assist(app, ui, actions);
                    ui.add_space(12.0);
                });
            #[cfg(test)]
            {
                app.last_expert_scroll_metrics =
                    Some((out.state.offset, out.content_size, out.inner_rect));
            }
            let _ = out;
        }
        1 => render_tab_memory_scanner(app, ui, actions),
        2 => {
            let out = egui::ScrollArea::vertical()
                .id_salt(expert_tab_scroll_id(2))
                .auto_shrink([false, false])
                .scroll_bar_visibility(egui::scroll_area::ScrollBarVisibility::AlwaysVisible)
                .show(ui, |ui| {
                    ui.set_min_width(ui.available_width());
                    render_tab_aob_patch(app, ui, details, actions);
                    ui.add_space(12.0);
                });
            #[cfg(test)]
            {
                app.last_expert_scroll_metrics =
                    Some((out.state.offset, out.content_size, out.inner_rect));
            }
            let _ = out;
        }
        3 => render_tab_pointer_modules(app, ui, details, engine_type, actions),
        4 => {
            let out = egui::ScrollArea::vertical()
                .id_salt(expert_tab_scroll_id(4))
                .auto_shrink([false, false])
                .scroll_bar_visibility(egui::scroll_area::ScrollBarVisibility::AlwaysVisible)
                .show(ui, |ui| {
                    ui.set_min_width(ui.available_width());
                    render_tab_cheat_table(app, ui, actions);
                    ui.add_space(12.0);
                });
            #[cfg(test)]
            {
                app.last_expert_scroll_metrics =
                    Some((out.state.offset, out.content_size, out.inner_rect));
            }
            let _ = out;
        }
        _ => {}
    }
}

fn render_tab_combat_assist(app: &mut TrainerApp, ui: &mut egui::Ui, actions: &mut UiActions) {
    let is_x64 = app
        .details
        .as_ref()
        .is_some_and(|d| d.identity.architecture == trainer_core::Architecture::X64);

    // 1. SpeedHack 时间倍率控制
    theme::card_frame().show(ui, |ui| {
        theme::section_header(
            ui,
            "进程时间倍率控制 (SpeedHack)",
            Some("快捷键: F5 慢放 | F6 原速 | F7 双倍 | F8 暂停（窗口最小化亦生效；仅支持 x64 目标）"),
        );

        ui.horizontal_wrapped(|ui| {
            if !is_x64 {
                theme::status_badge(ui, "仅支持 x64", COLOR_ACCENT_AMBER);
            } else if app.speedhack_active {
                theme::status_badge(ui, "已连接", COLOR_ACCENT_EMERALD);
            } else {
                theme::status_badge(ui, "未连接", COLOR_TEXT_MUTED);
            }

            let btn_text = if app.speedhack_active {
                "断开变速拦截"
            } else {
                "注入并启动变速"
            };
            if theme::primary_button(ui, btn_text, is_x64 || app.speedhack_active)
                .on_disabled_hover_text("SpeedHack 代理 DLL 当前仅支持 x64 进程，不支持 x86 WOW64")
                .clicked()
            {
                actions.action_toggle_speedhack = true;
            }

            ui.label(
                egui::RichText::new(&app.speedhack_status)
                    .color(COLOR_TEXT_SECONDARY)
                    .size(12.0),
            );
        });

        ui.add_space(6.0);

        ui.horizontal_wrapped(|ui| {
            ui.label("倍率滑块:");
            let mut sp = app.speedhack_speed;
            if ui
                .add(
                    egui::Slider::new(&mut sp, 0.1..=10.0)
                        .logarithmic(true)
                        .text("倍速"),
                )
                .changed()
            {
                actions.action_set_speed = Some(sp);
            }
        });

        ui.add_space(4.0);

        ui.horizontal_wrapped(|ui| {
            ui.label(
                egui::RichText::new("快捷档位:")
                    .color(COLOR_TEXT_SECONDARY)
                    .size(12.0),
            );
            for (val, label) in [
                (0.2, "0.2x"),
                (0.5, "0.5x"),
                (1.0, "1.0x 原速"),
                (2.0, "2.0x"),
                (3.0, "3.0x"),
                (5.0, "5.0x"),
                (10.0, "10.0x"),
                (0.0, "暂停"),
            ] {
                if ui.button(label).clicked() {
                    actions.action_set_speed = Some(val);
                }
            }
        });
    });

    ui.add_space(8.0);

    // 2. 生命值自动回填守护 (God Mode Guardian)
    theme::card_frame().show(ui, |ui| {
        theme::section_header(
            ui,
            "生命值自动维持与受击回填 (God Mode Guardian)",
            Some("快捷键: F2 切换开关"),
        );

        ui.horizontal_wrapped(|ui| {
            let mut enabled = app.guardian_enabled;
            if ui
                .checkbox(&mut enabled, "启用生命值阈值监测与自动回填")
                .changed()
            {
                app.guardian_enabled = enabled;
                if enabled {
                    actions.action_apply_guardian_cfg = true;
                    app.guardian_status = String::from("运行中：监测血量阈值并自动回填");
                } else {
                    app.guardian_status = String::from("已停用生命值自动维持");
                }
            }
            if app.guardian_enabled {
                theme::status_badge(ui, "运行中", COLOR_ACCENT_EMERALD);
            } else {
                theme::status_badge(ui, "待命", COLOR_TEXT_MUTED);
            }
        });

        ui.label(
            egui::RichText::new(&app.guardian_status)
                .color(COLOR_TEXT_SECONDARY)
                .size(12.0),
        );

        ui.add_space(6.0);

        let field_width = (ui.available_width() - 165.0).clamp(120.0, 380.0);
        egui::Grid::new("expert_guardian_grid")
            .num_columns(2)
            .spacing([10.0, 6.0])
            .show(ui, |ui| {
                ui.label("触发回填阈值:");
                let mut pct = (app.guardian_config.trigger_threshold_percent * 100.0) as u32;
                if ui
                    .add(egui::Slider::new(&mut pct, 5..=95).suffix("%"))
                    .changed()
                {
                    app.guardian_config.trigger_threshold_percent = pct as f32 / 100.0;
                }
                ui.end_row();

                ui.label("恢复基准值 / 类型:");
                ui.horizontal_wrapped(|ui| {
                    ui.add(
                        egui::TextEdit::singleline(&mut app.guardian_config.fallback_health_value)
                            .desired_width(84.0),
                    );
                    for vt in [
                        ValueType::Float32,
                        ValueType::Int32,
                        ValueType::Float64,
                        ValueType::Int64,
                    ] {
                        if ui
                            .selectable_label(
                                app.guardian_config.health_type == vt,
                                format!("{vt:?}"),
                            )
                            .clicked()
                        {
                            app.guardian_config.health_type = vt;
                        }
                    }
                });
                ui.end_row();

                ui.label("当前生命目标:");
                ui.add(
                    egui::TextEdit::singleline(&mut app.guardian_cur_target_text)
                        .desired_width(field_width)
                        .hint_text("0x地址 或 模块+RVA -> +偏移"),
                );
                ui.end_row();

                ui.label("最大生命目标 (可选):");
                ui.add(
                    egui::TextEdit::singleline(&mut app.guardian_max_target_text)
                        .desired_width(field_width)
                        .hint_text("留空则使用恢复基准值"),
                );
                ui.end_row();
            });

        ui.add_space(6.0);
        ui.horizontal_wrapped(|ui| {
            if theme::primary_button(ui, "应用守护配置", true).clicked() {
                actions.action_apply_guardian_cfg = true;
            }
        });
    });

    ui.add_space(8.0);

    // 3. 单体目标追踪与生命清零 (Target Sentinel)
    theme::card_frame().show(ui, |ui| {
        theme::section_header(
            ui,
            "单体目标追踪与生命清零 (Target Sentinel)",
            Some("快捷键: NumPad 3 清零当前目标生命值"),
        );

        ui.horizontal_wrapped(|ui| {
            ui.checkbox(&mut app.sentinel_polling_enabled, "持续后台探测目标");
            ui.checkbox(&mut app.auto_kill_target, "发现非自身目标即自动清零");
        });

        ui.label(
            egui::RichText::new(&app.sentinel_status)
                .color(COLOR_TEXT_SECONDARY)
                .size(12.0),
        );

        if let Some(target) = &app.target_snapshot {
            ui.add_space(4.0);
            theme::sub_panel_frame().show(ui, |ui| {
                ui.horizontal_wrapped(|ui| {
                    theme::status_badge(ui, "已锁定实体", COLOR_ACCENT_CYAN);
                    ui.monospace(format!("0x{:016X}", target.entity_address));
                    ui.label("|");
                    ui.label(format!("当前生命值: {}", target.current_health));
                    if let Some(max_hp) = &target.max_health {
                        ui.label("|");
                        ui.label(format!("生命上限: {max_hp}"));
                    }
                });
            });
        }

        ui.add_space(6.0);

        let field_width = (ui.available_width() - 165.0).clamp(120.0, 380.0);
        egui::Grid::new("expert_sentinel_grid")
            .num_columns(2)
            .spacing([10.0, 6.0])
            .show(ui, |ui| {
                ui.label("目标指针路径:");
                ui.add(
                    egui::TextEdit::singleline(&mut app.sentinel_ptr_text)
                        .desired_width(field_width)
                        .hint_text("Game.exe+0x1000 -> +0x28"),
                );
                ui.end_row();

                ui.label("HP / Max 偏移:");
                ui.horizontal_wrapped(|ui| {
                    ui.label("HP:");
                    ui.add(
                        egui::TextEdit::singleline(&mut app.sentinel_health_off_text)
                            .desired_width(72.0),
                    );
                    ui.label("Max:");
                    ui.add(
                        egui::TextEdit::singleline(&mut app.sentinel_max_health_off_text)
                            .desired_width(72.0),
                    );
                    ui.label("写入值:");
                    ui.add(
                        egui::TextEdit::singleline(&mut app.sentinel_config.kill_value_str)
                            .desired_width(64.0),
                    );
                });
                ui.end_row();

                ui.label("玩家防自杀指针 (可选):");
                ui.add(
                    egui::TextEdit::singleline(&mut app.sentinel_player_ptr_text)
                        .desired_width(field_width)
                        .hint_text("Game.exe+0x2000 -> +0x0"),
                );
                ui.end_row();
            });

        ui.add_space(6.0);
        ui.horizontal_wrapped(|ui| {
            if ui.button("手动探测目标").clicked() {
                actions.action_probe_sentinel = true;
            }
            if theme::primary_button(ui, "应用目标配置", true).clicked() {
                actions.action_apply_sentinel_cfg = true;
            }
            if theme::danger_button(ui, "清零当前目标生命值 (NumPad 3)").clicked() {
                actions.action_apply_sentinel_cfg = true;
                actions.action_kill_target = true;
            }
        });
    });

    if !app.cave_hooks.is_empty() {
        ui.add_space(8.0);
        theme::card_frame().show(ui, |ui| {
            theme::section_header(
                ui,
                &format!("代码洞指令挂钩 ({} 项)", app.cave_hooks.len()),
                Some("点击切换挂钩生效/还原状态"),
            );
            for (idx, item) in app.cave_hooks.iter().enumerate() {
                ui.horizontal_wrapped(|ui| {
                    if item.hook.is_applied {
                        theme::status_badge(ui, "已生效", COLOR_ACCENT_EMERALD);
                    } else {
                        theme::status_badge(ui, "已还原", COLOR_TEXT_MUTED);
                    }
                    if ui
                        .button(format!("挂钩 #{} - {}", item.id, item.description))
                        .clicked()
                    {
                        actions.action_toggle_hook = Some(idx);
                    }
                });
            }
        });
    }

    ui.add_space(8.0);

    // 5. 邻近内存字段探测器
    theme::card_frame().show(ui, |ui| {
        theme::section_header(
            ui,
            "邻近内存字段探测器 (Entity Companion Scanner)",
            Some("以已知监视项为锚点，扫描 [-0x200 ~ +0x400] 邻近连续内存字段"),
        );

        if app.watch_entries.is_empty() {
            ui.label(
                egui::RichText::new(
                    "当前暂无监视项。请先在“内存扫描”或向导中锁定任意数值，或在底部监视列表中点击“伴随”。",
                )
                .color(COLOR_TEXT_MUTED)
                .size(12.0),
            );
        } else {
            ui.horizontal_wrapped(|ui| {
                ui.label(
                    egui::RichText::new("选择探测锚点:")
                        .color(COLOR_TEXT_SECONDARY)
                        .size(12.0),
                );
                for entry in &app.watch_entries {
                    if ui.button(format!("探测周边: {}", entry.description)).clicked() {
                        actions.trigger_companion_scan =
                            Some((entry.target.clone(), entry.description.clone()));
                    }
                }
            });
        }
    });
}

/// Tab 1（内存扫描）：采用 CE 风格左右分屏（宽屏）或上下单层布局（窄屏），杜绝嵌套垂直滚动
fn render_tab_memory_scanner(app: &mut TrainerApp, ui: &mut egui::Ui, actions: &mut UiActions) {
    let avail_w = ui.available_width();
    let avail_h = ui.available_height();

    if avail_w >= 720.0 {
        // 宽屏模式：左侧扫描结果表 (45%) + 右侧扫描控制台与编解码器 (55%)，两列独立单层滚动
        let gap = 8.0;
        let left_w = ((avail_w - gap) * 0.46).max(300.0);
        let right_w = (avail_w - gap - left_w).max(320.0);

        ui.horizontal_top(|ui| {
            ui.allocate_ui_with_layout(
                egui::vec2(left_w, avail_h),
                egui::Layout::top_down(egui::Align::Min),
                |ui| {
                    render_scanner_results_pane(app, ui, actions);
                },
            );
            ui.add_space(gap);
            ui.allocate_ui_with_layout(
                egui::vec2(right_w, avail_h),
                egui::Layout::top_down(egui::Align::Min),
                |ui| {
                    egui::ScrollArea::vertical()
                        .id_salt("expert_scanner_controls_scroll")
                        .auto_shrink([false, false])
                        .scroll_bar_visibility(
                            egui::scroll_area::ScrollBarVisibility::AlwaysVisible,
                        )
                        .show(ui, |ui| {
                            ui.set_min_width(ui.available_width());
                            render_scanner_controls_card(app, ui, actions);
                            ui.add_space(8.0);
                            render_codec_card(app, ui, actions);
                            ui.add_space(8.0);
                        });
                },
            );
        });
    } else {
        // 窄屏模式：单一外层垂直滚动，结果列表直接平铺（本页最多 EXPERT_PAGE_SIZE=100 条），零嵌套滚动
        egui::ScrollArea::vertical()
            .id_salt(expert_tab_scroll_id(1))
            .auto_shrink([false, false])
            .scroll_bar_visibility(egui::scroll_area::ScrollBarVisibility::AlwaysVisible)
            .show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                render_scanner_controls_card(app, ui, actions);
                ui.add_space(8.0);
                render_scanner_results_inline(app, ui, actions);
                ui.add_space(8.0);
                render_codec_card(app, ui, actions);
                ui.add_space(12.0);
            });
    }
}

fn render_scanner_controls_card(app: &mut TrainerApp, ui: &mut egui::Ui, actions: &mut UiActions) {
    theme::card_frame().show(ui, |ui| {
        theme::section_header(
            ui,
            "内存扫描控制台 (NativeBackend)",
            Some("精确初筛 / 未知初值快照 / 增量过滤 / ValueCodec 预编码"),
        );

        let is_busy = app.expert_scan_busy.load(Ordering::Acquire);

        // 第一行：目标值 + 核心操作按钮（最高频交互置顶）
        ui.horizontal_wrapped(|ui| {
            let needs_val =
                app.expert_scan_mode == ScanMode::Exact || app.scan_filter.requires_value_input();
            ui.label(if app.scan_filter == NextScanFilter::Between {
                "区间:"
            } else {
                "数值:"
            });
            ui.add_enabled(
                needs_val,
                egui::TextEdit::singleline(&mut app.scan_value_input)
                    .desired_width(96.0)
                    .hint_text(if app.scan_filter == NextScanFilter::Between {
                        "最小值"
                    } else {
                        "输入数值..."
                    }),
            );
            if app.scan_filter == NextScanFilter::Between {
                ui.label("..");
                ui.add_enabled(
                    needs_val,
                    egui::TextEdit::singleline(&mut app.scan_value2_input)
                        .desired_width(96.0)
                        .hint_text("最大值"),
                );
            }
            if theme::primary_button(ui, "首次扫描", !is_busy).clicked() {
                actions.action_expert_first_scan = true;
            }
            if ui
                .add_enabled(
                    !is_busy && app.expert_total_results > 0,
                    egui::Button::new("再次筛选"),
                )
                .clicked()
            {
                actions.action_expert_next_scan = true;
            }
            if ui
                .add_enabled(
                    !is_busy && app.expert_backend.can_undo(),
                    egui::Button::new("撤销"),
                )
                .on_hover_text("回退上一次筛选（支持退回未知初值快照）")
                .clicked()
            {
                actions.action_expert_undo_scan = true;
            }
            if is_busy && theme::danger_button(ui, "取消").clicked() {
                actions.action_expert_cancel_scan = true;
            }
            if ui.button("重置").clicked() {
                actions.action_expert_reset_scan = true;
            }
            if is_busy {
                let prog = app.expert_backend.last_progress();
                let pct = prog
                    .scanned_addresses
                    .saturating_mul(100)
                    .checked_div(prog.total_addresses)
                    .unwrap_or(0)
                    .min(100);
                theme::status_badge(
                    ui,
                    &format!(
                        "扫描中 {pct}% ({} MiB)",
                        prog.scanned_addresses / (1024 * 1024)
                    ),
                    COLOR_ACCENT_AMBER,
                );
            }
        });

        ui.add_space(6.0);

        ui.horizontal_wrapped(|ui| {
            ui.label("类型:");
            for vt in ValueType::ALL {
                if ui
                    .selectable_label(app.scan_value_type == vt, vt.short_name())
                    .on_hover_text(vt.display_label())
                    .clicked()
                {
                    app.scan_value_type = vt;
                }
            }
        });

        ui.add_space(4.0);

        ui.horizontal_wrapped(|ui| {
            ui.label("初扫:");
            ui.selectable_value(&mut app.expert_scan_mode, ScanMode::Exact, "精确初筛");
            ui.selectable_value(
                &mut app.expert_scan_mode,
                ScanMode::UnknownInitial,
                "未知初值快照",
            );
        });

        ui.add_space(4.0);

        ui.horizontal_wrapped(|ui| {
            ui.label("次扫:");
            for (sf, label) in [
                (NextScanFilter::Exact, "精确"),
                (NextScanFilter::Decreased, "减少"),
                (NextScanFilter::Increased, "增加"),
                (NextScanFilter::Unchanged, "未变"),
                (NextScanFilter::Changed, "变动"),
                (NextScanFilter::UnchangedFromFirst, "回初值"),
                (NextScanFilter::ChangedFromFirst, "异于初值"),
                (NextScanFilter::Between, "区间"),
                (NextScanFilter::DecreasedBy, "减少Δ"),
                (NextScanFilter::IncreasedBy, "增加Δ"),
            ] {
                if ui
                    .selectable_label(app.scan_filter == sf, label)
                    .on_hover_text(sf.label())
                    .clicked()
                {
                    app.scan_filter = sf;
                }
            }
        });

        ui.add_space(4.0);

        ui.horizontal_wrapped(|ui| {
            ui.checkbox(&mut app.expert_mapped_memory, "包含映射内存");
            ui.checkbox(&mut app.expert_apply_codec, "应用编解码规则");
        });

        ui.add_space(4.0);
        ui.label(
            egui::RichText::new(&app.scan_summary_text)
                .color(COLOR_TEXT_SECONDARY)
                .size(12.0),
        );
    });
}

fn render_scanner_results_pane(app: &mut TrainerApp, ui: &mut egui::Ui, actions: &mut UiActions) {
    theme::card_frame().show(ui, |ui| {
        let total_pages = app.expert_total_results.div_ceil(EXPERT_PAGE_SIZE).max(1);
        egui::Sides::new().show(
            ui,
            |ui| {
                ui.strong(
                    egui::RichText::new(format!("扫描结果 ({})", app.expert_total_results))
                        .color(COLOR_TEXT_PRIMARY)
                        .size(13.5),
                );
            },
            |ui| {
                if app.expert_total_results > 0 {
                    if ui
                        .add_enabled(
                            app.expert_scan_page + 1 < total_pages,
                            egui::Button::new("下一页"),
                        )
                        .clicked()
                    {
                        actions.action_expert_page_delta = 1;
                    }
                    ui.label(
                        egui::RichText::new(format!(
                            "{}/{}",
                            app.expert_scan_page + 1,
                            total_pages
                        ))
                        .color(COLOR_TEXT_MUTED)
                        .size(11.5),
                    );
                    if ui
                        .add_enabled(app.expert_scan_page > 0, egui::Button::new("上一页"))
                        .clicked()
                    {
                        actions.action_expert_page_delta = -1;
                    }
                }
            },
        );
        ui.separator();

        if app.scan_results.is_empty() {
            ui.add_space(12.0);
            ui.label(
                egui::RichText::new("暂无扫描结果。请在右侧配置条件并点击“首次扫描”。")
                    .color(COLOR_TEXT_MUTED)
                    .size(12.0),
            );
            // 占用剩余高度保持左右面板齐平
            ui.allocate_space(ui.available_size());
            return;
        }

        // 表头
        ui.horizontal(|ui| {
            ui.add_sized(
                [142.0, 18.0],
                egui::Label::new(
                    egui::RichText::new("地址")
                        .color(COLOR_TEXT_MUTED)
                        .size(11.5)
                        .strong(),
                ),
            );
            ui.add_sized(
                [76.0, 18.0],
                egui::Label::new(
                    egui::RichText::new("当前值")
                        .color(COLOR_TEXT_MUTED)
                        .size(11.5)
                        .strong(),
                ),
            );
            ui.label(
                egui::RichText::new("操作")
                    .color(COLOR_TEXT_MUTED)
                    .size(11.5)
                    .strong(),
            );
        });
        ui.separator();

        let row_height = ui.spacing().interact_size.y + 4.0;
        let count = app.scan_results.len();
        egui::ScrollArea::vertical()
            .id_salt("expert_scan_results_virtual")
            .auto_shrink([false, false])
            .scroll_bar_visibility(egui::scroll_area::ScrollBarVisibility::AlwaysVisible)
            .show_rows(ui, row_height, count, |ui, range| {
                for res in &app.scan_results[range] {
                    ui.horizontal(|ui| {
                        ui.add_sized(
                            [142.0, row_height - 2.0],
                            egui::Label::new(
                                egui::RichText::new(format!("0x{:016X}", res.address))
                                    .monospace()
                                    .color(COLOR_ACCENT_CYAN),
                            )
                            .truncate(),
                        );
                        ui.add_sized(
                            [76.0, row_height - 2.0],
                            egui::Label::new(
                                egui::RichText::new(res.value.as_deref().unwrap_or("?"))
                                    .monospace()
                                    .color(COLOR_TEXT_PRIMARY),
                            )
                            .truncate(),
                        );
                        if ui.button("监视").clicked() {
                            actions.add_watch_from_expert_scan = Some((
                                res.address,
                                format!("扫描 @ 0x{:X}", res.address),
                                app.scan_value_type,
                            ));
                        }
                        if ui
                            .button("伴随")
                            .on_hover_text("扫描此地址周边字段")
                            .clicked()
                        {
                            actions.trigger_companion_scan = Some((
                                AddressTarget::Absolute(res.address),
                                format!("扫描 @ 0x{:X}", res.address),
                            ));
                        }
                    });
                }
            });
    });
}

fn render_scanner_results_inline(app: &mut TrainerApp, ui: &mut egui::Ui, actions: &mut UiActions) {
    if app.expert_total_results == 0 {
        return;
    }
    theme::card_frame().show(ui, |ui| {
        let total_pages = app.expert_total_results.div_ceil(EXPERT_PAGE_SIZE).max(1);
        ui.horizontal_wrapped(|ui| {
            ui.strong(format!(
                "扫描结果: 共 {} 项 (第 {}/{} 页)",
                app.expert_total_results,
                app.expert_scan_page + 1,
                total_pages
            ));
            if ui
                .add_enabled(app.expert_scan_page > 0, egui::Button::new("上一页"))
                .clicked()
            {
                actions.action_expert_page_delta = -1;
            }
            if ui
                .add_enabled(
                    app.expert_scan_page + 1 < total_pages,
                    egui::Button::new("下一页"),
                )
                .clicked()
            {
                actions.action_expert_page_delta = 1;
            }
        });
        ui.separator();

        for res in &app.scan_results {
            theme::item_row_frame().show(ui, |ui| {
                ui.horizontal_wrapped(|ui| {
                    ui.monospace(
                        egui::RichText::new(format!("0x{:016X}", res.address))
                            .color(COLOR_ACCENT_CYAN),
                    );
                    ui.label("|");
                    ui.monospace(res.value.as_deref().unwrap_or("?"));
                    if ui.button("加入监视").clicked() {
                        actions.add_watch_from_expert_scan = Some((
                            res.address,
                            format!("扫描 @ 0x{:X}", res.address),
                            app.scan_value_type,
                        ));
                    }
                    if ui.button("伴随探测").clicked() {
                        actions.trigger_companion_scan = Some((
                            AddressTarget::Absolute(res.address),
                            format!("扫描 @ 0x{:X}", res.address),
                        ));
                    }
                });
            });
            ui.add_space(3.0);
        }
    });
}

fn render_codec_card(app: &mut TrainerApp, ui: &mut egui::Ui, actions: &mut UiActions) {
    theme::card_frame().show(ui, |ui| {
        egui::CollapsingHeader::new(
            egui::RichText::new("自定义数值编解码器 (ValueCodec / XOR / 线性变换)")
                .color(COLOR_TEXT_PRIMARY)
                .strong(),
        )
        .default_open(true)
        .show(ui, |ui| {
            ui.add_space(4.0);
            egui::Grid::new("expert_codec_grid")
                .num_columns(2)
                .spacing([10.0, 6.0])
                .show(ui, |ui| {
                    ui.label("底层存储类型:");
                    egui::ComboBox::from_id_salt("storage_selector")
                        .selected_text(format!("{:?}", app.codec_storage))
                        .show_ui(ui, |ui| {
                            for st in [
                                StorageType::I8,
                                StorageType::U8,
                                StorageType::I16,
                                StorageType::U16,
                                StorageType::I32,
                                StorageType::U32,
                                StorageType::I64,
                                StorageType::U64,
                                StorageType::F32,
                                StorageType::F64,
                            ] {
                                if ui
                                    .selectable_label(app.codec_storage == st, format!("{st:?}"))
                                    .clicked()
                                {
                                    app.codec_storage = st;
                                    actions.codec_changed = true;
                                }
                            }
                        });
                    ui.end_row();

                    ui.label("编码规则:");
                    ui.horizontal_wrapped(|ui| {
                        for (idx, name) in [
                            (0, "原生 (Identity)"),
                            (1, "32位 XOR"),
                            (3, "64位 XOR"),
                            (2, "线性变换 y=ax+b"),
                        ] {
                            if ui
                                .selectable_label(app.codec_rule_type == idx, name)
                                .clicked()
                            {
                                app.codec_rule_type = idx;
                                actions.codec_changed = true;
                            }
                        }
                    });
                    ui.end_row();

                    if app.codec_rule_type == 1 || app.codec_rule_type == 3 {
                        ui.label(if app.codec_rule_type == 3 {
                            "XOR 64位掩码:"
                        } else {
                            "XOR 32位掩码:"
                        });
                        if ui
                            .add(
                                egui::TextEdit::singleline(&mut app.codec_xor_mask_text)
                                    .desired_width(160.0)
                                    .hint_text(if app.codec_rule_type == 3 {
                                        "如 0x5A5AA5A5C3C33C3C"
                                    } else {
                                        "如 0x5A5AA5A5"
                                    }),
                            )
                            .changed()
                        {
                            actions.codec_changed = true;
                        }
                        ui.end_row();
                    } else if app.codec_rule_type == 2 {
                        ui.label("线性参数 (a / b):");
                        ui.horizontal_wrapped(|ui| {
                            ui.label("a:");
                            if ui
                                .add(
                                    egui::TextEdit::singleline(&mut app.codec_linear_scale_text)
                                        .desired_width(72.0),
                                )
                                .changed()
                            {
                                actions.codec_changed = true;
                            }
                            ui.label("b:");
                            if ui
                                .add(
                                    egui::TextEdit::singleline(&mut app.codec_linear_offset_text)
                                        .desired_width(72.0),
                                )
                                .changed()
                            {
                                actions.codec_changed = true;
                            }
                        });
                        ui.end_row();
                    }

                    ui.label("测试展示值:");
                    if ui
                        .add(
                            egui::TextEdit::singleline(&mut app.codec_display_input)
                                .desired_width(140.0),
                        )
                        .changed()
                    {
                        actions.codec_changed = true;
                    }
                    ui.end_row();

                    ui.label("内存编码预览:");
                    ui.monospace(
                        egui::RichText::new(&app.codec_encoded_result_text)
                            .color(COLOR_ACCENT_EMERALD)
                            .strong(),
                    );
                    ui.end_row();
                });
        });
    });
}

fn render_tab_aob_patch(
    app: &mut TrainerApp,
    ui: &mut egui::Ui,
    details: &ProcessDetails,
    actions: &mut UiActions,
) {
    let is_x64 = details.identity.architecture == trainer_core::Architecture::X64;

    theme::card_frame().show(ui, |ui| {
        theme::section_header(
            ui,
            "特征码扫描与代码补丁 (AOB Pattern Scanner & Patch)",
            Some("支持 ?? 通配符与任意模块选择；NOP 补丁与指令边界解码仅支持 x64 目标"),
        );

        if !is_x64 {
            ui.horizontal_wrapped(|ui| {
                theme::status_badge(ui, "x86 只读模式", COLOR_ACCENT_AMBER);
                ui.label(
                    egui::RichText::new(
                        "当前为 32 位进程：可执行只读 AOB 特征码扫描，但 NOP 补丁与指令解码仅支持 x64 目标。",
                    )
                    .color(COLOR_TEXT_MUTED)
                    .size(11.5),
                );
            });
            ui.add_space(4.0);
        }

        let busy = app.bg_task_busy.load(Ordering::Acquire);
        ui.horizontal_wrapped(|ui| {
            ui.label("扫描模块:");
            egui::ComboBox::from_id_salt("aob_module_selector")
                .width(220.0)
                .selected_text(&app.selected_module_name)
                .show_ui(ui, |ui| {
                    for m in &details.modules {
                        if ui
                            .selectable_label(app.selected_module_name == m.name, &m.name)
                            .clicked()
                        {
                            actions.new_selected_module = Some(m.name.clone());
                        }
                    }
                });
            if busy {
                theme::status_badge(ui, &app.bg_task_label, COLOR_ACCENT_AMBER);
            }
        });
        ui.add_space(4.0);

        let input_w = (ui.available_width() - 190.0).clamp(140.0, 480.0);
        ui.horizontal_wrapped(|ui| {
            ui.label("AOB 特征码:");
            ui.add(
                egui::TextEdit::singleline(&mut app.aob_pattern_input)
                    .desired_width(input_w)
                    .hint_text("如 48 8B 05 ?? ?? ?? ??"),
            );
            if theme::primary_button(ui, "扫描目标模块", !busy).clicked() {
                actions.action_aob_scan = true;
            }
        });

        ui.add_space(4.0);
        ui.label(
            egui::RichText::new(&app.aob_status)
                .color(COLOR_TEXT_SECONDARY)
                .size(12.0),
        );

        if !app.aob_matches.is_empty() {
            ui.separator();
            ui.strong(format!("命中地址 ({} 个):", app.aob_matches.len()));
            ui.add_space(4.0);
            // 直接在外层单一 ScrollArea 中展开，零嵌套滚动
            for addr in app.aob_matches.iter().take(200) {
                theme::item_row_frame().show(ui, |ui| {
                    ui.horizontal_wrapped(|ui| {
                        ui.monospace(
                            egui::RichText::new(format!("0x{:016X}", addr))
                                .color(COLOR_ACCENT_CYAN),
                        );
                        if ui
                            .add_enabled(is_x64, egui::Button::new("应用 NOP 补丁 (自动识别指令长度)"))
                            .on_disabled_hover_text("指令边界解码与 NOP 补丁仅支持 x64 进程")
                            .clicked()
                        {
                            actions.action_patch_nop = Some(*addr);
                        }
                    });
                });
                ui.add_space(3.0);
            }
            if app.aob_matches.len() > 200 {
                ui.label(
                    egui::RichText::new(format!(
                        "仅展示前 200 条命中（共 {} 条），请补充更多特征字节缩小范围。",
                        app.aob_matches.len()
                    ))
                    .color(COLOR_TEXT_MUTED)
                    .size(11.5),
                );
            }
        }
    });

    ui.add_space(8.0);

    theme::card_frame().show(ui, |ui| {
        theme::section_header(
            ui,
            &format!("已部署的代码补丁 ({} 项)", app.aob_patches.len()),
            Some("支持随时还原原始指令字节或重新应用"),
        );

        if app.aob_patches.is_empty() {
            ui.label(
                egui::RichText::new("尚未部署任何代码补丁。请先扫描特征码并对命中地址应用补丁。")
                    .color(COLOR_TEXT_MUTED)
                    .size(12.0),
            );
        } else {
            for (idx, patch) in app.aob_patches.iter().enumerate() {
                theme::item_row_frame().show(ui, |ui| {
                    ui.horizontal_wrapped(|ui| {
                        ui.label(format!("#{}", idx + 1));
                        ui.monospace(format!("0x{:016X}", patch.address));
                        ui.label(format!("({} 字节)", patch.patched_bytes.len()));
                        if patch.is_applied {
                            theme::status_badge(ui, "已生效", COLOR_ACCENT_EMERALD);
                            if ui.button("还原原始指令").clicked() {
                                actions.action_revert_patch = Some(idx);
                            }
                        } else {
                            theme::status_badge(ui, "已还原", COLOR_TEXT_MUTED);
                            if ui.button("重新应用补丁").clicked() {
                                actions.action_reapply_patch = Some(idx);
                            }
                        }
                    });
                });
                ui.add_space(3.0);
            }
        }
    });
}

/// Tab 3（指针与模块）：子标签切分“多级指针扫描与解析”与“已加载模块清单”，每页保持单一主滚动区
fn render_tab_pointer_modules(
    app: &mut TrainerApp,
    ui: &mut egui::Ui,
    details: &ProcessDetails,
    engine_type: EngineType,
    actions: &mut UiActions,
) {
    ui.horizontal_wrapped(|ui| {
        if theme::tab_button(ui, app.expert_ptr_subtab == 0, "多级指针扫描与解析").clicked()
        {
            app.expert_ptr_subtab = 0;
        }
        if theme::tab_button(
            ui,
            app.expert_ptr_subtab == 1,
            &format!("已加载模块清单 ({})", details.modules.len()),
        )
        .clicked()
        {
            app.expert_ptr_subtab = 1;
        }
        if let Some(session) = &app.ptr_scan_session {
            ui.separator();
            theme::status_badge(
                ui,
                &format!(
                    "指针会话: 第 {} 轮 | 剩余 {} 条",
                    session.scan_rounds,
                    session.paths.len()
                ),
                COLOR_ACCENT_CYAN,
            );
        }
    });
    ui.add_space(6.0);

    if app.expert_ptr_subtab == 0 {
        egui::ScrollArea::vertical()
            .id_salt(("expert_tab_scroll", 3, 0))
            .auto_shrink([false, false])
            .scroll_bar_visibility(egui::scroll_area::ScrollBarVisibility::AlwaysVisible)
            .show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                render_two_session_pointer_scanner_card(app, ui, actions);
                ui.add_space(8.0);
                render_manual_pointer_resolver_card(app, ui, details, engine_type, actions);
                ui.add_space(12.0);
            });
    } else {
        render_loaded_modules_card(app, ui, details);
    }
}

fn render_two_session_pointer_scanner_card(
    app: &mut TrainerApp,
    ui: &mut egui::Ui,
    actions: &mut UiActions,
) {
    theme::card_frame().show(ui, |ui| {
        theme::section_header(
            ui,
            "双会话多级指针扫描 (Pointer Scanner / .utp 跨重启过滤)",
            Some("流程：1) 首次扫描并保存 .utp -> 2) 重启游戏重新搜索目标地址 -> 3) 交叉过滤留下稳定根指针 -> 加入监视并导出 .utt"),
        );

        let busy = app.bg_task_busy.load(Ordering::Acquire);
        let has_paths = app
            .ptr_scan_session
            .as_ref()
            .is_some_and(|s| !s.paths.is_empty());

        let field_width = (ui.available_width() - 165.0).clamp(120.0, 360.0);
        egui::Grid::new("expert_two_session_ptr_grid")
            .num_columns(2)
            .spacing([10.0, 6.0])
            .show(ui, |ui| {
                ui.label("目标动态地址:");
                ui.horizontal_wrapped(|ui| {
                    ui.add(
                        egui::TextEdit::singleline(&mut app.ptr_scan_target_input)
                            .desired_width(170.0)
                            .hint_text("如 0x1A2B3C40"),
                    );
                    for entry in app.watch_entries.iter().take(5) {
                        if let AddressTarget::Absolute(addr) = entry.target
                            && ui
                                .button(format!("填入: {}", entry.description))
                                .on_hover_text(format!("0x{addr:X}"))
                                .clicked()
                        {
                            app.ptr_scan_target_input = format!("0x{addr:X}");
                        }
                    }
                });
                ui.end_row();

                ui.label("扫描参数:");
                ui.horizontal_wrapped(|ui| {
                    ui.label("深度:");
                    for d in 1..=5 {
                        ui.selectable_value(&mut app.ptr_scan_max_depth, d, format!("{d}"));
                    }
                    ui.separator();
                    ui.label("最大偏移:");
                    for (val, lbl) in [(0x400u32, "0x400"), (0x1000, "0x1000"), (0x2000, "0x2000")] {
                        ui.selectable_value(&mut app.ptr_scan_max_offset, val, lbl);
                    }
                    ui.separator();
                    ui.label("上限:");
                    for (val, lbl) in [(1000usize, "1000"), (5000, "5000"), (20_000, "20000")] {
                        ui.selectable_value(&mut app.ptr_scan_max_results, val, lbl);
                    }
                });
                ui.end_row();

                ui.label("会话文件 (.utp):");
                ui.horizontal_wrapped(|ui| {
                    ui.add(
                        egui::TextEdit::singleline(&mut app.ptr_scan_file_input)
                            .desired_width((field_width - 130.0).max(120.0))
                            .hint_text("./tables/pointer_session.utp"),
                    );
                    if ui.add_enabled(!busy, egui::Button::new("浏览载入...")).clicked() {
                        actions.browse_open_utp = true;
                    }
                    if ui
                        .add_enabled(!busy && has_paths, egui::Button::new("另存为..."))
                        .clicked()
                    {
                        actions.browse_save_utp = true;
                    }
                });
                ui.end_row();
            });

        ui.add_space(6.0);
        ui.horizontal_wrapped(|ui| {
            if theme::primary_button(ui, "1. 首次指针扫描", !busy).clicked() {
                actions.ptr_scan_start = true;
            }
            if theme::primary_button(ui, "2. 重启后交叉过滤 (Rescan)", !busy && has_paths)
                .on_disabled_hover_text("请先完成首次指针扫描或载入已有 .utp 会话文件")
                .clicked()
            {
                actions.ptr_scan_rescan = true;
            }
            if ui
                .add_enabled(!busy && has_paths, egui::Button::new("保存 .utp"))
                .clicked()
            {
                actions.ptr_scan_save = true;
            }
            if ui.add_enabled(!busy, egui::Button::new("载入 .utp")).clicked() {
                actions.ptr_scan_load = true;
            }
            if ui
                .add_enabled(!busy && app.ptr_scan_session.is_some(), egui::Button::new("清空会话"))
                .clicked()
            {
                actions.ptr_scan_clear = true;
            }
            if busy {
                theme::status_badge(ui, &app.bg_task_label, COLOR_ACCENT_AMBER);
                if theme::danger_button(ui, "取消").clicked() {
                    actions.action_cancel_bg_task = true;
                }
            }
        });

        ui.add_space(4.0);
        ui.label(
            egui::RichText::new(&app.ptr_scan_status)
                .color(COLOR_TEXT_SECONDARY)
                .size(12.0),
        );

        if let Some(session) = &app.ptr_scan_session
            && !session.paths.is_empty()
        {
            ui.separator();
            ui.horizontal_wrapped(|ui| {
                ui.strong(format!(
                    "当前存活候选路径 ({} 条，第 {} 轮，按深度与偏移和升序):",
                    session.paths.len(),
                    session.scan_rounds
                ));
                if session.scan_rounds >= 2 {
                    theme::status_badge(ui, "已跨会话复核", COLOR_ACCENT_EMERALD);
                } else {
                    theme::status_badge(ui, "单会话初筛，建议重启后再过滤", COLOR_ACCENT_AMBER);
                }
            });
            ui.add_space(4.0);

            for path in session.paths.iter().take(100) {
                theme::item_row_frame().show(ui, |ui| {
                    ui.horizontal_wrapped(|ui| {
                        theme::status_badge(
                            ui,
                            &format!("深度 {}", path.offsets.len()),
                            COLOR_ACCENT_CYAN,
                        );
                        ui.monospace(
                            egui::RichText::new(path.to_string()).color(COLOR_TEXT_PRIMARY),
                        );
                        if ui
                            .button("加入动态监视 (可用于 .utt)")
                            .clicked()
                        {
                            actions.ptr_scan_add_watch = Some(path.clone());
                        }
                    });
                });
                ui.add_space(3.0);
            }
            if session.paths.len() > 100 {
                ui.label(
                    egui::RichText::new(format!(
                        "仅展示前 100 条（共 {} 条），请重启游戏定位新地址后点击“2. 重启后交叉过滤”继续收敛。",
                        session.paths.len()
                    ))
                    .color(COLOR_TEXT_MUTED)
                    .size(11.5),
                );
            }
        }
    });
}

fn render_manual_pointer_resolver_card(
    app: &mut TrainerApp,
    ui: &mut egui::Ui,
    details: &ProcessDetails,
    engine_type: EngineType,
    actions: &mut UiActions,
) {
    // 1. 模块静态偏移 & 多级指针链解析区（紧凑合并，并支持一键加入监视列表）
    theme::card_frame().show(ui, |ui| {
        theme::section_header(
            ui,
            "手动模块基址与多级指针链解析 (PointerPath)",
            Some("手动输入模块+RVA+多级偏移进行验证，并直接加入底部监视列表"),
        );

        if engine_type == EngineType::UnityIl2Cpp {
            ui.horizontal_wrapped(|ui| {
                theme::status_badge(ui, "检测到 IL2CPP", COLOR_ACCENT_CYAN);
                if ui.button("应用 IL2CPP 单例指针模板 (0xB8)").clicked() {
                    app.selected_module_name = String::from("GameAssembly.dll");
                    let is_64 = details.pointer_width == trainer_core::TargetPointerWidth::Bits64;
                    let static_offset = if is_64 {
                        Il2CppClassLocator::STATIC_FIELDS_OFFSET_X64
                    } else {
                        Il2CppClassLocator::STATIC_FIELDS_OFFSET_X86
                    };
                    app.pointer_offsets_input = format!("0x{:X}, 0x10, 0x18", static_offset);
                    actions.need_pointer_preview = true;
                }
            });
            ui.add_space(4.0);
        }

        let field_width = (ui.available_width() - 165.0).clamp(120.0, 340.0);
        egui::Grid::new("expert_pointer_combined_grid")
            .num_columns(2)
            .spacing([10.0, 6.0])
            .show(ui, |ui| {
                ui.label("目标模块:");
                egui::ComboBox::from_id_salt("module_selector")
                    .width(field_width.min(260.0))
                    .selected_text(&app.selected_module_name)
                    .show_ui(ui, |ui| {
                        for m in &details.modules {
                            if ui
                                .selectable_label(app.selected_module_name == m.name, &m.name)
                                .clicked()
                            {
                                actions.new_selected_module = Some(m.name.clone());
                            }
                        }
                    });
                ui.end_row();

                ui.label("静态偏移:");
                ui.horizontal_wrapped(|ui| {
                    if ui
                        .add(
                            egui::TextEdit::singleline(&mut app.offset_input)
                                .desired_width(110.0)
                                .hint_text("如 0x1234"),
                        )
                        .changed()
                    {
                        actions.need_resolve = true;
                    }
                    if ui.button("计算").clicked() {
                        actions.need_resolve = true;
                    }
                    ui.monospace(
                        egui::RichText::new(&app.resolved_address_text)
                            .color(COLOR_ACCENT_EMERALD)
                            .strong(),
                    );
                    if ui.button("加入监视").clicked() {
                        actions.add_resolved_static_watch = true;
                    }
                });
                ui.end_row();

                ui.label("指针链 RVA / Offsets:");
                ui.horizontal_wrapped(|ui| {
                    ui.label("RVA:");
                    if ui
                        .add(
                            egui::TextEdit::singleline(&mut app.pointer_rva_input)
                                .desired_width(96.0)
                                .hint_text("0x0"),
                        )
                        .changed()
                    {
                        actions.need_pointer_preview = true;
                    }
                    ui.label("Offsets:");
                    if ui
                        .add(
                            egui::TextEdit::singleline(&mut app.pointer_offsets_input)
                                .desired_width((field_width - 150.0).max(110.0))
                                .hint_text("0xB8, 0x10, 0x18"),
                        )
                        .changed()
                    {
                        actions.need_pointer_preview = true;
                    }
                    if theme::primary_button(ui, "指针链加入监视", true).clicked() {
                        actions.add_resolved_pointer_watch = true;
                    }
                });
                ui.end_row();

                ui.label("寻址预览:");
                ui.monospace(
                    egui::RichText::new(&app.pointer_path_preview).color(COLOR_ACCENT_CYAN),
                );
                ui.end_row();
            });
    });
}

fn render_loaded_modules_card(app: &mut TrainerApp, ui: &mut egui::Ui, details: &ProcessDetails) {
    // 2. 已加载模块清单（唯一垂直虚拟化 ScrollArea，占满剩余高度）
    theme::card_frame().show(ui, |ui| {
        let filter_lower = app.module_filter.trim().to_lowercase();
        let filtered_modules: Vec<_> = details
            .modules
            .iter()
            .filter(|m| filter_lower.is_empty() || m.name.to_lowercase().contains(&filter_lower))
            .collect();

        ui.horizontal_wrapped(|ui| {
            ui.strong(
                egui::RichText::new(format!(
                    "已加载模块清单 ({}/{})",
                    filtered_modules.len(),
                    details.modules.len()
                ))
                .color(COLOR_TEXT_PRIMARY)
                .size(13.5),
            );
            ui.separator();
            ui.add(
                egui::TextEdit::singleline(&mut app.module_filter)
                    .desired_width(200.0)
                    .hint_text("按模块名过滤 (DLL / EXE)..."),
            );
            if !app.module_filter.is_empty() && ui.button("清空").clicked() {
                app.module_filter.clear();
            }
        });
        ui.separator();

        let row_height = ui.text_style_height(&egui::TextStyle::Monospace) + 4.0;
        let count = filtered_modules.len();
        egui::ScrollArea::vertical()
            .id_salt(expert_tab_scroll_id(3))
            .auto_shrink([false, false])
            .scroll_bar_visibility(egui::scroll_area::ScrollBarVisibility::AlwaysVisible)
            .show_rows(ui, row_height, count, |ui, range| {
                for m in &filtered_modules[range] {
                    ui.add(
                        egui::Label::new(
                            egui::RichText::new(format!(
                                "0x{:016X} - 0x{:016X}  ({:7} KiB)  {}",
                                m.base_address,
                                m.base_address + m.size,
                                m.size / 1024,
                                m.name
                            ))
                            .monospace(),
                        )
                        .truncate(),
                    );
                }
            });
    });
}

fn render_tab_cheat_table(app: &mut TrainerApp, ui: &mut egui::Ui, actions: &mut UiActions) {
    // 1. 工程表固化与文件导入导出
    theme::card_frame().show(ui, |ui| {
        theme::section_header(
            ui,
            "游戏修改工程表 (Cheat Table / .utt)",
            Some("将当前监视与锁定列表固化为工程表，支持持久化与跨重启校验加载"),
        );

        let field_width = (ui.available_width() - 165.0).clamp(120.0, 380.0);
        egui::Grid::new("expert_table_io_grid")
            .num_columns(2)
            .spacing([10.0, 6.0])
            .show(ui, |ui| {
                ui.label("工程名称:");
                ui.add(
                    egui::TextEdit::singleline(&mut app.table_project_name)
                        .desired_width(field_width.min(240.0))
                        .hint_text("如 我的修改工程"),
                );
                ui.end_row();

                ui.label("文件路径:");
                ui.horizontal_wrapped(|ui| {
                    ui.add(
                        egui::TextEdit::singleline(&mut app.table_file_path_input)
                            .desired_width((field_width - 130.0).max(120.0))
                            .hint_text("如 ./tables/my_trainer.utt"),
                    );
                    if ui.button("浏览导入...").clicked() {
                        actions.browse_open_utt = true;
                    }
                    if ui
                        .add_enabled(
                            app.selected_table_idx.is_some(),
                            egui::Button::new("另存导出..."),
                        )
                        .clicked()
                    {
                        actions.browse_save_utt = true;
                    }
                });
                ui.end_row();
            });

        ui.add_space(6.0);
        ui.horizontal_wrapped(|ui| {
            if theme::primary_button(ui, "固化当前监视列表", true)
                .on_hover_text("将底部监视列表保存为工程表")
                .clicked()
            {
                actions.action_save_table = true;
            }
            if ui
                .button("导出 .utt 文件")
                .on_hover_text("将当前选中工程导出到磁盘")
                .clicked()
            {
                actions.action_export_table = true;
            }
            if ui
                .button("从文件导入")
                .on_hover_text("从上方路径读取 .utt 工程文件")
                .clicked()
            {
                actions.action_import_table = true;
            }
        });

        ui.add_space(4.0);
        ui.label(
            egui::RichText::new(&app.table_status_message)
                .color(COLOR_TEXT_SECONDARY)
                .size(12.0),
        );
    });

    ui.add_space(8.0);

    // 2. 已固化工程列表与详情（直接在外层单一 ScrollArea 中展开，零嵌套滚动）
    theme::card_frame().show(ui, |ui| {
        theme::section_header(
            ui,
            &format!("已加载工程列表 ({} 个)", app.saved_tables.len()),
            Some("应用前自动校验目标可执行文件与进程架构"),
        );

        ui.horizontal_wrapped(|ui| {
            ui.label("选择工程:");
            egui::ComboBox::from_id_salt("table_selector")
                .width(240.0)
                .selected_text(
                    app.selected_table_idx
                        .and_then(|idx| app.saved_tables.get(idx))
                        .map(|t| {
                            format!(
                                "{} ({}, {} 项)",
                                t.title,
                                t.target_process_name,
                                t.entries.len()
                            )
                        })
                        .unwrap_or_else(|| String::from("请选择工程...")),
                )
                .show_ui(ui, |ui| {
                    for (idx, tbl) in app.saved_tables.iter().enumerate() {
                        let is_sel = app.selected_table_idx == Some(idx);
                        if ui
                            .selectable_label(
                                is_sel,
                                format!("{} [{}]", tbl.title, tbl.target_process_name),
                            )
                            .clicked()
                        {
                            app.selected_table_idx = Some(idx);
                        }
                    }
                });

            if theme::primary_button(ui, "应用工程到当前进程", app.selected_table_idx.is_some())
                .clicked()
            {
                actions.action_apply_table = true;
            }
            if app.selected_table_idx.is_some() && theme::danger_button(ui, "删除工程").clicked()
            {
                actions.action_delete_table = true;
            }
        });

        if let Some(idx) = app.selected_table_idx
            && let Some(tbl) = app.saved_tables.get(idx)
        {
            ui.separator();
            ui.strong(format!("工程条目详情 ({} 项):", tbl.entries.len()));
            ui.add_space(4.0);
            for (entry_idx, entry) in tbl.entries.iter().enumerate() {
                theme::item_row_frame().show(ui, |ui| {
                    ui.horizontal_wrapped(|ui| {
                        ui.label(format!("#{}: {}", entry_idx + 1, entry.description));
                        theme::status_badge(
                            ui,
                            &format!("{:?}", entry.value_type),
                            COLOR_ACCENT_CYAN,
                        );
                        if let Some(frozen) = &entry.freeze_value {
                            ui.label(format!("锁定值: {frozen}"));
                        }
                        if let Some(hk) = &entry.hotkey {
                            ui.label(format!("热键: {hk}"));
                        }
                    });
                });
                ui.add_space(3.0);
            }
        }
    });
}
