use crate::TrainerApp;
use crate::theme::{
    self, COLOR_ACCENT_AMBER, COLOR_ACCENT_CYAN, COLOR_ACCENT_EMERALD, COLOR_ACCENT_ROSE,
    COLOR_TEXT_MUTED, COLOR_TEXT_PRIMARY, COLOR_TEXT_SECONDARY,
};
use crate::ui_actions::UiActions;
use eframe::egui;
use std::sync::atomic::Ordering;
use trainer_core::engine::EngineType;
use trainer_core::smart_scan::PlayerAction;
use trainer_core::{
    ActionScanRecord, AddressTarget, BisectionOutcome, CaptureAction, CaptureHotkeyPreset,
    CaptureHotkeyProfile, CoordPrecision, DifferentialTargetType, ValueType,
};

const MAX_INLINE_CANDIDATES: usize = 80;

pub fn render_wizard_mode(
    app: &mut TrainerApp,
    ui: &mut egui::Ui,
    engine_type: EngineType,
    actions: &mut UiActions,
) {
    render_top_capture_header(app, ui, actions);
    ui.add_space(6.0);

    // 单一主垂直滚动区（内部零嵌套垂直 ScrollArea，避免滚轮劫持与窄窗溢出）
    egui::ScrollArea::vertical()
        .id_salt(("wizard_submode_scroll", app.wizard_submode))
        .auto_shrink([false, false])
        .scroll_bar_visibility(egui::scroll_area::ScrollBarVisibility::AlwaysVisible)
        .show(ui, |ui| {
            ui.set_min_width(ui.available_width());

            if app.show_hotkey_customizer {
                render_hotkey_customizer_card(app, ui, actions);
                ui.add_space(8.0);
            }

            match app.wizard_submode {
                0 => render_known_value_tab(app, ui, engine_type, actions),
                1 => render_unknown_value_tab(app, ui, engine_type, actions),
                2 => render_coordinates_tab(app, ui, engine_type, actions),
                _ => {}
            }

            ui.add_space(8.0);
            render_collapsible_quick_assist(app, ui, actions);
            ui.add_space(12.0);
        });
}

fn hk_str(app: &TrainerApp, action: CaptureAction) -> String {
    app.capture_profile
        .hotkey_for(action)
        .map(|h| h.to_string())
        .unwrap_or_else(|| String::from("未设"))
}

fn render_top_capture_header(app: &mut TrainerApp, ui: &mut egui::Ui, actions: &mut UiActions) {
    egui::Frame::new()
        .fill(theme::COLOR_BG_PANEL)
        .stroke(egui::Stroke::new(1.0, theme::COLOR_BORDER_SUBTLE))
        .corner_radius(egui::CornerRadius::same(5))
        .inner_margin(egui::Margin::symmetric(8, 6))
        .show(ui, |ui| {
            // 第一行：三大采集任务页 + 在途进度/多步撤销试改
            ui.horizontal_wrapped(|ui| {
                if theme::tab_button(ui, app.wizard_submode == 0, "1. 已知数值采集")
                    .on_hover_text("界面直接显示数字（如血量 100、金币 500、弹药 30）：自动同扫整数与浮点并容忍四舍五入显示")
                    .clicked()
                {
                    app.wizard_submode = 0;
                }
                if theme::tab_button(ui, app.wizard_submode == 1, "2. 未知数值快捷键采集")
                    .on_hover_text("界面无具体数字（如纯血条/耐力槽、技能冷却倒计时、步行/冲刺移速、Buff 倍率）：在游戏内按快捷键多步采集")
                    .clicked()
                {
                    app.wizard_submode = 1;
                }
                if theme::tab_button(ui, app.wizard_submode == 2, "3. 角色坐标与瞬移")
                    .on_hover_text("支持 3×f32、UE5 大世界 3×f64 与 2D 平面坐标采集、原地排噪及路标传送")
                    .clicked()
                {
                    app.wizard_submode = 2;
                }

                if app.runtime_daemon.is_capture_busy() {
                    ui.separator();
                    let lbl = app.runtime_daemon.capture_busy_label();
                    theme::status_badge(
                        ui,
                        if lbl.is_empty() { "后台采集中..." } else { &lbl },
                        COLOR_ACCENT_AMBER,
                    );
                    if theme::danger_button(ui, "中止采集").clicked() {
                        actions.action_cancel_capture = true;
                    }
                } else if app.bg_task_busy.load(Ordering::Acquire) {
                    ui.separator();
                    theme::status_badge(ui, &app.bg_task_label, COLOR_ACCENT_AMBER);
                    if theme::danger_button(ui, "取消指针任务").clicked() {
                        actions.action_cancel_bg_task = true;
                    }
                }

                let backup_len = app.write_backups.len();
                if backup_len > 0 {
                    ui.separator();
                    if ui
                        .button(format!("撤销试改 ({backup_len})"))
                        .on_hover_text("按后进先出顺序恢复试改前的原始内存字节")
                        .clicked()
                    {
                        actions.revert_last_quick_write = true;
                    }
                    if backup_len > 1
                        && ui
                            .button("全部还原")
                            .on_hover_text("一次性还原全部试改过的地址")
                            .clicked()
                    {
                        actions.revert_all_quick_writes = true;
                    }
                }
            });

            ui.separator();

            // 第二行：免切屏快捷键速览 + 方案切换 + 声音/置顶浮条/暂停采样开关
            let hk_snap = hk_str(app, CaptureAction::SnapshotInitial);
            let hk_dec = hk_str(app, CaptureAction::FilterDecreased);
            let hk_inc = hk_str(app, CaptureAction::FilterIncreased);
            let hk_unch = hk_str(app, CaptureAction::FilterUnchanged);
            let hk_ret = hk_str(app, CaptureAction::FilterReturnedToInitial);
            let hk_undo = hk_str(app, CaptureAction::UndoLastScan);
            let hk_pause = hk_str(app, CaptureAction::ToggleCapturePause);
            let is_paused = app.runtime_daemon.is_target_paused();

            ui.horizontal_wrapped(|ui| {
                ui.label(
                    egui::RichText::new(format!(
                        "免切屏热键: [{hk_snap} 首采] [{hk_dec} 减少] [{hk_inc} 增加] [{hk_unch} 未变] [{hk_ret} 回初值] [{hk_undo} 撤销]"
                    ))
                    .color(COLOR_ACCENT_CYAN)
                    .size(11.5),
                )
                .on_hover_text("窗口最小化或全屏游戏遮挡时，后台热键线程直接采集内存，无需切回桌面；游戏中按住 Shift 冲刺或 Ctrl 下蹲不会阻塞触发");

                ui.separator();

                let is_compact_alt = {
                    let ref_prof = CaptureHotkeyProfile::from_preset(CaptureHotkeyPreset::CompactAlt);
                    app.capture_profile.snapshot_initial == ref_prof.snapshot_initial
                        && app.capture_profile.filter_decreased == ref_prof.filter_decreased
                        && app.capture_profile.filter_increased == ref_prof.filter_increased
                };
                let is_numpad = {
                    let ref_prof = CaptureHotkeyProfile::from_preset(CaptureHotkeyPreset::Numpad);
                    app.capture_profile.snapshot_initial == ref_prof.snapshot_initial
                        && app.capture_profile.filter_decreased == ref_prof.filter_decreased
                        && app.capture_profile.filter_increased == ref_prof.filter_increased
                };
                if ui
                    .selectable_label(is_compact_alt, "Alt+1~6")
                    .on_hover_text("无小键盘紧凑方案（避开 Ctrl 下蹲与 F1~F12 功能键）")
                    .clicked()
                {
                    actions.set_hotkey_preset = Some(CaptureHotkeyPreset::CompactAlt);
                }
                if ui
                    .selectable_label(is_numpad, "小键盘")
                    .on_hover_text("数字小键盘 7/8/9/4/5/6/0/- 方案")
                    .clicked()
                {
                    actions.set_hotkey_preset = Some(CaptureHotkeyPreset::Numpad);
                }
                let custom_btn = if app.show_hotkey_customizer {
                    "收起键位设置"
                } else {
                    "自定义键位"
                };
                if ui.button(custom_btn).clicked() {
                    app.show_hotkey_customizer = !app.show_hotkey_customizer;
                    if !app.show_hotkey_customizer && app.recording_capture_hotkey.is_some() {
                        actions.cancel_recording_hotkey = true;
                    }
                }

                ui.separator();

                if ui
                    .checkbox(&mut app.capture_profile.audio_feedback, "声音提示")
                    .on_hover_text("后台采集完成、候选收敛至 <=10 项或归零时播放短促提示音")
                    .changed()
                {
                    actions.feedback_prefs_changed = true;
                }
                if ui
                    .checkbox(&mut app.capture_profile.topmost_overlay, "置顶浮条")
                    .on_hover_text("在屏幕顶部显示不抢焦点、鼠标点击穿透的采集轮次与剩余候选数状态条（仅窗口化/无边框全屏可见）")
                    .changed()
                {
                    actions.feedback_prefs_changed = true;
                }

                let pause_label = if is_paused {
                    format!("[已暂停] 恢复游戏 ({hk_pause})")
                } else {
                    format!("暂停采样 ({hk_pause})")
                };
                if ui
                    .button(
                        egui::RichText::new(pause_label).color(if is_paused {
                            COLOR_ACCENT_AMBER
                        } else {
                            COLOR_TEXT_PRIMARY
                        }),
                    )
                    .on_hover_text("临时挂起目标进程全部线程以从容读取瞬时数值；再次点击、切换目标或关闭程序时自动恢复")
                    .clicked()
                {
                    actions.toggle_process_pause = true;
                }
            });
        });
}

fn render_hotkey_customizer_card(app: &mut TrainerApp, ui: &mut egui::Ui, actions: &mut UiActions) {
    theme::card_frame().show(ui, |ui| {
        egui::Sides::new().show(
            ui,
            |ui| {
                theme::section_header(
                    ui,
                    "自定义采集快捷键录制",
                    Some("点击任意动作按钮后直接按下组合键完成绑定（按 Esc 取消，自动保存至 ./tables/hotkeys.json）"),
                );
            },
            |ui| {
                if ui.button("恢复默认 Alt+1~6").clicked() {
                    actions.reset_hotkey_profile = true;
                }
            },
        );

        ui.horizontal_wrapped(|ui| {
            for act in CaptureAction::ALL {
                let is_rec = app.recording_capture_hotkey == Some(act);
                let key_text = if is_rec {
                    String::from("[请按键... Esc取消]")
                } else {
                    hk_str(app, act)
                };
                let btn_label = format!("{}: {}", act.label(), key_text);
                let resp = ui.add(egui::Button::new(
                    egui::RichText::new(btn_label).color(if is_rec {
                        COLOR_ACCENT_AMBER
                    } else {
                        COLOR_TEXT_PRIMARY
                    }),
                ));
                if resp.clicked() {
                    if is_rec {
                        actions.cancel_recording_hotkey = true;
                    } else {
                        actions.start_recording_hotkey = Some(act);
                    }
                }
            }
        });
    });
}

fn render_type_and_encoding_selector(
    app: &mut TrainerApp,
    ui: &mut egui::Ui,
    engine_type: EngineType,
    actions: &mut UiActions,
    show_encoding: bool,
) {
    ui.horizontal_wrapped(|ui| {
        ui.strong("数据类型:");
        // 0: 引擎推荐整数+浮点同扫, 1: 全部整数(1/2/4/8B), 2: 全部浮点(F32+F64), 3: 手动勾选
        for (mode_idx, label, tip) in [
            (
                0usize,
                "整数+浮点同扫 (推荐)",
                "自动根据游戏引擎同时扫描 Int32 / Float32 / Float64 等高频类型，无需猜测底层是整数还是浮点",
            ),
            (
                1,
                "全宽度整数 (1/2/4/8字节)",
                "同时扫描 UInt8 / Int16 / UInt16 / Int32 / Int64，适合像素/复古/RPG 道具与弹药槽",
            ),
            (
                2,
                "单双精度浮点 (F32+F64)",
                "同时扫描 Float32 与 Float64，适合 Unity/Unreal/Godot/GameMaker/RPG Maker 浮点属性",
            ),
            (3, "手动勾选类型", "自由勾选任意 1~8 种基础数值类型"),
        ] {
            if ui
                .selectable_label(app.wizard_type_group == mode_idx, label)
                .on_hover_text(tip)
                .clicked()
            {
                app.set_wizard_type_group(mode_idx, engine_type);
            }
        }

        let active_types = app.effective_wizard_types(engine_type);
        let summary: Vec<&str> = active_types.iter().map(|t| t.short_name()).collect();
        ui.label(
            egui::RichText::new(format!("[当前同扫: {}]", summary.join("+")))
                .color(COLOR_TEXT_MUTED)
                .size(11.5),
        );
    });

    if app.wizard_type_group == 3 {
        ui.add_space(3.0);
        ui.horizontal_wrapped(|ui| {
            ui.label(
                egui::RichText::new("勾选类型:")
                    .color(COLOR_TEXT_SECONDARY)
                    .size(12.0),
            );
            for vt in ValueType::ALL {
                let mut checked = app.wizard_manual_types.contains(&vt);
                if ui
                    .checkbox(&mut checked, vt.short_name())
                    .on_hover_text(vt.display_label())
                    .changed()
                {
                    if checked {
                        if !app.wizard_manual_types.contains(&vt) {
                            app.wizard_manual_types.push(vt);
                        }
                    } else if app.wizard_manual_types.len() > 1 {
                        app.wizard_manual_types.retain(|&x| x != vt);
                    }
                }
            }
        });
    }

    if show_encoding {
        ui.add_space(4.0);
        ui.horizontal_wrapped(|ui| {
            ui.label(
                egui::RichText::new("数值编码:")
                    .color(COLOR_TEXT_SECONDARY)
                    .size(12.0),
            );
            // 0: 常规原值, 1: ×100 定点存储, 2: 0~1 归一化百分比, 3: ×2 移位存储, 4: XOR32 异或
            for (enc_idx, label, tip) in [
                (
                    0usize,
                    "常规原值",
                    "内存值与界面数字一致（浮点自动兼容四舍五入/截断误差）",
                ),
                (
                    1,
                    "×100 定点存储",
                    "界面显示 12.50 或 100，内存实际存储 1250 或 10000（常见于货币、暴击率）",
                ),
                (
                    2,
                    "0~1 归一化百分比",
                    "界面显示 100（代表 100%），内存实际以 0.0 ~ 1.0 浮点存储",
                ),
                (
                    3,
                    "×2 移位存储",
                    "内存存储值为显示值 × 2（部分独立游戏简易防直搜编码）",
                ),
                (
                    4,
                    "XOR32 异或掩码",
                    "内存 32 位值经过固定十六进制掩码异或存储",
                ),
            ] {
                if ui
                    .selectable_label(app.wizard_encoding_kind == enc_idx, label)
                    .on_hover_text(tip)
                    .clicked()
                {
                    app.wizard_encoding_kind = enc_idx;
                }
            }
            if app.wizard_encoding_kind == 4 {
                ui.label("掩码:");
                ui.add(
                    egui::TextEdit::singleline(&mut app.codec_xor_mask_text)
                        .desired_width(105.0)
                        .hint_text("0x5A5AA5A5"),
                );
            }
            let _ = actions;
        });
    }
}

fn render_known_value_tab(
    app: &mut TrainerApp,
    ui: &mut egui::Ui,
    engine_type: EngineType,
    actions: &mut UiActions,
) {
    let hk_snap = hk_str(app, CaptureAction::SnapshotInitial);
    let hk_dec = hk_str(app, CaptureAction::FilterDecreased);
    let hk_inc = hk_str(app, CaptureAction::FilterIncreased);
    let hk_unch = hk_str(app, CaptureAction::FilterUnchanged);
    let hk_ret = hk_str(app, CaptureAction::FilterReturnedToInitial);
    let hk_undo = hk_str(app, CaptureAction::UndoLastScan);
    let busy = app.runtime_daemon.is_capture_busy();
    let active = app.action_view.is_active;

    theme::card_frame().show(ui, |ui| {
        theme::section_header(
            ui,
            "已知数值采集（生命 / 护盾 / 金币 / 弹药 / 属性点）",
            Some(engine_type.memory_hint()),
        );

        render_type_and_encoding_selector(app, ui, engine_type, actions, true);

        ui.add_space(6.0);

        theme::sub_panel_frame().show(ui, |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.strong("当前游戏显示数字:");
                let edit = ui.add(
                    egui::TextEdit::singleline(&mut app.action_exact_input)
                        .desired_width(110.0)
                        .hint_text("例如 100"),
                );
                let parsed_val = app
                    .action_exact_input
                    .trim()
                    .parse::<f64>()
                    .ok()
                    .filter(|v| v.is_finite());

                let enter_pressed =
                    edit.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));

                if (theme::primary_button(
                    ui,
                    &format!("1. 首次扫描 ({hk_snap})"),
                    !busy && parsed_val.is_some(),
                )
                .on_hover_text("首次扫描该数字；也可在游戏内直接按首采快捷键执行")
                .clicked())
                    || (enter_pressed && !busy && !active && parsed_val.is_some())
                {
                    actions.action_scan_trigger_start = Some(parsed_val);
                }

                if (theme::primary_button(
                    ui,
                    "2. 变为新数字 (再次筛选)",
                    !busy && active && parsed_val.is_some(),
                )
                .on_hover_text("在游戏内让数字变化后，输入新数字点击此处精筛")
                .clicked())
                    || (enter_pressed && !busy && active && parsed_val.is_some())
                {
                    actions.action_scan_apply = Some((PlayerAction::ExactNumber, parsed_val, None));
                }

                if ui
                    .add_enabled(
                        !busy && app.action_view.can_undo,
                        egui::Button::new(format!("撤销上一轮 ({hk_undo})")),
                    )
                    .clicked()
                {
                    actions.action_scan_undo = true;
                }
                if ui
                    .add_enabled(!busy && active, egui::Button::new("重置重扫"))
                    .clicked()
                {
                    actions.action_scan_reset = true;
                }
            });

            ui.add_space(5.0);

            ui.horizontal_wrapped(|ui| {
                ui.label(
                    egui::RichText::new("免输入快捷筛选:")
                        .color(COLOR_TEXT_SECONDARY)
                        .size(12.0),
                );
                let can_step = !busy && active;
                if ui
                    .add_enabled(can_step, egui::Button::new(format!("数值减少 ({hk_dec})")))
                    .clicked()
                {
                    actions.action_scan_apply = Some((PlayerAction::Decreased, None, None));
                }
                if ui
                    .add_enabled(can_step, egui::Button::new(format!("数值增加 ({hk_inc})")))
                    .clicked()
                {
                    actions.action_scan_apply = Some((PlayerAction::Increased, None, None));
                }
                if ui
                    .add_enabled(can_step, egui::Button::new(format!("数值未变 ({hk_unch})")))
                    .on_hover_text("原地不动时点击一次，可快速剔除帧计时器与动画插值噪点")
                    .clicked()
                {
                    actions.action_scan_apply = Some((PlayerAction::Unchanged, None, None));
                }
                if ui
                    .add_enabled(
                        can_step,
                        egui::Button::new(format!("回到初始值 ({hk_ret})")),
                    )
                    .on_hover_text("例如满血 100 -> 掉血 -> 喝药回满 100 时一键比对首扫原值")
                    .clicked()
                {
                    actions.action_scan_apply = Some((PlayerAction::ReturnedToInitial, None, None));
                }
                if ui
                    .button(if app.show_advanced_step_filters {
                        "收起区间/差值"
                    } else {
                        "区间/精确差值..."
                    })
                    .clicked()
                {
                    app.show_advanced_step_filters = !app.show_advanced_step_filters;
                }
            });

            if app.show_advanced_step_filters {
                ui.add_space(4.0);
                render_inline_range_and_delta_bar(app, ui, actions, !busy && active);
            }

            ui.add_space(4.0);
            ui.label(
                egui::RichText::new(&app.action_view.status)
                    .color(COLOR_ACCENT_EMERALD)
                    .size(12.0),
            );
        });

        ui.add_space(6.0);
        render_unified_candidate_panel(app, ui, actions);
    });
}

fn render_inline_range_and_delta_bar(
    app: &mut TrainerApp,
    ui: &mut egui::Ui,
    actions: &mut UiActions,
    can_step: bool,
) {
    ui.horizontal_wrapped(|ui| {
        ui.label("区间:");
        ui.add(
            egui::TextEdit::singleline(&mut app.wizard_range_min_input)
                .desired_width(68.0)
                .hint_text("最小值"),
        );
        ui.label("..");
        ui.add(
            egui::TextEdit::singleline(&mut app.wizard_range_max_input)
                .desired_width(68.0)
                .hint_text("最大值"),
        );
        let lo = app.wizard_range_min_input.trim().parse::<f64>().ok();
        let hi = app.wizard_range_max_input.trim().parse::<f64>().ok();
        if ui
            .add_enabled(
                can_step && lo.is_some() && hi.is_some(),
                egui::Button::new("按区间筛选"),
            )
            .clicked()
        {
            actions.action_scan_apply = Some((PlayerAction::Between, lo, hi));
        }

        ui.separator();
        ui.label("变化量 Δ:");
        ui.add(
            egui::TextEdit::singleline(&mut app.wizard_delta_input)
                .desired_width(64.0)
                .hint_text("如 1"),
        );
        let delta = app
            .wizard_delta_input
            .trim()
            .parse::<f64>()
            .ok()
            .filter(|d| *d > 0.0);
        if ui
            .add_enabled(
                can_step && delta.is_some(),
                egui::Button::new("精确减少了 Δ"),
            )
            .clicked()
        {
            actions.action_scan_apply = Some((PlayerAction::DecreasedBy, delta, None));
        }
        if ui
            .add_enabled(
                can_step && delta.is_some(),
                egui::Button::new("精确增加了 Δ"),
            )
            .clicked()
        {
            actions.action_scan_apply = Some((PlayerAction::IncreasedBy, delta, None));
        }
    });
}

fn render_unknown_value_tab(
    app: &mut TrainerApp,
    ui: &mut egui::Ui,
    engine_type: EngineType,
    actions: &mut UiActions,
) {
    let hk_snap = hk_str(app, CaptureAction::SnapshotInitial);
    let hk_dec = hk_str(app, CaptureAction::FilterDecreased);
    let hk_inc = hk_str(app, CaptureAction::FilterIncreased);
    let hk_unch = hk_str(app, CaptureAction::FilterUnchanged);
    let hk_chg = hk_str(app, CaptureAction::FilterChanged);
    let hk_ret = hk_str(app, CaptureAction::FilterReturnedToInitial);
    let hk_undo = hk_str(app, CaptureAction::UndoLastScan);
    let busy = app.runtime_daemon.is_capture_busy();

    theme::card_frame().show(ui, |ui| {
        theme::section_header(
            ui,
            "未知数值快捷键采集（无数字进度条 / 冷却计时 / 移速档位 / 增益倍率）",
            Some("选定游戏场景后切入游戏，按提示顺序触发动作并按下快捷键采集"),
        );

        // 场景化采集向导选择
        theme::sub_panel_frame().show(ui, |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.strong("采集场景:");
                for (scene_id, title) in [
                    (0usize, "无数字血条 / 耐力条 / 蓄力槽"),
                    (1, "技能冷却倒计时 (0 <-> CD)"),
                    (2, "移动速度档位 (步行 <-> 冲刺)"),
                    (3, "属性倍率 / 攻速 (常态 <-> Buff)"),
                ] {
                    if ui
                        .selectable_label(app.wizard_unknown_scene == scene_id, title)
                        .clicked()
                    {
                        app.select_unknown_scene(scene_id, engine_type, actions);
                    }
                }
            });

            ui.add_space(4.0);
            let guide_text = match app.wizard_unknown_scene {
                0 => format!(
                    "操作指引: 1) 角色静止或满条时按 [{hk_snap}] 拍全量基准 -> 2) 掉血或冲刺耗耐力后按 [{hk_dec} 减少] -> 3) 站定不动按 [{hk_unch} 未变] 排掉帧计时器，或回满后按 [{hk_ret} 回初值]（重复 2~4 轮即可收敛）。"
                ),
                1 => format!(
                    "操作指引: 1) 技能就绪未冷却时按 [{hk_snap}] -> 2) 释放技能进入冷却后按 [{hk_chg}] 或 [{hk_inc}] -> 3) 等冷却转完（或过半）按 [{hk_ret}] 或 [{hk_unch}] -> 对候选试改归零 0.0。"
                ),
                2 => format!(
                    "操作指引: 1) 普通步行或站立时按 [{hk_snap}] -> 2) 按住冲刺或穿上加速鞋期间按 [{hk_inc}] -> 3) 松开冲刺恢复原速后按 [{hk_ret}]（注：按住 Shift 冲刺时按快捷键已做修饰键兼容，不会失灵）。"
                ),
                _ => format!(
                    "操作指引: 1) 无增益常态下按 [{hk_snap}] -> 2) 开启攻击/攻速 Buff 期间按 [{hk_inc}] -> 3) Buff 结束后按 [{hk_ret}] -> 优先小幅试改 1.5x 验证。"
                ),
            };
            ui.label(
                egui::RichText::new(guide_text)
                    .color(COLOR_TEXT_SECONDARY)
                    .size(12.0),
            );
        });

        ui.add_space(6.0);

        if app.wizard_unknown_scene == 0 {
            // 通用多类型多轮方向收敛引擎
            render_type_and_encoding_selector(app, ui, engine_type, actions, false);
            ui.add_space(6.0);

            let active = app.action_view.is_active;
            theme::sub_panel_frame().show(ui, |ui| {
                ui.horizontal_wrapped(|ui| {
                    if theme::primary_button(
                        ui,
                        &format!("1. 采集未知初值全量快照 ({hk_snap})"),
                        !busy,
                    )
                    .clicked()
                    {
                        actions.action_scan_trigger_start = Some(None);
                    }
                    let can_step = !busy && active;
                    if ui
                        .add_enabled(can_step, egui::Button::new(format!("减少 ({hk_dec})")))
                        .clicked()
                    {
                        actions.action_scan_apply = Some((PlayerAction::Decreased, None, None));
                    }
                    if ui
                        .add_enabled(can_step, egui::Button::new(format!("增加 ({hk_inc})")))
                        .clicked()
                    {
                        actions.action_scan_apply = Some((PlayerAction::Increased, None, None));
                    }
                    if ui
                        .add_enabled(can_step, egui::Button::new(format!("未变 ({hk_unch})")))
                        .clicked()
                    {
                        actions.action_scan_apply = Some((PlayerAction::Unchanged, None, None));
                    }
                    if ui
                        .add_enabled(can_step, egui::Button::new(format!("有变动 ({hk_chg})")))
                        .clicked()
                    {
                        actions.action_scan_apply = Some((PlayerAction::Changed, None, None));
                    }
                    if ui
                        .add_enabled(
                            can_step,
                            egui::Button::new(format!("回到初始值 ({hk_ret})")),
                        )
                        .clicked()
                    {
                        actions.action_scan_apply =
                            Some((PlayerAction::ReturnedToInitial, None, None));
                    }
                    if ui
                        .add_enabled(
                            !busy && app.action_view.can_undo,
                            egui::Button::new(format!("撤销 ({hk_undo})")),
                        )
                        .clicked()
                    {
                        actions.action_scan_undo = true;
                    }
                    if ui
                        .add_enabled(!busy && active, egui::Button::new("重置"))
                        .clicked()
                    {
                        actions.action_scan_reset = true;
                    }
                });

                ui.add_space(4.0);
                ui.label(
                    egui::RichText::new(&app.action_view.status)
                        .color(COLOR_ACCENT_EMERALD)
                        .size(12.0),
                );
            });

            ui.add_space(6.0);
            render_unified_candidate_panel(app, ui, actions);
        } else {
            // 三步状态往返差分雷达（冷却计时 / 移速档位 / 增益倍率）
            if app.wizard_unknown_scene == 3 {
                ui.horizontal_wrapped(|ui| {
                    ui.label("细分目标:");
                    for (dt, lbl) in [
                        (DifferentialTargetType::StatMultiplier, "属性增益倍率 (~1.0x)"),
                        (DifferentialTargetType::AttackSpeed, "攻击速度 / 攻击间隔"),
                        (DifferentialTargetType::JumpVelocity, "跳跃初速度"),
                    ] {
                        if ui
                            .selectable_label(app.diff_target_type == dt, lbl)
                            .clicked()
                        {
                            actions.radar_target_to_set = Some(dt);
                        }
                    }
                });
                ui.add_space(4.0);
            }

            let step = app.diff_view.step;
            theme::sub_panel_frame().show(ui, |ui| {
                ui.horizontal_wrapped(|ui| {
                    let (step_color, step_name) = match step {
                        0 => (COLOR_TEXT_MUTED, "待采集第 1 步常态基准"),
                        1 => (COLOR_ACCENT_CYAN, "第 1 步已就绪 -> 请触发状态后采第 2 步"),
                        2 => (COLOR_ACCENT_EMERALD, "第 2 步已完成 -> 请恢复常态后采第 3 步"),
                        _ => (COLOR_ACCENT_EMERALD, "三步往返确证已完成"),
                    };
                    theme::status_badge(ui, step_name, step_color);

                    if theme::primary_button(
                        ui,
                        &format!("1. 采常态基准 ({hk_snap})"),
                        !busy,
                    )
                    .clicked()
                    {
                        actions.radar_action_baseline = true;
                    }
                    if theme::primary_button(
                        ui,
                        &format!("2. 采触发态 ({hk_inc}/{hk_chg})"),
                        !busy && step >= 1,
                    )
                    .clicked()
                    {
                        actions.radar_action_active = true;
                    }
                    if theme::primary_button(
                        ui,
                        &format!("3. 采恢复常态 ({hk_ret}/{hk_unch})"),
                        !busy && step >= 2,
                    )
                    .clicked()
                    {
                        actions.radar_action_restored = true;
                    }
                    if ui
                        .add_enabled(
                            !busy && app.diff_view.can_undo,
                            egui::Button::new(format!("撤销上一步 ({hk_undo})")),
                        )
                        .clicked()
                    {
                        actions.radar_action_undo = true;
                    }
                    if ui
                        .add_enabled(!busy && step > 0, egui::Button::new("重置"))
                        .clicked()
                    {
                        actions.radar_action_reset = true;
                    }
                });

                ui.add_space(4.0);
                ui.label(
                    egui::RichText::new(&app.diff_view.status)
                        .color(COLOR_ACCENT_EMERALD)
                        .size(12.0),
                );
            });

            ui.add_space(6.0);
            render_diff_candidate_panel(app, ui, actions);
        }
    });
}

fn render_unified_candidate_panel(
    app: &mut TrainerApp,
    ui: &mut egui::Ui,
    actions: &mut UiActions,
) {
    theme::sub_panel_frame().show(ui, |ui| {
        let count = app.action_view.candidate_count;
        let round_done = app.action_view.round.saturating_sub(1);

        ui.horizontal_wrapped(|ui| {
            if app.action_view.has_raw_snapshot {
                ui.strong("候选列表: 全量快照已就绪，等待第 1 次变化筛选");
            } else {
                ui.strong(format!("候选变量列表 (共 {count} 项)"));
            }
            if round_done > 0 {
                theme::status_badge(ui, &format!("已筛选 {round_done} 轮"), COLOR_ACCENT_CYAN);
            }
            if !app.action_view.has_raw_snapshot && (1..=10).contains(&count) {
                theme::status_badge(ui, "已收敛可试改", COLOR_ACCENT_EMERALD);
            }
            if app.action_view.was_truncated {
                theme::status_badge(ui, "已达单轮上限，请继续筛选", COLOR_ACCENT_AMBER);
            }
            if app.runtime_daemon.is_capture_busy() && !app.action_view.visible_candidates.is_empty()
            {
                theme::status_badge(ui, "后台更新中，暂显示上一轮结果", COLOR_ACCENT_AMBER);
            }
        });

        if !app.action_view.history_steps.is_empty() {
            ui.add_space(3.0);
            ui.horizontal_wrapped(|ui| {
                ui.label(
                    egui::RichText::new("收敛轨迹:")
                        .color(COLOR_TEXT_MUTED)
                        .size(11.5),
                );
                for (idx, step) in app.action_view.history_steps.iter().enumerate() {
                    if idx > 0 {
                        ui.label(egui::RichText::new("->").color(COLOR_TEXT_MUTED).size(11.5));
                    }
                    theme::status_badge(
                        ui,
                        &format!(
                            "{}: {} -> {}",
                            step.description, step.count_before, step.count_after
                        ),
                        COLOR_ACCENT_CYAN,
                    );
                }
            });
        }

        // 二分法试改排除 UI 假地址工具条（当剩余 2..=64 项时自动出现）
        if !app.action_view.has_raw_snapshot
            && ((2..=64).contains(&count) || app.bisection_session.is_some())
        {
            ui.add_space(5.0);
            render_bisection_bar(app, ui, actions, count);
        }

        if app.action_view.has_raw_snapshot {
            ui.add_space(6.0);
            ui.label(
                egui::RichText::new(format!(
                    "已拍下 {} MiB 可写内存基准{}。请切回游戏改变目标数值后，按顶部减少/增加/未变快捷键完成首轮筛选。",
                    app.action_view.last_scanned_bytes / (1024 * 1024),
                    if app.action_view.is_disk_backed {
                        "（含磁盘临时溢出文件）"
                    } else {
                        ""
                    }
                ))
                .color(COLOR_TEXT_SECONDARY)
                .size(12.0),
            );
            return;
        }

        if app.action_view.visible_candidates.is_empty() {
            ui.add_space(6.0);
            ui.label(
                egui::RichText::new("当前暂无候选结果。完成首次扫描或首轮动作筛选后将在此实时显示。")
                    .color(COLOR_TEXT_MUTED)
                    .size(12.0),
            );
            return;
        }

        ui.add_space(5.0);
        for cand in app
            .action_view
            .visible_candidates
            .iter()
            .take(MAX_INLINE_CANDIDATES)
        {
            render_single_action_candidate_row(app, ui, cand, actions);
            ui.add_space(3.0);
        }

        if count > MAX_INLINE_CANDIDATES {
            ui.label(
                egui::RichText::new(format!(
                    "当前展示排序靠前的 {MAX_INLINE_CANDIDATES} 项（共 {count} 项），请回游戏再做 1~2 次数值变化继续缩小范围。"
                ))
                .color(COLOR_TEXT_MUTED)
                .size(11.5),
            );
        }
    });
}

fn render_bisection_bar(
    app: &mut TrainerApp,
    ui: &mut egui::Ui,
    actions: &mut UiActions,
    total_count: usize,
) {
    egui::Frame::new()
        .fill(theme::COLOR_SURFACE_ELEVATED)
        .stroke(egui::Stroke::new(1.0, COLOR_ACCENT_CYAN))
        .corner_radius(egui::CornerRadius::same(4))
        .inner_margin(egui::Margin::symmetric(8, 6))
        .show(ui, |ui| {
            if let Some(bisect) = &app.bisection_session {
                let rem = bisect.remaining().len();
                let half = bisect.active_half_len();
                let step = bisect.step();
                ui.horizontal_wrapped(|ui| {
                    theme::status_badge(
                        ui,
                        &format!("二分排假 第 {step} 步"),
                        COLOR_ACCENT_AMBER,
                    );
                    ui.label(
                        egui::RichText::new(format!(
                            "已临时小幅修改当前前 {half}/{rem} 个候选（原字节已备份），请切回游戏观察数值是否变化:"
                        ))
                        .color(COLOR_TEXT_PRIMARY)
                        .size(12.0),
                    );
                    if theme::primary_button(ui, "游戏内已生效 (真值在前半批)", true).clicked()
                    {
                        actions.bisect_outcome = Some(BisectionOutcome::TookEffect);
                    }
                    if ui.button("无变化 (自动还原并试后半批)").clicked() {
                        actions.bisect_outcome = Some(BisectionOutcome::NoEffect);
                    }
                    if theme::danger_button(ui, "退出并还原").clicked() {
                        actions.bisect_abort = true;
                    }
                });
            } else {
                ui.horizontal_wrapped(|ui| {
                    ui.label(
                        egui::RichText::new(format!(
                            "剩余 {total_count} 个同步变化候选（常混有界面显示镜像假地址）:"
                        ))
                        .color(COLOR_TEXT_SECONDARY)
                        .size(12.0),
                    );
                    if theme::primary_button(ui, "一键二分试改排除 UI 假地址", true)
                        .on_hover_text("自动备份并温和修改一半候选，通过观察游戏内是否生效快速锁定唯一真实逻辑地址，误改地址全程自动还原")
                        .clicked()
                    {
                        actions.bisect_start = true;
                    }
                });
            }
        });
}

fn render_single_action_candidate_row(
    app: &TrainerApp,
    ui: &mut egui::Ui,
    cand: &ActionScanRecord,
    actions: &mut UiActions,
) {
    theme::item_row_frame().show(ui, |ui| {
        ui.horizontal_wrapped(|ui| {
            ui.monospace(
                egui::RichText::new(format!("0x{:016X}", cand.address)).color(COLOR_ACCENT_CYAN),
            );
            theme::status_badge(ui, cand.value_type.short_name(), COLOR_ACCENT_CYAN);

            if let Some(mod_lbl) = &cand.evidence.static_module_label {
                theme::status_badge(ui, &format!("模块静态 {mod_lbl}"), COLOR_ACCENT_EMERALD);
            }
            if let Some((off, cap_val)) = cand.evidence.adjacent_cap {
                theme::status_badge(
                    ui,
                    &format!("相邻上限 {:.0} ({:+X})", cap_val, off),
                    COLOR_ACCENT_EMERALD,
                );
            }
            if cand.evidence.live_drifting {
                theme::status_badge(ui, "自发跳动噪点", COLOR_ACCENT_AMBER);
            }

            let val_fmt = if cand.value_type.is_float() {
                format!("{:.3}", cand.current_value)
            } else {
                format!("{}", cand.current_value.round() as i64)
            };
            ui.label(
                egui::RichText::new(format!("当前: {val_fmt}"))
                    .color(COLOR_TEXT_PRIMARY)
                    .strong(),
            );

            if cand.history.len() > 1 {
                ui.label(
                    egui::RichText::new(format!("轨迹: {}", cand.format_history()))
                        .color(COLOR_TEXT_MUTED)
                        .size(11.5),
                );
            }
        });

        ui.add_space(3.0);

        // 基于当前真实数值与相邻上限生成相对安全试改与锁定按钮（绝不推荐硬编码 999999）
        let adj_cap = cand.evidence.adjacent_cap.map(|(_, c)| c);
        let suggestions =
            app.wizard_preset
                .suggest_safe_edits(cand.value_type, cand.current_value, adj_cap);
        let cur_clean = if cand.value_type.is_float() {
            format!("{:.2}", cand.current_value)
        } else {
            format!("{}", cand.current_value.round() as i64)
        };

        ui.horizontal_wrapped(|ui| {
            for sug in suggestions.iter().take(3) {
                if ui
                    .button(format!("试改: {}", sug.label))
                    .on_hover_text(format!(
                        "{}（备份原字节后单次写入 {}，可随时撤销）",
                        sug.description, sug.target_value
                    ))
                    .clicked()
                {
                    actions.quick_test_companion =
                        Some((cand.address, sug.target_value.clone(), cand.value_type));
                }
            }

            let lock_target_val = suggestions
                .first()
                .map(|s| s.target_value.clone())
                .unwrap_or_else(|| cur_clean.clone());
            if ui
                .button(format!("锁定当前 ({cur_clean})"))
                .on_hover_text("将当前数值加入底部监视表并开启 50ms 周期锁定")
                .clicked()
            {
                actions.lock_candidate_with_value = Some((
                    cand.address,
                    cand.value_type,
                    cur_clean.clone(),
                    format!("采集锁定 @ 0x{:X}", cand.address),
                ));
            }
            if lock_target_val != cur_clean
                && ui.button(format!("锁定 ({lock_target_val})")).clicked()
            {
                actions.lock_candidate_with_value = Some((
                    cand.address,
                    cand.value_type,
                    lock_target_val.clone(),
                    format!("采集锁定 @ 0x{:X}", cand.address),
                ));
            }

            if ui
                .button("设为血量守护")
                .on_hover_text("绑定为受击自动回填守护目标（仅在掉血低于阈值时回填，比死锁更温和）")
                .clicked()
            {
                let cap_or_cur = adj_cap
                    .map(|c| {
                        if cand.value_type.is_float() {
                            format!("{:.2}", c)
                        } else {
                            format!("{}", c.round() as i64)
                        }
                    })
                    .unwrap_or_else(|| cur_clean.clone());
                actions.bind_guardian_target = Some((
                    AddressTarget::Absolute(cand.address),
                    cand.value_type,
                    Some(cap_or_cur),
                    format!("守护血量 @ 0x{:X}", cand.address),
                ));
            }
            if ui
                .button("解析指针链")
                .on_hover_text("加入监视表并在后台逆向搜索跨重启有效的模块基址指针链")
                .clicked()
            {
                actions.action_anchor_addresses.push((
                    cand.address,
                    format!("动态属性 @ 0x{:X}", cand.address),
                    cand.value_type,
                    None,
                ));
            }
            if ui
                .button("邻域观察")
                .on_hover_text("查看此地址前后相邻的结构体字段（如上限值、移速、三维坐标）")
                .clicked()
            {
                actions.trigger_companion_scan = Some((
                    AddressTarget::Absolute(cand.address),
                    format!("锚点 0x{:X}", cand.address),
                ));
            }
        });
    });
}

fn render_diff_candidate_panel(app: &mut TrainerApp, ui: &mut egui::Ui, actions: &mut UiActions) {
    theme::sub_panel_frame().show(ui, |ui| {
        let total = app.diff_view.total_candidates;
        ui.strong(format!("状态往返差分结果 ({total} 项候选)"));
        if app.diff_view.visible_candidates.is_empty() {
            ui.add_space(4.0);
            ui.label(
                egui::RichText::new("尚未检出候选，请按上方三步顺序在游戏内触发状态变化并采集。")
                    .color(COLOR_TEXT_MUTED)
                    .size(12.0),
            );
            return;
        }

        ui.add_space(4.0);
        for cand in app
            .diff_view
            .visible_candidates
            .iter()
            .take(MAX_INLINE_CANDIDATES)
        {
            theme::item_row_frame().show(ui, |ui| {
                ui.horizontal_wrapped(|ui| {
                    theme::status_badge(
                        ui,
                        &format!("评分 {}", cand.confidence_score),
                        if cand.confidence_score >= 80 {
                            COLOR_ACCENT_EMERALD
                        } else {
                            COLOR_ACCENT_CYAN
                        },
                    );
                    ui.monospace(format!("0x{:016X}", cand.address));
                    ui.label(format!(
                        "常态: {:.2} -> 触发: {:.2} (Δ {:+.2})",
                        cand.initial_value, cand.active_value, cand.delta
                    ));
                });

                ui.add_space(3.0);
                ui.horizontal_wrapped(|ui| {
                    if ui
                        .button(format!("小幅试改 ({})", cand.suggested_boost))
                        .on_hover_text("备份原字节后写入相对测试值，可随时撤销")
                        .clicked()
                    {
                        actions.quick_test_companion =
                            Some((cand.address, cand.suggested_boost.clone(), cand.value_type));
                    }
                    if ui
                        .button(format!("锁定 ({})", cand.suggested_boost))
                        .clicked()
                    {
                        actions.boost_radar_cand_to_apply = Some(cand.clone());
                    }
                    if ui.button("解析指针链").clicked() {
                        actions.action_anchor_addresses.push((
                            cand.address,
                            format!("{} 动态字段", app.diff_target_type.label()),
                            cand.value_type,
                            None,
                        ));
                    }
                    if ui.button("邻域观察").clicked() {
                        actions.trigger_companion_scan = Some((
                            AddressTarget::Absolute(cand.address),
                            format!("0x{:X}", cand.address),
                        ));
                    }
                });
            });
            ui.add_space(3.0);
        }
    });
}

fn render_coordinates_tab(
    app: &mut TrainerApp,
    ui: &mut egui::Ui,
    engine_type: EngineType,
    actions: &mut UiActions,
) {
    let hk_snap = hk_str(app, CaptureAction::SnapshotInitial);
    let hk_move = hk_str(app, CaptureAction::FilterDecreased);
    let hk_move2 = hk_str(app, CaptureAction::FilterIncreased);
    let hk_still = hk_str(app, CaptureAction::FilterUnchanged);
    let hk_undo = hk_str(app, CaptureAction::UndoLastScan);
    let busy = app.runtime_daemon.is_capture_busy();

    theme::card_frame().show(ui, |ui| {
        theme::section_header(
            ui,
            "角色空间坐标采集与瞬移（支持 Unity/UE4 3×f32、UE5 大世界 3×f64、2D 2×f32）",
            Some(if engine_type.prefers_double_coordinates() {
                "检测到 Unreal 引擎：UE5 默认采用双精度 3×f64 大世界坐标，已启用自动双精度探测"
            } else {
                "步骤：1) 原地站立采基准 -> 2) 走动一段距离采移动位移 -> 3) 原地站定排掉镜头与粒子干扰"
            }),
        );

        theme::sub_panel_frame().show(ui, |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.strong("坐标底层精度:");
                for prec in [
                    CoordPrecision::Auto3D,
                    CoordPrecision::Float32x3,
                    CoordPrecision::Float64x3,
                    CoordPrecision::Float32x2,
                ] {
                    if ui
                        .selectable_label(app.coord_precision == prec, prec.label())
                        .clicked()
                    {
                        actions.coord_set_precision = Some(prec);
                    }
                }
            });

            ui.add_space(4.0);
            ui.horizontal_wrapped(|ui| {
                ui.label("竖直高度轴:");
                ui.selectable_value(&mut app.coord_up_is_y, false, "Z 轴朝上 (Unreal / Source / C++)");
                ui.selectable_value(&mut app.coord_up_is_y, true, "Y 轴朝上 (Unity / Godot 3D)");
            });

            ui.add_space(6.0);
            ui.horizontal_wrapped(|ui| {
                if theme::primary_button(ui, &format!("1. 采样静止基准 ({hk_snap})"), !busy)
                    .clicked()
                {
                    actions.coord_action_baseline = true;
                }
                if theme::primary_button(
                    ui,
                    &format!("2. 移动后过滤位移 ({hk_move})"),
                    !busy && app.coord_step >= 1,
                )
                .clicked()
                {
                    actions.coord_action_active = true;
                }
                if ui
                    .add_enabled(
                        !busy && !app.coord_candidates.is_empty(),
                        egui::Button::new(format!("再次移动精筛 ({hk_move2})")),
                    )
                    .clicked()
                {
                    actions.coord_action_refine_moved = true;
                }
                if ui
                    .add_enabled(
                        !busy && !app.coord_candidates.is_empty(),
                        egui::Button::new(format!("原地静止排噪 ({hk_still})")),
                    )
                    .clicked()
                {
                    actions.coord_action_refine_still = true;
                }
                if ui
                    .add_enabled(
                        !busy && app.coord_can_undo,
                        egui::Button::new(format!("撤销上一轮 ({hk_undo})")),
                    )
                    .clicked()
                {
                    actions.coord_action_undo = true;
                }
                if ui
                    .add_enabled(!busy && app.coord_step > 0, egui::Button::new("重置"))
                    .clicked()
                {
                    actions.coord_action_reset = true;
                }
            });

            ui.add_space(4.0);
            ui.label(
                egui::RichText::new(&app.coord_status)
                    .color(COLOR_ACCENT_EMERALD)
                    .size(12.0),
            );
        });

        if app.coord_candidates.len() > 1 {
            ui.add_space(6.0);
            theme::sub_panel_frame().show(ui, |ui| {
                ui.strong(format!(
                    "候选坐标切换（共 {} 组，展示前 12 组；建议站定不动点一次“原地静止排噪”剔除镜头坐标）:",
                    app.coord_candidates.len()
                ));
                ui.horizontal_wrapped(|ui| {
                    for (idx, cand) in app.coord_candidates.iter().take(12).enumerate() {
                        let is_sel = app.coord_active_address == Some(cand.address)
                            && app.coord_active_precision == cand.precision;
                        if ui
                            .selectable_label(
                                is_sel,
                                format!(
                                    "#{} [{}] 0x{:X} (Δ={:.1})",
                                    idx + 1,
                                    cand.precision.short_tag(),
                                    cand.address,
                                    cand.displacement
                                ),
                            )
                            .clicked()
                        {
                            actions.coord_action_select_candidate = Some(idx);
                        }
                    }
                });
            });
        }

        if let Some(raw_f64) = app.coord_current_raw_f64 {
            ui.add_space(8.0);
            theme::sub_panel_frame().show(ui, |ui| {
                let prec = app.coord_active_precision;
                ui.horizontal_wrapped(|ui| {
                    ui.strong(
                        egui::RichText::new("当前角色实时坐标")
                            .color(COLOR_ACCENT_EMERALD)
                            .size(13.5),
                    );
                    theme::status_badge(ui, prec.short_tag(), COLOR_ACCENT_CYAN);
                    if let Some(addr) = app.coord_active_address {
                        ui.monospace(format!("@ 0x{:016X}", addr));
                    }
                });

                ui.add_space(4.0);
                ui.horizontal_wrapped(|ui| {
                    ui.monospace(
                        egui::RichText::new(format!("X: {:>11.2}", raw_f64[0]))
                            .color(COLOR_TEXT_PRIMARY)
                            .strong()
                            .size(14.0),
                    );
                    ui.separator();
                    ui.monospace(
                        egui::RichText::new(format!("Y: {:>11.2}", raw_f64[1]))
                            .color(if app.coord_up_is_y {
                                COLOR_ACCENT_CYAN
                            } else {
                                COLOR_TEXT_PRIMARY
                            })
                            .strong()
                            .size(14.0),
                    );
                    if prec != CoordPrecision::Float32x2 {
                        ui.separator();
                        ui.monospace(
                            egui::RichText::new(format!("Z: {:>11.2}", raw_f64[2]))
                                .color(if app.coord_up_is_y {
                                    COLOR_TEXT_PRIMARY
                                } else {
                                    COLOR_ACCENT_CYAN
                                })
                                .strong()
                                .size(14.0),
                        );
                    }
                });

                ui.separator();

                let axis_vt = if prec == CoordPrecision::Float64x3 {
                    ValueType::Float64
                } else {
                    ValueType::Float32
                };
                let stride = axis_vt.byte_size() as u64;

                ui.horizontal_wrapped(|ui| {
                    if theme::primary_button(ui, "解析基址指针链", true).clicked() {
                        actions.coord_action_anchor = true;
                    }
                    let (height_label, height_idx) =
                        if app.coord_up_is_y || prec == CoordPrecision::Float32x2 {
                            ("锁定高度 (Y轴)", 1usize)
                        } else {
                            ("锁定高度 (Z轴)", 2usize)
                        };
                    if ui.button(height_label).clicked()
                        && let Some(addr) = app.coord_active_address
                    {
                        actions.action_anchor_addresses.push((
                            addr + (height_idx as u64) * stride,
                            format!("玩家{height_label}"),
                            axis_vt,
                            Some(format!("{:.2}", raw_f64[height_idx])),
                        ));
                    }

                    for (delta, lbl) in [(5.0_f64, "高度 +5"), (30.0_f64, "高度 +30"), (-5.0_f64, "高度 -5")]
                    {
                        if ui.button(lbl).clicked() {
                            let mut next = raw_f64;
                            next[height_idx] += delta;
                            actions.coord_action_teleport_f64 = Some(next);
                        }
                    }
                });

                ui.separator();

                ui.horizontal_wrapped(|ui| {
                    ui.label("路标名称:");
                    ui.add(
                        egui::TextEdit::singleline(&mut app.waypoint_name_input)
                            .desired_width(140.0)
                            .hint_text("自定义传送点..."),
                    );
                    if ui.button("保存当前位置").clicked() {
                        actions.coord_action_save_waypoint = true;
                    }
                });

                if !app.saved_waypoints.is_empty() {
                    ui.add_space(4.0);
                    ui.strong(format!("已存路标 ({} 个):", app.saved_waypoints.len()));
                    for (wp_idx, wp) in app.saved_waypoints.iter().enumerate() {
                        let c = wp.effective_f64();
                        ui.horizontal_wrapped(|ui| {
                            ui.strong(&wp.name);
                            ui.monospace(format!("({:.2}, {:.2}, {:.2})", c[0], c[1], c[2]));
                            if ui.button("瞬移至此").clicked() {
                                actions.coord_action_teleport_f64 = Some(c);
                            }
                            if ui.button("删除").clicked() {
                                actions.coord_action_delete_waypoint = Some(wp_idx);
                            }
                        });
                    }
                }
            });
        }
    });
}

fn render_collapsible_quick_assist(
    app: &mut TrainerApp,
    ui: &mut egui::Ui,
    actions: &mut UiActions,
) {
    let has_active_assist =
        app.speedhack_active || app.guardian_enabled || !app.cave_hooks.is_empty();
    let header_summary = format!(
        "附加辅助控制（变速齿轮: {} | 血量自动守护: {}）",
        if app.speedhack_active {
            format!("{:.1}x 生效中", app.speedhack_speed)
        } else {
            String::from("未启用")
        },
        if app.guardian_enabled {
            "守护运行中"
        } else if app.guardian_configured {
            "已绑定待启用"
        } else {
            "未绑定"
        }
    );

    theme::card_frame().show(ui, |ui| {
        egui::CollapsingHeader::new(
            egui::RichText::new(header_summary)
                .color(if has_active_assist {
                    COLOR_ACCENT_EMERALD
                } else {
                    COLOR_TEXT_SECONDARY
                })
                .strong(),
        )
        .default_open(has_active_assist)
        .show(ui, |ui| {
            let is_x64 = app
                .details
                .as_ref()
                .is_some_and(|d| d.identity.architecture == trainer_core::Architecture::X64);

            ui.horizontal_wrapped(|ui| {
                ui.label("时间倍率 (F5~F8):");
                let btn_text = if app.speedhack_active {
                    "断开变速"
                } else {
                    "注入并连接"
                };
                if theme::primary_button(ui, btn_text, is_x64 || app.speedhack_active)
                    .on_disabled_hover_text("SpeedHack 代理 DLL 当前仅支持 x64 目标进程")
                    .clicked()
                {
                    actions.action_toggle_speedhack = true;
                }
                if !is_x64 {
                    theme::status_badge(ui, "仅支持 x64", COLOR_ACCENT_AMBER);
                }
                let mut sp = app.speedhack_speed;
                if ui
                    .add_enabled(
                        is_x64 || app.speedhack_active,
                        egui::Slider::new(&mut sp, 0.1..=10.0)
                            .logarithmic(true)
                            .text("倍速"),
                    )
                    .changed()
                {
                    actions.action_set_speed = Some(sp);
                }
                for (val, label) in [
                    (0.5, "0.5x"),
                    (1.0, "1.0x"),
                    (2.0, "2.0x"),
                    (5.0, "5.0x"),
                    (0.0, "暂停"),
                ] {
                    if ui
                        .add_enabled(is_x64 || app.speedhack_active, egui::Button::new(label))
                        .clicked()
                    {
                        actions.action_set_speed = Some(val);
                    }
                }
            });

            ui.separator();

            ui.horizontal_wrapped(|ui| {
                ui.label("血量守护 (F2):");
                let mut enabled = app.guardian_enabled;
                let can_enable = app.guardian_configured;
                if ui
                    .add_enabled(
                        can_enable || enabled,
                        egui::Checkbox::new(&mut enabled, "开启血量阈值监测与受击回填"),
                    )
                    .on_disabled_hover_text("请先在上方候选列表中点击“设为血量守护”绑定目标地址")
                    .changed()
                {
                    app.guardian_enabled = enabled;
                    app.guardian_status = if enabled {
                        String::from("运行中：监测血量阈值并自动回填数值")
                    } else {
                        String::from("已停用血量自动回填")
                    };
                }
                ui.label(
                    egui::RichText::new(if !app.guardian_configured {
                        "尚未绑定血量目标（在候选行点击“设为血量守护”即可绑定）"
                    } else {
                        app.guardian_status.as_str()
                    })
                    .color(COLOR_TEXT_MUTED)
                    .size(11.5),
                );
            });

            if !app.cave_hooks.is_empty() {
                ui.separator();
                ui.horizontal_wrapped(|ui| {
                    ui.label("指令挂钩:");
                    for (idx, item) in app.cave_hooks.iter().enumerate() {
                        let label = if item.hook.is_applied {
                            format!("[已生效] #{} {}", item.id, item.description)
                        } else {
                            format!("[未激活] #{} {}", item.id, item.description)
                        };
                        if ui.button(label).clicked() {
                            actions.action_toggle_hook = Some(idx);
                        }
                    }
                });
            }
        });
    });

    let _ = COLOR_ACCENT_ROSE;
}
