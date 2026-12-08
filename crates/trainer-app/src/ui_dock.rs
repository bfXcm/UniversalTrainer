use crate::TrainerApp;
use crate::theme::{
    self, COLOR_ACCENT_CYAN, COLOR_ACCENT_EMERALD, COLOR_ACCENT_ROSE, COLOR_TEXT_MUTED,
    COLOR_TEXT_SECONDARY,
};
use crate::ui_actions::UiActions;
use eframe::egui;
use trainer_core::{AddressTarget, Hotkey, InferredSemantic, ValueType};

/// 底部可折叠、可拖拽高度的停靠面板：统一承载“监视与锁定表格”与“邻域结构观察”
pub fn render_bottom_dock(app: &mut TrainerApp, ui: &mut egui::Ui, actions: &mut UiActions) {
    if app.details.is_none() {
        return;
    }

    let watch_count = app.watch_entries.len();
    let comp_count = app.companion_results.len();
    let backup_count = app.write_backups.len();

    if !app.bottom_dock_open {
        egui::Panel::bottom("bottom_dock_collapsed")
            .min_size(28.0)
            .frame(
                egui::Frame::new()
                    .fill(theme::COLOR_BG_PANEL)
                    .stroke(egui::Stroke::new(1.0, theme::COLOR_BORDER_DEFAULT))
                    .inner_margin(egui::Margin::symmetric(10, 4)),
            )
            .show(ui, |ui| {
                egui::Sides::new().show(
                    ui,
                    |ui| {
                        if ui.button("展开底部监视面板").clicked() {
                            app.bottom_dock_open = true;
                        }
                        ui.separator();
                        ui.add(
                            egui::Label::new(
                                egui::RichText::new(format!(
                                    "监视与锁定: {watch_count} 项 | 邻域结构观察: {comp_count} 项"
                                ))
                                .color(COLOR_TEXT_SECONDARY)
                                .size(12.0),
                            )
                            .truncate(),
                        );
                    },
                    |_| {},
                );
            });
        return;
    }

    egui::Panel::bottom("bottom_dock")
        .resizable(true)
        .default_size(190.0)
        .size_range(120.0..=360.0)
        .frame(
            egui::Frame::new()
                .fill(theme::COLOR_BG_PANEL)
                .stroke(egui::Stroke::new(1.0, theme::COLOR_BORDER_DEFAULT))
                .inner_margin(egui::Margin::symmetric(10, 6)),
        )
        .show(ui, |ui| {
            let cur_tab = app.bottom_dock_tab;
            let mut next_tab = cur_tab;
            egui::Sides::new().show(
                ui,
                |ui| {
                    if theme::tab_button(ui, cur_tab == 0, &format!("监视与锁定 ({watch_count})"))
                        .clicked()
                    {
                        next_tab = 0;
                    }
                    if theme::tab_button(ui, cur_tab == 1, &format!("邻域结构观察 ({comp_count})"))
                        .clicked()
                    {
                        next_tab = 1;
                    }
                },
                |ui| {
                    if ui
                        .button("收起")
                        .on_hover_text("折叠底部停靠面板以扩大主工作区")
                        .clicked()
                    {
                        app.bottom_dock_open = false;
                    }
                    if cur_tab == 0 {
                        let add_label = if app.show_manual_add_bar {
                            "取消添加"
                        } else {
                            "手动添加地址"
                        };
                        if ui.button(add_label).clicked() {
                            app.show_manual_add_bar = !app.show_manual_add_bar;
                        }
                    } else if !app.companion_results.is_empty() && ui.button("清空列表").clicked()
                    {
                        actions.clear_companion_results = true;
                    }
                    if backup_count > 0
                        && ui
                            .button(format!("撤销试改 ({backup_count})"))
                            .on_hover_text("按后进先出顺序恢复试改前的原始内存字节")
                            .clicked()
                    {
                        actions.revert_last_quick_write = true;
                    }
                },
            );
            app.bottom_dock_tab = next_tab;

            if app.bottom_dock_tab == 0 && app.show_manual_add_bar {
                ui.add_space(4.0);
                theme::sub_panel_frame().show(ui, |ui| {
                    ui.horizontal_wrapped(|ui| {
                        ui.label("地址/指针链:");
                        ui.add(
                            egui::TextEdit::singleline(&mut app.manual_watch_addr)
                                .desired_width(210.0)
                                .hint_text("0x地址 或 Game.exe+0x100 -> +0x20"),
                        );
                        ui.label("描述:");
                        ui.add(
                            egui::TextEdit::singleline(&mut app.manual_watch_desc)
                                .desired_width(110.0)
                                .hint_text("如 生命值"),
                        );
                        egui::ComboBox::from_id_salt("manual_watch_type")
                            .width(86.0)
                            .selected_text(app.manual_watch_type.short_name())
                            .show_ui(ui, |ui| {
                                for vt in ValueType::ALL {
                                    if ui
                                        .selectable_label(
                                            app.manual_watch_type == vt,
                                            vt.display_label(),
                                        )
                                        .clicked()
                                    {
                                        app.manual_watch_type = vt;
                                    }
                                }
                            });
                        if theme::primary_button(ui, "添加到列表", true).clicked() {
                            actions.add_manual_watch = true;
                        }
                    });
                });
            }

            ui.separator();

            if app.bottom_dock_tab == 0 {
                render_watch_table(app, ui, actions);
            } else {
                render_companion_results(app, ui, actions);
            }
        });
}

fn render_watch_table(app: &mut TrainerApp, ui: &mut egui::Ui, actions: &mut UiActions) {
    if app.watch_entries.is_empty() {
        ui.add_space(6.0);
        ui.label(
            egui::RichText::new(
                "当前暂无监视与锁定项。在上方采集结果中点击“锁定”或通过右上角“手动添加地址”加入条目。",
            )
            .color(COLOR_TEXT_MUTED)
            .size(12.0),
        );
        return;
    }

    egui::ScrollArea::both()
        .id_salt("bottom_dock_watch_scroll")
        .auto_shrink([false, false])
        .scroll_bar_visibility(egui::scroll_area::ScrollBarVisibility::AlwaysVisible)
        .show(ui, |ui| {
            egui::Grid::new("watch_list_table")
                .striped(true)
                .num_columns(8)
                .spacing([8.0, 4.0])
                .show(ui, |ui| {
                    for hdr in [
                        "锁定",
                        "描述",
                        "地址 / 指针链",
                        "类型",
                        "实时值",
                        "写入 / 锁定值",
                        "热键",
                        "操作",
                    ] {
                        ui.label(
                            egui::RichText::new(hdr)
                                .color(COLOR_TEXT_MUTED)
                                .strong()
                                .size(11.5),
                        );
                    }
                    ui.end_row();

                    for item in &mut app.watch_entries {
                        let id = item.id;

                        ui.checkbox(&mut item.frozen, format!("#{id}"));

                        ui.add(
                            egui::TextEdit::singleline(&mut item.description)
                                .desired_width(115.0)
                                .clip_text(true),
                        );

                        match &item.target {
                            AddressTarget::Dynamic(path) => {
                                let full = path.to_string();
                                ui.add_sized(
                                    [170.0, 20.0],
                                    egui::Label::new(
                                        egui::RichText::new(&full)
                                            .monospace()
                                            .color(COLOR_ACCENT_EMERALD)
                                            .size(11.5),
                                    )
                                    .truncate(),
                                )
                                .on_hover_text(format!("动态指针链: {full}"));
                            }
                            AddressTarget::Absolute(addr) => {
                                ui.monospace(format!("0x{:016X}", addr));
                            }
                        }

                        ui.label(
                            egui::RichText::new(item.value_type.short_name())
                                .color(COLOR_TEXT_SECONDARY)
                                .size(11.5),
                        )
                        .on_hover_text(item.value_type.display_label());

                        ui.add_sized(
                            [72.0, 20.0],
                            egui::Label::new(
                                egui::RichText::new(item.current_value.as_deref().unwrap_or("?"))
                                    .monospace()
                                    .color(COLOR_ACCENT_CYAN)
                                    .strong(),
                            )
                            .truncate(),
                        );

                        ui.horizontal(|ui| {
                            let mut fv = item.freeze_value.clone().unwrap_or_default();
                            let edit = ui.add(
                                egui::TextEdit::singleline(&mut fv)
                                    .desired_width(72.0)
                                    .hint_text("数值"),
                            );
                            if edit.changed() {
                                item.freeze_value = Some(fv);
                            }
                            if (edit.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)))
                                || ui
                                    .button("写入")
                                    .on_hover_text("立即将该值单次写入目标进程内存")
                                    .clicked()
                            {
                                actions.write_watch_id = Some(id);
                            }
                        });

                        egui::ComboBox::from_id_salt(format!("hk_combo_{id}"))
                            .width(74.0)
                            .selected_text(
                                item.hotkey
                                    .map(|h| h.to_string())
                                    .unwrap_or_else(|| String::from("无")),
                            )
                            .show_ui(ui, |ui| {
                                if ui.selectable_label(item.hotkey.is_none(), "无").clicked() {
                                    item.hotkey = None;
                                }
                                for digit in [1u8, 2, 4, 5, 6, 7, 8, 9] {
                                    if let Some(hk) = Hotkey::numpad(digit) {
                                        let is_sel = item.hotkey == Some(hk);
                                        if ui.selectable_label(is_sel, hk.to_string()).clicked() {
                                            item.hotkey = Some(hk);
                                        }
                                    }
                                }
                                for f in [1u8, 3, 4] {
                                    if let Some(hk) = Hotkey::f_key(f) {
                                        let is_sel = item.hotkey == Some(hk);
                                        if ui.selectable_label(is_sel, hk.to_string()).clicked() {
                                            item.hotkey = Some(hk);
                                        }
                                    }
                                }
                            });

                        ui.horizontal(|ui| {
                            if ui
                                .button("守护")
                                .on_hover_text("将此项绑定为生命守护 (God Mode Guardian) 目标")
                                .clicked()
                            {
                                actions.bind_guardian_target = Some((
                                    item.target.clone(),
                                    item.value_type,
                                    item.current_value.clone(),
                                    item.description.clone(),
                                ));
                            }
                            if matches!(item.target, AddressTarget::Absolute(_))
                                && ui
                                    .button("指针")
                                    .on_hover_text("逆向扫描以模块为根的多级指针链")
                                    .clicked()
                            {
                                actions.action_anchor_entry = Some(id);
                            }
                            if ui
                                .button("邻域")
                                .on_hover_text("观察此地址 [-0x200 ~ +0x400] 相邻结构体字段")
                                .clicked()
                            {
                                actions.trigger_companion_scan =
                                    Some((item.target.clone(), item.description.clone()));
                            }
                            if ui.button("移除").clicked() {
                                actions.remove_watch_id = Some(id);
                            }
                        });

                        ui.end_row();
                    }
                });
        });
}

fn render_companion_results(app: &mut TrainerApp, ui: &mut egui::Ui, actions: &mut UiActions) {
    if app.companion_results.is_empty() {
        ui.add_space(6.0);
        ui.label(
            egui::RichText::new(&app.companion_status)
                .color(COLOR_TEXT_MUTED)
                .size(12.0),
        );
        return;
    }

    ui.add(
        egui::Label::new(
            egui::RichText::new(format!(
                "锚点: {} | {}",
                app.companion_anchor_desc, app.companion_status
            ))
            .color(COLOR_TEXT_SECONDARY)
            .size(11.5),
        )
        .truncate(),
    );
    ui.add_space(4.0);

    egui::ScrollArea::vertical()
        .id_salt("bottom_dock_companion_scroll")
        .auto_shrink([false, false])
        .scroll_bar_visibility(egui::scroll_area::ScrollBarVisibility::AlwaysVisible)
        .show(ui, |ui| {
            for cand in &app.companion_results {
                theme::item_row_frame().show(ui, |ui| {
                    let badge_color = match cand.inferred_semantic {
                        InferredSemantic::AdjacentCap => COLOR_ACCENT_EMERALD,
                        InferredSemantic::MovementSpeed | InferredSemantic::JumpVelocity => {
                            COLOR_ACCENT_CYAN
                        }
                        InferredSemantic::StatMultiplier => COLOR_ACCENT_EMERALD,
                        InferredSemantic::CoordinateXYZ | InferredSemantic::ResourcePool => {
                            COLOR_ACCENT_ROSE
                        }
                        InferredSemantic::CombatStat => COLOR_ACCENT_CYAN,
                        InferredSemantic::GenericNumeric => COLOR_TEXT_MUTED,
                    };

                    ui.horizontal_wrapped(|ui| {
                        theme::status_badge(ui, cand.inferred_semantic.short_badge(), badge_color);
                        ui.monospace(
                            egui::RichText::new(format!("{:+05X}", cand.offset_from_anchor))
                                .color(COLOR_ACCENT_CYAN),
                        );
                        ui.monospace(format!("0x{:016X}", cand.address));
                        ui.label(cand.value_type.short_name());
                        ui.label(
                            egui::RichText::new(format!("当前: {}", cand.current_value))
                                .color(COLOR_ACCENT_CYAN)
                                .strong(),
                        );
                        ui.label(
                            egui::RichText::new(format!("结构评分 {}", cand.confidence_score))
                                .color(COLOR_TEXT_MUTED)
                                .size(11.5),
                        )
                        .on_hover_text(&cand.description);

                        if ui
                            .button(format!("小幅试改 ({})", cand.suggested_boost_value))
                            .on_hover_text("备份原字节后写入温和相对测试值，可随时多步撤销")
                            .clicked()
                        {
                            actions.quick_test_companion = Some((
                                cand.address,
                                cand.suggested_boost_value.clone(),
                                cand.value_type,
                            ));
                        }
                        if ui.button("加入监视表").clicked() {
                            actions.add_companion_watch = Some(cand.clone());
                        }
                    });
                });
                ui.add_space(3.0);
            }
        });
}

/// 最底部状态条：使用 egui::Sides + truncate 保证窄窗下左右文字永不重叠
pub fn render_status_footer(app: &TrainerApp, ui: &mut egui::Ui) {
    egui::Panel::bottom("status_footer")
        .min_size(24.0)
        .frame(
            egui::Frame::new()
                .fill(theme::COLOR_BG_PANEL)
                .stroke(egui::Stroke::new(1.0, theme::COLOR_BORDER_SUBTLE))
                .inner_margin(egui::Margin::symmetric(10, 3)),
        )
        .show(ui, |ui| {
            egui::Sides::new().show(
                ui,
                |ui| {
                    let left_text = if app.rebind_status.is_empty() {
                        app.status.clone()
                    } else {
                        format!("{} | {}", app.status, app.rebind_status)
                    };
                    ui.add(
                        egui::Label::new(
                            egui::RichText::new(&left_text)
                                .color(COLOR_TEXT_SECONDARY)
                                .size(11.5),
                        )
                        .truncate(),
                    )
                    .on_hover_text(&left_text);
                },
                |ui| {
                    let right_full = format!(
                        "守护: {} | 热键: {}",
                        app.freeze_daemon_status, app.hotkey_status
                    );
                    let right_compact = if app.hotkey_status.contains("冲突") {
                        format!("守护: {} | [热键冲突]", app.freeze_daemon_status)
                    } else {
                        format!("守护: {} | 热键就绪", app.freeze_daemon_status)
                    };
                    ui.add(
                        egui::Label::new(
                            egui::RichText::new(&right_compact)
                                .color(COLOR_TEXT_MUTED)
                                .size(11.5),
                        )
                        .truncate(),
                    )
                    .on_hover_text(&right_full);
                },
            );
        });
}
