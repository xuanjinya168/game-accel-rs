use crate::icons;
use crate::theme::{FONT_BODY, FONT_SM, FONT_SUB, FONT_XS, ThemePalette};
use crate::widgets::{
    accent_chip_btn, aligned_row, card_frame, chip_btn, elide_text, modal_dialog, pill,
    primary_btn, primary_btn_width, soft_btn, soft_btn_width, styled_input, styled_multiline,
};
use crate::{ConnState, GameAccelApp, NodeEditorState, ProbeState};
use chrono::Local;
use eframe::egui::{
    self, Align, CornerRadius, FontId, Frame, Layout, Margin, RichText, ScrollArea, Sense, Stroke,
    Vec2,
};
use protocol::share::{NodeProfile, NodeProtocol, parse_import_text};

#[derive(Default)]
pub(crate) struct NodesUiState {
    pub(crate) editor: Option<NodeEditorState>,
    pub(crate) import_panel_open: bool,
    pub(crate) import_text: String,
    pub(crate) sub_panel_open: bool,
    pub(crate) sub_url_input: String,
    pub(crate) sub_loading: bool,
    /// 订阅管理里点了「删除」、还没确认的订阅 URL。
    pub(crate) sub_delete_confirm: Option<String>,
}

enum NodeCardAction {
    None,
    Select,
    Delete,
    Probe,
    Edit,
    Share,
}

impl GameAccelApp {
    pub(super) fn render_nodes(&mut self, ui: &mut egui::Ui, p: ThemePalette) {
        self.render_nodes_toolbar(ui, p);
        ui.add_space(6.0);

        let ctx = ui.ctx().clone();
        self.render_import_modal(&ctx, p);
        self.render_subscription_modal(&ctx, p);
        self.render_node_editor_modal(&ctx, p);

        if self.cfg.nodes.is_empty() {
            self.render_nodes_empty_state(ui, p);
            return;
        }

        // 节点列表卡片（整张卡片一点就选中；当前已连接时会热重连）
        let nodes = self.cfg.nodes.clone();
        let modal_open = self.nodes_ui.editor.is_some()
            || self.nodes_ui.import_panel_open
            || self.nodes_ui.sub_panel_open;
        let mut select_id: Option<String> = None;
        let mut delete_id: Option<String> = None;
        let mut probe_node: Option<NodeProfile> = None;
        let mut edit_node: Option<NodeProfile> = None;
        let mut share_node: Option<NodeProfile> = None;

        ScrollArea::vertical().show(ui, |ui| {
            for node in &nodes {
                match self.render_node_card(ui, node, modal_open, p) {
                    NodeCardAction::None => {}
                    NodeCardAction::Select => select_id = Some(node.id.clone()),
                    NodeCardAction::Delete => delete_id = Some(node.id.clone()),
                    NodeCardAction::Probe => probe_node = Some(node.clone()),
                    NodeCardAction::Edit => edit_node = Some(node.clone()),
                    NodeCardAction::Share => share_node = Some(node.clone()),
                }
                ui.add_space(8.0);
            }
        });

        if let Some(id) = select_id {
            self.switch_active_node(id);
        }
        if let Some(id) = delete_id {
            self.delete_node(&id);
        }
        if let Some(n) = probe_node {
            self.probe_single_node(n);
        }
        if let Some(n) = edit_node {
            self.nodes_ui.editor = Some(NodeEditorState::from_node(&n));
            self.nodes_ui.import_panel_open = false;
            self.nodes_ui.sub_panel_open = false;
        }
        if let Some(n) = share_node {
            ui.ctx().copy_text(n.to_share_uri());
            self.show_toast(format!("已复制「{}」的分享链接", n.name));
        }
    }

    fn render_nodes_toolbar(&mut self, ui: &mut egui::Ui, p: ThemePalette) {
        // 统一的顶部操作工具条（锁定高度 32px；导出从设置挪到这里）
        aligned_row(ui, 32.0, |ui| {
            ui.spacing_mut().item_spacing.x = 8.0;
            if primary_btn(ui, "+ 新建节点", p).clicked() {
                self.nodes_ui.editor = Some(NodeEditorState::new_blank());
                self.nodes_ui.import_panel_open = false;
                self.nodes_ui.sub_panel_open = false;
            }
            if soft_btn(ui, "导入链接", p).clicked() {
                self.nodes_ui.import_panel_open = !self.nodes_ui.import_panel_open;
                self.nodes_ui.sub_panel_open = false;
                self.nodes_ui.editor = None;
            }
            if soft_btn(ui, "订阅管理", p).clicked() {
                self.nodes_ui.sub_panel_open = !self.nodes_ui.sub_panel_open;
                self.nodes_ui.import_panel_open = false;
                self.nodes_ui.editor = None;
                self.nodes_ui.sub_delete_confirm = None;
            }
            ui.add_enabled_ui(!self.cfg.nodes.is_empty(), |ui| {
                if soft_btn(ui, "全部测速", p).clicked() {
                    self.probe_all_nodes();
                }
            });

            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                ui.add_enabled_ui(!self.cfg.nodes.is_empty(), |ui| {
                    if soft_btn(ui, "导出全部", p).clicked() {
                        let all_uris = self
                            .cfg
                            .nodes
                            .iter()
                            .map(|n| n.to_share_uri())
                            .collect::<Vec<_>>()
                            .join("\n");
                        ui.ctx().copy_text(all_uris);
                        self.show_toast(format!(
                            "已导出 {} 个节点的分享链接",
                            self.cfg.nodes.len()
                        ));
                    }
                });
            });
        });
    }

    fn render_import_modal(&mut self, ctx: &egui::Context, p: ThemePalette) {
        if !self.nodes_ui.import_panel_open {
            return;
        }
        let mut close_import = false;
        let mut do_import = false;
        let dismissed = modal_dialog(
            ctx,
            "import_nodes_modal",
            "导入节点链接",
            460.0,
            p,
            |ui| {
                styled_multiline(
                    ui,
                    &mut self.nodes_ui.import_text,
                    "粘贴 gacl://、hysteria2://、anytls:// 分享链接（支持多行）、Base64 订阅或 JSON…",
                    5,
                    p,
                );
                ui.add_space(14.0);
                aligned_row(ui, 30.0, |ui| {
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if primary_btn(ui, "导入", p).clicked() {
                            do_import = true;
                        }
                        if soft_btn(ui, "取消", p).clicked() {
                            close_import = true;
                        }
                    });
                });
            },
        );
        if do_import {
            match parse_import_text(&self.nodes_ui.import_text) {
                Ok(nodes) => {
                    let total = nodes.len();
                    let report = self.merge_imported_nodes(nodes, None);
                    self.nodes_ui.import_text.clear();
                    self.nodes_ui.import_panel_open = false;
                    self.show_toast(format!(
                        "导入成功：解析 {total} 个节点（新增 {}）",
                        report.added
                    ));
                }
                Err(e) => {
                    self.show_toast(format!("导入失败: {e:#}"));
                }
            }
        } else if dismissed || close_import {
            self.nodes_ui.import_panel_open = false;
        }
    }

    fn render_subscription_modal(&mut self, ctx: &egui::Context, p: ThemePalette) {
        if !self.nodes_ui.sub_panel_open {
            return;
        }
        let mut fetch_url: Option<String> = None;
        let mut delete_url: Option<String> = None;
        let mut close_sub = false;
        let sub_loading = self.nodes_ui.sub_loading;
        let confirm_delete = self.nodes_ui.sub_delete_confirm.clone();
        let dismissed = modal_dialog(ctx, "sub_url_modal", "订阅管理", 480.0, p, |ui| {
            aligned_row(ui, 32.0, |ui| {
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    ui.add_enabled_ui(!sub_loading, |ui| {
                        let lbl = if sub_loading {
                            "同步中…"
                        } else {
                            "同步订阅"
                        };
                        if primary_btn(ui, lbl, p).clicked() {
                            fetch_url = Some(self.nodes_ui.sub_url_input.clone());
                        }
                    });
                    let w = ui.available_width().max(200.0);
                    styled_input(
                        ui,
                        &mut self.nodes_ui.sub_url_input,
                        "https://panel.example.com:9090/sub/token",
                        w,
                        false,
                        p,
                    );
                });
            });
            if !self.cfg.subscriptions.is_empty() {
                ui.add_space(10.0);
                ui.label(
                    RichText::new("已保存订阅")
                        .size(FONT_XS)
                        .color(p.text_muted),
                );
                ui.add_space(4.0);
                ScrollArea::vertical()
                    .id_salt("sub_list_scroll")
                    .max_height(196.0)
                    .auto_shrink([false, true])
                    .show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        for sub in &self.cfg.subscriptions {
                            aligned_row(ui, 28.0, |ui| {
                                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                    // 删除要点两次：订阅 URL 里带着 token，误点一次就找不回来了。
                                    let confirming =
                                        confirm_delete.as_deref() == Some(sub.url.as_str());
                                    let del_lbl = if confirming {
                                        "确认删除?"
                                    } else {
                                        "删除"
                                    };
                                    if chip_btn(ui, del_lbl, p, true).clicked() {
                                        if confirming {
                                            delete_url = Some(sub.url.clone());
                                        } else {
                                            self.nodes_ui.sub_delete_confirm =
                                                Some(sub.url.clone());
                                        }
                                    }
                                    ui.add_enabled_ui(!sub_loading, |ui| {
                                        if chip_btn(ui, "刷新", p, false).clicked() {
                                            fetch_url = Some(sub.url.clone());
                                        }
                                    });
                                    let max_w = ui.available_width().max(80.0);
                                    let raw = format!(
                                        "{} · {} ({})",
                                        sub.name,
                                        sub.url,
                                        sub.last_updated.as_deref().unwrap_or("-")
                                    );
                                    let shown =
                                        elide_text(ui, &raw, FontId::proportional(FONT_SM), max_w);
                                    ui.with_layout(Layout::left_to_right(Align::Center), |ui| {
                                        ui.label(
                                            RichText::new(shown)
                                                .size(FONT_SM)
                                                .color(p.text_secondary),
                                        );
                                    });
                                });
                            });
                            if let Some(meta) = format_subscription_meta(sub) {
                                ui.label(RichText::new(meta).size(FONT_XS).color(p.text_muted));
                            }
                        }
                    });
            }
            ui.add_space(12.0);
            aligned_row(ui, 30.0, |ui| {
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if soft_btn(ui, "关闭", p).clicked() {
                        close_sub = true;
                    }
                });
            });
        });
        if let Some(url) = delete_url {
            self.delete_subscription(&url);
        }
        if let Some(url) = fetch_url {
            self.fetch_subscription(url);
        }
        if dismissed || close_sub {
            self.nodes_ui.sub_panel_open = false;
            self.nodes_ui.sub_delete_confirm = None;
        }
    }

    fn render_node_editor_modal(&mut self, ctx: &egui::Context, p: ThemePalette) {
        let mut editor_save: Option<NodeProfile> = None;
        let mut editor_cancel = false;
        if let Some(ed) = &mut self.nodes_ui.editor {
            let title = if ed.editing_id.is_some() {
                "编辑节点"
            } else {
                "新建节点"
            };
            let dismissed = modal_dialog(ctx, "node_editor_modal", title, 460.0, p, |ui| {
                egui::Grid::new("node_editor_grid")
                    .num_columns(2)
                    .spacing([14.0, 10.0])
                    .show(ui, |ui| {
                        ui.label(
                            RichText::new("协议")
                                .size(FONT_BODY)
                                .color(p.text_secondary),
                        );
                        ui.horizontal(|ui| {
                            if accent_chip_btn(ui, "GACL", p, ed.protocol == NodeProtocol::Gacl)
                                .clicked()
                            {
                                ed.protocol = NodeProtocol::Gacl;
                                ed.error = None;
                            }
                            if accent_chip_btn(
                                ui,
                                "Hysteria2",
                                p,
                                ed.protocol == NodeProtocol::Hysteria2,
                            )
                            .clicked()
                            {
                                ed.protocol = NodeProtocol::Hysteria2;
                                ed.game_dup = false;
                                ed.error = None;
                            }
                            if accent_chip_btn(
                                ui,
                                "AnyTLS (TCP)",
                                p,
                                ed.protocol == NodeProtocol::AnyTls,
                            )
                            .clicked()
                            {
                                ed.protocol = NodeProtocol::AnyTls;
                                ed.game_dup = false;
                                ed.brutal_mbps = "0".to_string();
                                ed.error = None;
                            }
                        });
                        ui.end_row();

                        ui.label(
                            RichText::new("名称")
                                .size(FONT_BODY)
                                .color(p.text_secondary),
                        );
                        styled_input(ui, &mut ed.name, "例如：香港 BGP 专线", 310.0, false, p);
                        ui.end_row();

                        ui.label(
                            RichText::new("服务器地址")
                                .size(FONT_BODY)
                                .color(p.text_secondary),
                        );
                        if styled_input(ui, &mut ed.server, "hk1.example.com:8443", 310.0, false, p)
                            .changed()
                        {
                            ed.error = None;
                        }
                        ui.end_row();

                        ui.label(
                            RichText::new("SNI 域名")
                                .size(FONT_BODY)
                                .color(p.text_secondary),
                        );
                        styled_input(ui, &mut ed.sni, "留空默认与服务器域名相同", 310.0, false, p);
                        ui.end_row();

                        ui.label(
                            RichText::new("连接密钥")
                                .size(FONT_BODY)
                                .color(p.text_secondary),
                        );
                        ui.allocate_ui_with_layout(
                            Vec2::new(310.0, 30.0),
                            Layout::left_to_right(Align::Center),
                            |ui| {
                                if styled_input(
                                    ui,
                                    &mut ed.token,
                                    "粘贴鉴权 Token",
                                    254.0,
                                    !ed.show_token,
                                    p,
                                )
                                .changed()
                                {
                                    ed.error = None;
                                }
                                let lbl = if ed.show_token { "隐藏" } else { "显示" };
                                if chip_btn(ui, lbl, p, false).clicked() {
                                    ed.show_token = !ed.show_token;
                                }
                            },
                        );
                        ui.end_row();

                        if !ed.protocol.is_tcp() {
                            ui.label(
                                RichText::new("Brutal 速率")
                                    .size(FONT_BODY)
                                    .color(p.text_secondary),
                            );
                            if styled_input(
                                ui,
                                &mut ed.brutal_mbps,
                                "0 (默认 BBR，单位 Mbps)",
                                310.0,
                                false,
                                p,
                            )
                            .changed()
                            {
                                ed.error = None;
                            }
                            ui.end_row();
                        }
                    });

                if let Some(err) = &ed.error {
                    ui.add_space(8.0);
                    ui.label(RichText::new(err).size(FONT_SM).color(p.danger_text));
                }

                ui.add_space(12.0);
                aligned_row(ui, 24.0, |ui| {
                    if ed.protocol == NodeProtocol::Gacl {
                        icons::pill_toggle(ui, &mut ed.game_dup, p);
                        ui.label(
                            RichText::new("UDP 小包自适应双发")
                                .size(FONT_BODY)
                                .color(p.text_primary),
                        );
                        ui.add_space(16.0);
                    }
                    icons::pill_toggle(ui, &mut ed.insecure, p);
                    ui.label(
                        RichText::new("跳过证书校验")
                            .size(FONT_BODY)
                            .color(p.text_secondary),
                    );
                });
                ui.add_space(14.0);
                aligned_row(ui, 30.0, |ui| {
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if primary_btn(ui, "保存", p).clicked() {
                            match validate_node_editor(
                                ed.protocol,
                                &ed.server,
                                &ed.token,
                                &ed.brutal_mbps,
                            ) {
                                Ok(fields) => {
                                    let id = ed.editing_id.clone().unwrap_or_else(|| {
                                        format!("node-{}", Local::now().timestamp_millis())
                                    });
                                    let name = if ed.name.trim().is_empty() {
                                        format!("节点 {}", fields.server)
                                    } else {
                                        ed.name.trim().to_string()
                                    };
                                    let sni = if ed.sni.trim().is_empty() {
                                        fields
                                            .server
                                            .rsplit_once(':')
                                            .map(|(h, _)| h.trim_matches(['[', ']']).to_string())
                                            .unwrap_or_else(|| fields.server.clone())
                                    } else {
                                        ed.sni.trim().to_string()
                                    };
                                    ed.error = None;
                                    editor_save = Some(NodeProfile {
                                        id,
                                        name,
                                        server: fields.server,
                                        sni,
                                        token: fields.token,
                                        protocol: ed.protocol,
                                        game_dup: ed.protocol == NodeProtocol::Gacl && ed.game_dup,
                                        insecure: ed.insecure,
                                        brutal_mbps: fields.brutal_mbps,
                                        source: None,
                                    });
                                }
                                Err(msg) => ed.error = Some(msg),
                            }
                        }
                        if soft_btn(ui, "取消", p).clicked() {
                            editor_cancel = true;
                        }
                    });
                });
            });
            if dismissed {
                editor_cancel = true;
            }
        }

        if let Some(saved) = editor_save {
            self.save_node(saved);
        } else if editor_cancel {
            self.nodes_ui.editor = None;
        }
    }

    fn render_nodes_empty_state(&mut self, ui: &mut egui::Ui, p: ThemePalette) {
        // 简洁的空状态卡片，带直接的行动按钮
        card_frame(p).show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.add_space(20.0);
            ui.vertical_centered(|ui| {
                ui.label(
                    RichText::new("暂无加速节点")
                        .size(FONT_SUB)
                        .strong()
                        .color(p.text_primary),
                );
                ui.add_space(12.0);
                ui.horizontal(|ui| {
                    let total_btn_w = soft_btn_width(ui, "导入链接")
                        + ui.spacing().item_spacing.x
                        + primary_btn_width(ui, "+ 新建节点");
                    let pad = ((ui.available_width() - total_btn_w) * 0.5).max(0.0);
                    ui.add_space(pad);
                    if soft_btn(ui, "导入链接", p).clicked() {
                        self.nodes_ui.import_panel_open = true;
                    }
                    if primary_btn(ui, "+ 新建节点", p).clicked() {
                        self.nodes_ui.editor = Some(NodeEditorState::new_blank());
                    }
                });
            });
            ui.add_space(20.0);
        });
    }

    fn render_node_card(
        &self,
        ui: &mut egui::Ui,
        node: &NodeProfile,
        modal_open: bool,
        p: ThemePalette,
    ) -> NodeCardAction {
        let is_active = self.cfg.active_node_id == node.id;
        let border = if is_active { p.accent } else { p.border_subtle };
        let mut action_interacted = false;
        let mut action = NodeCardAction::None;

        let frame_resp = Frame::new()
            .fill(p.bg_card)
            .stroke(Stroke::new(
                if is_active { 1.5_f32 } else { 1.0_f32 },
                border,
            ))
            .corner_radius(CornerRadius::same(12))
            .inner_margin(Margin::symmetric(16, 12))
            .shadow(p.card_shadow)
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.spacing_mut().item_spacing = Vec2::new(7.0, 4.0);

                // 第 1 行：锁定高度 26px，让圆点、名字、胶囊和右侧按钮对齐到 0 偏移
                aligned_row(ui, 26.0, |ui| {
                    let (dr, _) = ui.allocate_exact_size(Vec2::new(8.0, 18.0), Sense::hover());
                    ui.painter().circle_filled(
                        dr.center(),
                        3.6,
                        if is_active { p.accent } else { p.border_strong },
                    );

                    let max_name_w = (ui.available_width() - 280.0).max(90.0);
                    let shown_name =
                        elide_text(ui, &node.name, FontId::proportional(FONT_SUB), max_name_w);
                    ui.label(
                        RichText::new(shown_name)
                            .size(FONT_SUB)
                            .strong()
                            .color(p.text_primary),
                    );

                    match node.protocol {
                        NodeProtocol::Hysteria2 => {
                            pill(ui, "HY2", p.accent_soft, p.accent_text);
                        }
                        NodeProtocol::AnyTls => {
                            pill(ui, "AnyTLS · TCP", p.success_soft, p.success_text);
                        }
                        NodeProtocol::Gacl => {
                            pill(ui, "GACL", p.tag_bg, p.text_muted);
                        }
                    }
                    if node.insecure {
                        pill(ui, "跳过校验", p.warn_soft, p.warn_text);
                    }

                    if let Some(ps) = self.probes.get(&node.id) {
                        match ps {
                            ProbeState::Probing => {
                                pill(ui, "测速中…", p.tag_bg, p.text_muted);
                            }
                            ProbeState::Ok(ms) => {
                                let (bg, fg) = if *ms < 100 {
                                    (p.success_soft, p.success_text)
                                } else if *ms < 200 {
                                    (p.warn_soft, p.warn_text)
                                } else {
                                    (p.danger_soft, p.danger_text)
                                };
                                pill(ui, &format!("{ms} ms"), bg, fg);
                            }
                            ProbeState::Err(err_msg) => {
                                pill(ui, "超时", p.danger_soft, p.danger_text)
                                    .on_hover_text(err_msg);
                            }
                        }
                    }

                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        ui.spacing_mut().item_spacing.x = 6.0;
                        let can_del = !(is_active && self.state != ConnState::Disconnected);
                        ui.add_enabled_ui(can_del, |ui| {
                            let r = chip_btn(ui, "删除", p, true);
                            action_interacted |= r.hovered() || r.clicked();
                            if r.clicked() {
                                action = NodeCardAction::Delete;
                            }
                        });
                        let r_edit = chip_btn(ui, "编辑", p, false);
                        action_interacted |= r_edit.hovered() || r_edit.clicked();
                        if r_edit.clicked() {
                            action = NodeCardAction::Edit;
                        }
                        let r_share = chip_btn(ui, "分享", p, false);
                        action_interacted |= r_share.hovered() || r_share.clicked();
                        if r_share.clicked() {
                            action = NodeCardAction::Share;
                        }
                        let r_probe = chip_btn(ui, "测速", p, false);
                        action_interacted |= r_probe.hovered() || r_probe.clicked();
                        if r_probe.clicked() {
                            action = NodeCardAction::Probe;
                        }
                    });
                });

                // 第 2 行：干净的等宽端点，只留有意义的特征（不堆 TLS 1.3）
                ui.horizontal(|ui| {
                    ui.add_space(15.0);
                    let host_only = node
                        .server
                        .rsplit_once(':')
                        .map(|(h, _)| h.trim_matches(['[', ']']))
                        .unwrap_or(node.server.as_str());
                    let mut parts = vec![node.server.clone()];
                    if !node.sni.is_empty() && !node.sni.eq_ignore_ascii_case(host_only) {
                        parts.push(format!("SNI {}", node.sni));
                    }
                    if node.protocol == NodeProtocol::Gacl && node.game_dup {
                        parts.push("自适应双发".to_string());
                    }
                    if !node.protocol.is_tcp() && node.brutal_mbps > 0 {
                        parts.push(format!("Brutal {}M", node.brutal_mbps));
                    }
                    ui.label(
                        RichText::new(parts.join(" · "))
                            .size(FONT_SM)
                            .monospace()
                            .color(p.text_muted),
                    );
                });
            });

        // 整张卡片点击选中，不和右侧操作按钮重叠
        if !modal_open && !is_active && !action_interacted {
            let card_rect = frame_resp.response.rect;
            if ui.rect_contains_pointer(card_rect) {
                ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
                ui.painter().rect_stroke(
                    card_rect,
                    CornerRadius::same(12),
                    Stroke::new(1.0_f32, p.border_strong),
                    egui::StrokeKind::Inside,
                );
                if ui.input(|i| i.pointer.primary_clicked()) {
                    action = NodeCardAction::Select;
                }
            }
        }

        action
    }
}

/// Brutal 速率的上限（Mbps）。
const BRUTAL_MAX_MBPS: u32 = 1000;

fn format_subscription_meta(sub: &crate::storage::SubscriptionEntry) -> Option<String> {
    let mut parts = Vec::new();
    match (sub.traffic_used_gb, sub.traffic_limit_gb) {
        (Some(used), Some(limit)) => parts.push(format!("流量 {used:.2} / {limit:.2} GB")),
        (Some(used), None) => parts.push(format!("已用 {used:.2} GB")),
        (None, Some(limit)) => parts.push(format!("限额 {limit:.2} GB")),
        (None, None) => {}
    }
    if let Some(exp) = sub.expire_at.as_deref().filter(|s| !s.trim().is_empty()) {
        parts.push(format!("到期 {exp}"));
    }
    (!parts.is_empty()).then(|| parts.join(" · "))
}

/// 节点编辑器里通过校验、可以写进 `NodeProfile` 的字段。
struct NodeEditorFields {
    server: String,
    token: String,
    brutal_mbps: u32,
}

/// 保存节点前校验输入：地址和密钥必填，地址要能被 `client` 解析；
/// Brutal 速率必须是非负整数且不超过 `BRUTAL_MAX_MBPS`。
fn validate_node_editor(
    protocol: NodeProtocol,
    server: &str,
    token: &str,
    brutal_mbps: &str,
) -> Result<NodeEditorFields, String> {
    let server = server.trim().to_string();
    if server.is_empty() {
        return Err("请填写服务器地址（IP:端口 或 域名:端口）".to_string());
    }
    if let Err(e) = client::validate_server_addr(&server) {
        return Err(format!(
            "服务器地址格式无效：{server}（{e}，支持 IP:端口 或 域名:端口）"
        ));
    }
    let token = token.trim().to_string();
    if token.is_empty() {
        return Err("请填写连接密钥".to_string());
    }
    let brutal_mbps = if protocol.is_tcp() {
        0
    } else {
        parse_brutal_mbps(brutal_mbps)?
    };
    Ok(NodeEditorFields {
        server,
        token,
        brutal_mbps,
    })
}

/// 解析 Brutal 速率。写错或超限要当场报出来，不能悄悄变成 0 或被截断。
fn parse_brutal_mbps(raw: &str) -> Result<u32, String> {
    let raw = raw.trim();
    if raw.is_empty() {
        return Ok(0);
    }
    match raw.parse::<u32>() {
        Ok(v) if v <= BRUTAL_MAX_MBPS => Ok(v),
        Ok(_) => Err(format!(
            "Brutal 速率最大 {BRUTAL_MAX_MBPS} Mbps（0 表示使用默认 BBR）"
        )),
        Err(_) => Err("Brutal 速率必须是非负整数，单位 Mbps（0 表示使用默认 BBR）".to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn node_editor_requires_server_and_token() {
        assert!(validate_node_editor(NodeProtocol::Gacl, "  ", "tok", "0").is_err());
        assert!(
            validate_node_editor(NodeProtocol::Gacl, "hk1.example.com:8443", " ", "0").is_err()
        );
    }

    #[test]
    fn node_editor_rejects_malformed_server_addr() {
        for bad in ["1.2.3.4", "1.2.3.4:0", "1.2.3.4:99999", "[2001:db8::1]"] {
            assert!(
                validate_node_editor(NodeProtocol::Gacl, bad, "tok", "0").is_err(),
                "{bad}"
            );
        }
        for good in ["1.2.3.4:443", "hk1.example.com:8443", "[2001:db8::1]:8443"] {
            let fields =
                validate_node_editor(NodeProtocol::Gacl, good, "tok", "0").expect("valid addr");
            assert_eq!(fields.server, good);
        }
    }

    #[test]
    fn node_editor_reports_bad_brutal_values_instead_of_silently_changing_them() {
        for bad in ["abc", "-5", "1001", "1.5"] {
            assert!(
                validate_node_editor(NodeProtocol::Gacl, "1.2.3.4:443", "tok", bad).is_err(),
                "{bad}"
            );
        }
        let fields = validate_node_editor(NodeProtocol::Gacl, "1.2.3.4:443", "tok", " 300 ")
            .expect("valid brutal");
        assert_eq!(fields.brutal_mbps, 300);
        let fields =
            validate_node_editor(NodeProtocol::Gacl, "1.2.3.4:443", "tok", "").expect("empty");
        assert_eq!(fields.brutal_mbps, 0);
        // TCP 协议不用 Brutal，填了什么都不参与校验。
        let fields = validate_node_editor(NodeProtocol::AnyTls, "1.2.3.4:443", "tok", "abc")
            .expect("tcp ignores brutal");
        assert_eq!(fields.brutal_mbps, 0);
    }
}
