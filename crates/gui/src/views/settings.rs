use crate::icons;
use crate::logger;
#[cfg(not(target_os = "macos"))]
use crate::storage::{PillLightStyle, TrayStyle};
use crate::storage::{config_dir, save_config};
use crate::theme::{FONT_BODY, FONT_SM, FONT_XS, ThemeMode, ThemePalette, apply_theme};
use crate::widgets::{
    aligned_row, card_frame, elide_text, hairline_divider, pill, primary_btn, segmented_control,
    soft_btn, styled_input,
};
use crate::{ConnState, GameAccelApp};
use eframe::egui::{self, Align, FontId, Layout, Margin, RichText, ScrollArea, Vec2};

impl GameAccelApp {
    pub(super) fn render_settings(
        &mut self,
        ui: &mut egui::Ui,
        ctx: &egui::Context,
        p: ThemePalette,
    ) {
        ScrollArea::vertical()
            .auto_shrink([false, true])
            .show(ui, |ui| {
                self.render_settings_inner(ui, ctx, p);
            });
    }

    fn render_settings_inner(&mut self, ui: &mut egui::Ui, ctx: &egui::Context, p: ThemePalette) {
        let setting_card = |p: ThemePalette| card_frame(p).inner_margin(Margin::symmetric(18, 10));

        // 第 1 组：网络和权限
        ui.label(
            RichText::new("网络与权限")
                .size(FONT_XS)
                .color(p.text_muted),
        );
        ui.add_space(4.0);
        setting_card(p).show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.spacing_mut().item_spacing.y = 6.0;

            aligned_row(ui, 34.0, |ui| {
                ui.spacing_mut().item_spacing.x = 8.0;
                ui.label(
                    RichText::new("本地混合端口")
                        .size(FONT_BODY)
                        .strong()
                        .color(p.text_primary),
                );
                pill(ui, "HTTP / SOCKS5", p.tag_bg, p.text_muted);

                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    ui.add_enabled_ui(self.state == ConnState::Disconnected, |ui| {
                        if styled_input(
                            ui,
                            &mut self.cfg.listen_addr,
                            "127.0.0.1:1080",
                            148.0,
                            false,
                            p,
                        )
                        .changed()
                        {
                            save_config(&self.cfg);
                        }
                    });
                });
            });
            if listen_reachable_from_lan(&self.cfg.listen_addr) {
                ui.label(
                    RichText::new("当前地址不是本机回环，同一局域网的设备也能连上这个端口")
                        .size(FONT_SM)
                        .color(p.warn_text),
                );
            }

            hairline_divider(ui, p);

            aligned_row(ui, 34.0, |ui| {
                ui.spacing_mut().item_spacing.x = 8.0;
                ui.label(
                    RichText::new("自定义分流规则")
                        .size(FONT_BODY)
                        .strong()
                        .color(p.text_primary),
                );
                let enabled_cnt = self.cfg.custom_rules.iter().filter(|r| r.enabled).count();
                let desc = if enabled_cnt > 0 {
                    format!("已启用 {enabled_cnt} 条（优先级高于内置规则）")
                } else {
                    "可针对慢站点单独指定「直连 / 国内节点 / 主节点」".to_string()
                };
                let max_desc_w = (ui.available_width() - 104.0).max(80.0);
                let shown_desc = elide_text(ui, &desc, FontId::proportional(FONT_SM), max_desc_w);
                ui.label(RichText::new(shown_desc).size(FONT_SM).color(p.text_muted))
                    .on_hover_text(desc);

                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if crate::widgets::chip_btn(ui, "管理规则 ›", p, false).clicked() {
                        self.open_custom_rules_modal();
                    }
                });
            });

            hairline_divider(ui, p);

            aligned_row(ui, 34.0, |ui| {
                ui.spacing_mut().item_spacing.x = 8.0;
                ui.label(
                    RichText::new("系统代理防覆写守护")
                        .size(FONT_BODY)
                        .strong()
                        .color(p.text_primary),
                );
                let hint = "系统代理模式下定期核对设置，防止被其他程序改走或清空";
                let max_hint_w = (ui.available_width() - 60.0).max(80.0);
                let shown_hint = elide_text(ui, hint, FontId::proportional(FONT_SM), max_hint_w);
                ui.label(RichText::new(shown_hint).size(FONT_SM).color(p.text_muted))
                    .on_hover_text(hint);
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if icons::pill_toggle(ui, &mut self.cfg.proxy_guard, p).changed() {
                        save_config(&self.cfg);
                        if !cfg!(target_os = "macos")
                            && self.state != ConnState::Disconnected
                            && self.cfg.proxy_mode == crate::storage::ProxyMode::SystemProxy
                        {
                            crate::platform::sys_proxy::set_proxy_guard(
                                &self.cfg.listen_addr,
                                self.cfg.proxy_guard,
                            );
                        }
                        self.show_toast(if self.cfg.proxy_guard {
                            if cfg!(target_os = "macos") && self.state != ConnState::Disconnected {
                                "已开启系统代理守护（重新连接后生效）"
                            } else {
                                "已开启系统代理防覆写守护"
                            }
                        } else {
                            "已关闭系统代理防覆写守护"
                        });
                    }
                });
            });

            hairline_divider(ui, p);

            aligned_row(ui, 34.0, |ui| {
                ui.spacing_mut().item_spacing.x = 8.0;
                ui.label(
                    RichText::new("运行权限")
                        .size(FONT_BODY)
                        .strong()
                        .color(p.text_primary),
                );
                if cfg!(target_os = "macos") {
                    ui.label(
                        RichText::new(
                            "未安装游戏加速时，开启加速会弹出系统密码框；装好之后由下面一行显示「已安装并运行」。",
                        )
                        .size(FONT_SM)
                        .color(p.text_muted),
                    );
                } else {
                    let (status_txt, status_col) = if self.is_admin {
                        ("已获管理员权限（支持 TUN 全局网卡）", p.success_text)
                    } else {
                        ("普通权限（启用 TUN 需提权）", p.text_muted)
                    };
                    ui.label(RichText::new(status_txt).size(FONT_SM).color(status_col));

                    if !self.is_admin {
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if primary_btn(ui, "管理员重启", p).clicked() {
                                self.restart_as_admin(false);
                            }
                        });
                    }
                }
            });

            // 游戏加速让之后每次连接都不再要密码。探测和安装卸载都会和 launchd 说话，
            // 所以都放到界面线程外面做。
            #[cfg(target_os = "macos")]
            {
                use client::macos_network::ResidentServiceStatus;
                hairline_divider(ui, p);
                self.request_resident_status(ctx);
                let disconnected = self.state == ConnState::Disconnected;
                let (status_txt, status_col, action, primary, enabled) = match self.resident_service
                {
                    crate::ResidentServiceUi::Ready(ResidentServiceStatus::Running) => (
                        "已安装并运行（开启加速免重复授权）",
                        p.text_muted,
                        "卸载",
                        false,
                        disconnected,
                    ),
                    crate::ResidentServiceUi::Ready(ResidentServiceStatus::InstalledNotRunning) => {
                        ("已安装，等待服务启动", p.text_muted, "卸载", false, disconnected)
                    }
                    crate::ResidentServiceUi::Ready(ResidentServiceStatus::NeedsUpgrade) => (
                        "已安装，需升级以匹配当前版本",
                        p.warn_text,
                        "升级",
                        true,
                        disconnected,
                    ),
                    crate::ResidentServiceUi::Ready(ResidentServiceStatus::NotInstalled) => (
                        "未安装（每次开启加速需系统授权）",
                        p.text_muted,
                        "安装",
                        true,
                        disconnected,
                    ),
                    crate::ResidentServiceUi::Busy => {
                        ("正在等待系统授权…", p.text_muted, "请稍候", false, false)
                    }
                    crate::ResidentServiceUi::Unknown | crate::ResidentServiceUi::Pending => (
                        "正在检测游戏加速…",
                        p.text_muted,
                        "请稍候",
                        false,
                        false,
                    ),
                };
                aligned_row(ui, 34.0, |ui| {
                    ui.spacing_mut().item_spacing.x = 8.0;
                    ui.label(
                        RichText::new("游戏加速")
                            .size(FONT_BODY)
                            .strong()
                            .color(p.text_primary),
                    );
                    ui.label(RichText::new(status_txt).size(FONT_SM).color(status_col));
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        ui.add_enabled_ui(enabled, |ui| {
                            let btn = if primary {
                                primary_btn(ui, action, p)
                            } else {
                                soft_btn(ui, action, p)
                            };
                            let btn = if !disconnected
                                && matches!(
                                    self.resident_service,
                                    crate::ResidentServiceUi::Ready(_)
                                ) {
                                btn.on_disabled_hover_text(
                                    "请先断开加速后再安装、升级或卸载游戏加速",
                                )
                            } else {
                                btn
                            };
                            if btn.clicked() {
                                self.toggle_resident_service(ctx);
                            }
                        });
                    });
                });
            }
        });

        ui.add_space(12.0);

        // 第 2 组：外观和交互（单行，统一开关，渐进展开）
        ui.label(
            RichText::new("外观与交互")
                .size(FONT_XS)
                .color(p.text_muted),
        );
        ui.add_space(4.0);
        setting_card(p).show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.spacing_mut().item_spacing.y = 6.0;

            // 2.1 主题
            aligned_row(ui, 34.0, |ui| {
                ui.label(
                    RichText::new("界面主题")
                        .size(FONT_BODY)
                        .strong()
                        .color(p.text_primary),
                );
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if let Some(mode) = segmented_control(
                        ui,
                        "set_theme_seg",
                        self.cfg.theme_mode,
                        &[
                            (ThemeMode::Light, "浅色", None),
                            (ThemeMode::Dark, "深色", None),
                        ],
                        Vec2::new(124.0, 28.0),
                        FONT_SM,
                        p,
                    ) {
                        self.cfg.theme_mode = mode;
                        apply_theme(ctx, ThemePalette::from_mode(mode));
                        save_config(&self.cfg);
                    }
                });
            });

            hairline_divider(ui, p);

            // 2.2 macOS 顶部菜单栏实时速度，对照 Windows 托盘菜单加浮动速度卡片
            #[cfg(target_os = "macos")]
            {
                aligned_row(ui, 34.0, |ui| {
                    ui.spacing_mut().item_spacing.x = 8.0;
                    ui.label(
                        RichText::new("顶部菜单栏显示实时网速")
                            .size(FONT_BODY)
                            .strong()
                            .color(p.text_primary),
                    );
                    let hint = "已连接时在顶部状态栏图标旁显示网速；点击图标可切换模式与节点";
                    let max_hint_w = (ui.available_width() - 60.0).max(80.0);
                    let shown_hint =
                        elide_text(ui, hint, FontId::proportional(FONT_SM), max_hint_w);
                    ui.label(RichText::new(shown_hint).size(FONT_SM).color(p.text_muted))
                        .on_hover_text(hint);
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if icons::pill_toggle(ui, &mut self.cfg.macos_menubar_speed, p).changed() {
                            save_config(&self.cfg);
                            self.show_toast(if self.cfg.macos_menubar_speed {
                                "已开启菜单栏实时网速显示"
                            } else {
                                "已关闭菜单栏实时网速显示"
                            });
                        }
                    });
                });
            }

            #[cfg(not(target_os = "macos"))]
            {
                // 2.2 托盘右键菜单样式
                aligned_row(ui, 34.0, |ui| {
                    ui.label(
                        RichText::new("托盘右键菜单")
                            .size(FONT_BODY)
                            .strong()
                            .color(p.text_primary),
                    );
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if let Some(style) = segmented_control(
                            ui,
                            "set_tray_seg",
                            self.cfg.tray_style,
                            &[
                                (TrayStyle::Panel, "悬浮面板", None),
                                (TrayStyle::Menu, "原生菜单", None),
                            ],
                            Vec2::new(148.0, 28.0),
                            FONT_SM,
                            p,
                        ) {
                            self.cfg.tray_style = style;
                            save_config(&self.cfg);
                            if style == TrayStyle::Menu {
                                self.close_tray_popover();
                            }
                            if let Some(ref tray) = self.tray {
                                tray.set_style(style);
                            }
                            self.show_toast(match style {
                                TrayStyle::Panel => "已切换为托盘悬浮面板",
                                TrayStyle::Menu => "已切换为系统原生菜单",
                            });
                        }
                    });
                });

                hairline_divider(ui, p);

                // 2.3 桌面浮动速度胶囊，以及呼吸灯样式的渐进展开
                aligned_row(ui, 34.0, |ui| {
                    ui.label(
                        RichText::new("桌面网速悬浮窗")
                            .size(FONT_BODY)
                            .strong()
                            .color(p.text_primary),
                    );
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if icons::pill_toggle(ui, &mut self.cfg.show_floating_pill, p).changed() {
                            save_config(&self.cfg);
                            self.show_toast(if self.cfg.show_floating_pill {
                                "已开启桌面网速悬浮窗"
                            } else {
                                "已隐藏桌面网速悬浮窗"
                            });
                        }
                    });
                });

                if self.cfg.show_floating_pill {
                    sub_option_row(ui, "悬浮窗呼吸灯效", p, |ui| {
                        if let Some(style) = segmented_control(
                            ui,
                            "set_light_seg",
                            self.cfg.floating_pill_light,
                            &[
                                (
                                    PillLightStyle::Off,
                                    "关闭",
                                    Some("隐藏悬浮窗左侧呼吸灯，并降低后台刷新频率"),
                                ),
                                (PillLightStyle::Glow, "柔光", None),
                                (PillLightStyle::Ripple, "波纹", None),
                                (PillLightStyle::Orbit, "星轨", None),
                                (PillLightStyle::Bars, "律动", None),
                            ],
                            Vec2::new(284.0, 27.0),
                            FONT_XS,
                            p,
                        ) {
                            self.cfg.floating_pill_light = style;
                            save_config(&self.cfg);
                        }
                    });
                }
            }

            hairline_divider(ui, p);

            // 2.4 登录自动启动，以及渐进展开的自动连接子项
            aligned_row(ui, 34.0, |ui| {
                ui.spacing_mut().item_spacing.x = 8.0;
                ui.label(
                    RichText::new("开机自动启动")
                        .size(FONT_BODY)
                        .strong()
                        .color(p.text_primary),
                );
                let hint = if cfg!(target_os = "macos") {
                    "登录桌面后自动运行（LaunchAgent，免密码）"
                } else if self.is_admin {
                    "管理员计划任务（开机免 UAC 直接支持 TUN）"
                } else {
                    "普通用户登录自启（管理员重启后可升级为免 UAC）"
                };
                let max_hint_w = (ui.available_width() - 60.0).max(80.0);
                let shown_hint = elide_text(ui, hint, FontId::proportional(FONT_SM), max_hint_w);
                ui.label(RichText::new(shown_hint).size(FONT_SM).color(p.text_muted))
                    .on_hover_text(hint);
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    ui.add_enabled_ui(!self.auto_launch_busy, |ui| {
                        let mut desired = self.cfg.auto_launch;
                        if icons::pill_toggle(ui, &mut desired, p).changed() {
                            self.toggle_auto_launch(desired, ctx);
                        }
                    });
                });
            });

            if self.cfg.auto_launch {
                sub_option_row(ui, "自启时自动开启加速", p, |ui| {
                    if icons::pill_toggle(ui, &mut self.cfg.auto_connect_on_start, p).changed() {
                        save_config(&self.cfg);
                        self.show_toast(if self.cfg.auto_connect_on_start {
                            "开机自启后将自动开启加速"
                        } else {
                            "已关闭自启后自动加速"
                        });
                    }
                });
            }

            hairline_divider(ui, p);

            // 2.5 服务端 Web 管理面板快捷入口
            aligned_row(ui, 34.0, |ui| {
                ui.spacing_mut().item_spacing.x = 8.0;
                ui.label(
                    RichText::new("服务端 Web 面板入口")
                        .size(FONT_BODY)
                        .strong()
                        .color(p.text_primary),
                );
                let hint = "在侧栏底部显示快捷按钮，使用系统浏览器打开服务端管理后台";
                let max_hint_w = (ui.available_width() - 60.0).max(80.0);
                let shown_hint = elide_text(ui, hint, FontId::proportional(FONT_SM), max_hint_w);
                ui.label(RichText::new(shown_hint).size(FONT_SM).color(p.text_muted))
                    .on_hover_text(hint);
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if icons::pill_toggle(ui, &mut self.cfg.show_admin_menu, p).changed() {
                        save_config(&self.cfg);
                        self.show_toast(if self.cfg.show_admin_menu {
                            "已显示侧栏「面板」快捷入口"
                        } else {
                            "已隐藏侧栏「面板」快捷入口"
                        });
                    }
                });
            });

            if self.cfg.show_admin_menu {
                let mut open_panel = false;
                let mut url_changed = false;
                sub_option_row(ui, "Web 面板地址", p, |ui| {
                    ui.spacing_mut().item_spacing.x = 6.0;
                    if soft_btn(ui, "打开面板", p).clicked() {
                        open_panel = true;
                    }
                    let srv = self.cfg.active_admin_server_mut();
                    if styled_input(
                        ui,
                        &mut srv.base_url,
                        "http://panel.gacl.local",
                        210.0,
                        false,
                        p,
                    )
                    .changed()
                    {
                        url_changed = true;
                    }
                });
                if url_changed {
                    save_config(&self.cfg);
                }
                if open_panel {
                    self.open_admin_web_panel();
                }
            }
        });

        ui.add_space(12.0);
        self.render_update_and_data_section(ui, ctx, p);
    }

    /// 第 3 组：更新、数据和日志。
    fn render_update_and_data_section(
        &mut self,
        ui: &mut egui::Ui,
        ctx: &egui::Context,
        p: ThemePalette,
    ) {
        use crate::platform::updater::{CURRENT_VERSION, UpdateStatus, open_url};

        ui.label(
            RichText::new("更新与数据")
                .size(FONT_XS)
                .color(p.text_muted),
        );
        ui.add_space(4.0);
        let status = self.updater.status();
        card_frame(p)
            .inner_margin(Margin::symmetric(18, 10))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.spacing_mut().item_spacing.y = 6.0;

                // 3.1 当前版本和一键更新
                aligned_row(ui, 34.0, |ui| {
                    ui.spacing_mut().item_spacing.x = 8.0;
                    ui.label(
                        RichText::new(format!("当前版本 v{CURRENT_VERSION}"))
                            .size(FONT_BODY)
                            .strong()
                            .color(p.text_primary),
                    );

                    let (status_line, status_col) = match &status {
                        UpdateStatus::Idle => (String::new(), p.text_muted),
                        UpdateStatus::Checking => ("正在检查…".to_string(), p.text_muted),
                        UpdateStatus::UpToDate { checked_at } => {
                            (format!("已是最新 ({checked_at})"), p.text_muted)
                        }
                        UpdateStatus::Available(info) => {
                            (format!("发现新版本 v{}", info.version), p.success_text)
                        }
                        UpdateStatus::Downloading {
                            info,
                            downloaded,
                            total,
                        } => {
                            let mb = |b: u64| b as f64 / 1024.0 / 1024.0;
                            let line = match total {
                                Some(t) if *t > 0 => format!(
                                    "下载 v{} · {:.0}% ({:.1}/{:.1} MB)",
                                    info.version,
                                    *downloaded as f64 * 100.0 / *t as f64,
                                    mb(*downloaded),
                                    mb(*t)
                                ),
                                _ => format!("下载 v{} · {:.1} MB", info.version, mb(*downloaded)),
                            };
                            (line, p.text_muted)
                        }
                        UpdateStatus::Ready { info, .. } => {
                            (format!("v{} 已下载就绪", info.version), p.success_text)
                        }
                        UpdateStatus::Installing(info) => {
                            (format!("正在安装 v{}…", info.version), p.text_muted)
                        }
                        UpdateStatus::Failed(msg) => (msg.clone(), p.danger_text),
                    };
                    if !status_line.is_empty() {
                        let max_w = (ui.available_width() - 180.0).max(80.0);
                        let shown =
                            elide_text(ui, &status_line, FontId::proportional(FONT_SM), max_w);
                        ui.label(RichText::new(shown).size(FONT_SM).color(status_col));
                    }

                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        ui.spacing_mut().item_spacing.x = 6.0;
                        match &status {
                            UpdateStatus::Available(info) => {
                                if info.can_download() {
                                    if primary_btn(ui, "下载更新", p).clicked() {
                                        let rt = self.rt.clone();
                                        self.updater.download(&rt, ctx, info.clone());
                                    }
                                    if !info.html_url.is_empty()
                                        && soft_btn(ui, "更新说明", p).clicked()
                                    {
                                        open_url(&info.html_url);
                                    }
                                } else if primary_btn(ui, "前往下载", p).clicked() {
                                    open_url(&info.html_url);
                                }
                            }
                            UpdateStatus::Ready { info, installer } => {
                                if primary_btn(ui, "安装并重启", p).clicked() {
                                    let info = info.clone();
                                    let installer = installer.clone();
                                    self.install_update(ctx, &info, &installer);
                                }
                                if !info.html_url.is_empty()
                                    && soft_btn(ui, "更新说明", p).clicked()
                                {
                                    open_url(&info.html_url);
                                }
                            }
                            UpdateStatus::Installing(_) => {
                                ui.add_enabled_ui(false, |ui| soft_btn(ui, "正在安装…", p));
                            }
                            UpdateStatus::Checking | UpdateStatus::Downloading { .. } => {
                                ui.add_enabled_ui(false, |ui| soft_btn(ui, "请稍候…", p));
                            }
                            UpdateStatus::Idle
                            | UpdateStatus::UpToDate { .. }
                            | UpdateStatus::Failed(_) => {
                                if soft_btn(ui, "检查更新", p).clicked() {
                                    let rt = self.rt.clone();
                                    self.updater.check(&rt, ctx, false);
                                }
                            }
                        }
                    });
                });

                hairline_divider(ui, p);

                // 3.2 自动检查更新（统一的胶囊开关）
                aligned_row(ui, 34.0, |ui| {
                    ui.spacing_mut().item_spacing.x = 8.0;
                    ui.label(
                        RichText::new("自动检查更新")
                            .size(FONT_BODY)
                            .strong()
                            .color(p.text_primary),
                    );
                    if !crate::platform::updater::is_installed_copy() {
                        let hint = if cfg!(target_os = "macos") {
                            "非应用程序目录运行时将打开安装镜像"
                        } else {
                            "非安装版升级时将安装至系统目录"
                        };
                        ui.label(RichText::new(hint).size(FONT_SM).color(p.text_muted));
                    }
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if icons::pill_toggle(ui, &mut self.cfg.auto_check_update, p).changed() {
                            save_config(&self.cfg);
                            if self.cfg.auto_check_update {
                                let rt = self.rt.clone();
                                self.updater.trigger_check_now(&rt, ctx);
                            }
                        }
                    });
                });

                hairline_divider(ui, p);

                // 3.3 配置和日志目录快捷方式
                aligned_row(ui, 34.0, |ui| {
                    ui.label(
                        RichText::new("配置与运行日志")
                            .size(FONT_BODY)
                            .strong()
                            .color(p.text_primary),
                    );
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        ui.spacing_mut().item_spacing.x = 6.0;
                        if soft_btn(ui, "打开日志", p).clicked() {
                            let log_path = logger::log_file_path();
                            #[cfg(target_os = "windows")]
                            {
                                let _ = std::process::Command::new("notepad").arg(log_path).spawn();
                            }
                            #[cfg(target_os = "macos")]
                            {
                                let _ = std::process::Command::new("/usr/bin/open")
                                    .args(["-t"])
                                    .arg(log_path)
                                    .spawn();
                            }
                        }
                        if soft_btn(ui, "配置目录", p).clicked() {
                            let dir = config_dir();
                            let _ = std::fs::create_dir_all(&dir);
                            #[cfg(target_os = "windows")]
                            {
                                let _ = std::process::Command::new("explorer").arg(dir).spawn();
                            }
                            #[cfg(target_os = "macos")]
                            {
                                let _ =
                                    std::process::Command::new("/usr/bin/open").arg(dir).spawn();
                            }
                        }
                    });
                });
            });
    }
}

fn sub_option_row(
    ui: &mut egui::Ui,
    label: &str,
    p: ThemePalette,
    control: impl FnOnce(&mut egui::Ui),
) {
    aligned_row(ui, 32.0, |ui| {
        ui.spacing_mut().item_spacing.x = 6.0;
        ui.add_space(6.0);
        // 清晰的矢量 L 形分支连接线，光学对齐到子标签中线
        let (br, _) = ui.allocate_exact_size(Vec2::new(10.0, 18.0), egui::Sense::hover());
        let s = egui::Stroke::new(1.25_f32, p.border_strong);
        let x0 = br.left() + 2.0;
        let cy = br.center().y;
        ui.painter().line_segment(
            [egui::Pos2::new(x0, br.top() + 1.0), egui::Pos2::new(x0, cy)],
            s,
        );
        ui.painter().line_segment(
            [egui::Pos2::new(x0, cy), egui::Pos2::new(br.right(), cy)],
            s,
        );
        ui.label(RichText::new(label).size(FONT_SM).color(p.text_secondary));
        ui.with_layout(Layout::right_to_left(Align::Center), control);
    });
}

fn listen_reachable_from_lan(addr: &str) -> bool {
    addr.trim()
        .parse::<std::net::SocketAddr>()
        .is_ok_and(|sock| !sock.ip().is_loopback())
}

#[cfg(test)]
mod tests {
    use super::listen_reachable_from_lan;

    #[test]
    fn detects_lan_reachable_listen_addrs() {
        assert!(!listen_reachable_from_lan("127.0.0.1:1080"));
        assert!(!listen_reachable_from_lan("[::1]:1080"));
        assert!(listen_reachable_from_lan("0.0.0.0:1080"));
        assert!(listen_reachable_from_lan("[::]:1080"));
        assert!(listen_reachable_from_lan("192.168.1.10:1080"));
        assert!(!listen_reachable_from_lan("not-an-addr"));
    }
}
