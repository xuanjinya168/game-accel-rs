use eframe::egui::{
    self, Color32, CornerRadius, FontData, FontDefinitions, FontFamily, FontId, Shadow, Stroke,
    Vec2,
};
use serde::{Deserialize, Serialize};
use std::sync::Arc;

/// 严格的字号阶梯，按 Windows DPI 缩放下的微软雅黑和 Consolas 调过。
pub const FONT_XXS: f32 = 10.5;
pub const FONT_XS: f32 = 11.0;
pub const FONT_COMPACT: f32 = 11.5;
pub const FONT_SM: f32 = 12.0;
pub const FONT_BODY: f32 = 13.0;
pub const FONT_SUB: f32 = 15.0;
pub const FONT_TITLE: f32 = 18.0;

/// 统一的基础圆角令牌（按钮/标签/卡片）。
pub const RADIUS_SM: u8 = 6;
pub const RADIUS_MD: u8 = 8;
pub const RADIUS_CARD: u8 = 14;

/// 比例界面字体（`msyh.ttc` 常规体，避免 `msyhbd.ttc` 在 egui 灰度图集里笔画发胖）。
pub fn font_bold(size: f32) -> FontId {
    FontId::proportional(size)
}

/// 等宽数字字体（`consola.ttf` 常规体，11 到 18 像素笔画清晰）。
pub fn font_mono_bold(size: f32) -> FontId {
    FontId::monospace(size)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ThemeMode {
    Light,
    Dark,
}

/// 诺曼一对一的语义颜色系统（《设计心理学》），
/// 和 `v03_cockpit_preview.html` 的 CSS 变量一一对应：
/// - `accent`（陶土）：只用于品牌标记和空闲时的「开启加速」主按钮
/// - `success_*`（翠绿）：只表示已连接的隧道和健康的低延迟链路
/// - `warn_*`（琥珀）：只表示连接中、重连中，或升高的抖动和延迟
/// - `danger_*`（朱红）：只表示故障、超时、断开悬停，或破坏性操作
/// - `data_primary` / `data_secondary`（石板墨 / 鼠尾草）：只表示中性的吞吐曲线
#[allow(dead_code)]
#[derive(Debug, Clone, Copy)]
pub struct ThemePalette {
    pub is_dark: bool,
    pub bg_root: Color32,
    pub bg_sidebar: Color32,
    pub bg_card: Color32,
    pub bg_card_alt: Color32,
    pub bg_input: Color32,
    pub bg_nav_active: Color32,
    pub bg_nav_hover: Color32,
    pub border_subtle: Color32,
    pub border_strong: Color32,
    pub card_shadow: Shadow,
    pub text_primary: Color32,
    pub text_secondary: Color32,
    pub text_muted: Color32,
    pub accent: Color32,
    pub accent_soft: Color32,
    pub accent_text: Color32,
    pub success_soft: Color32,
    pub success_text: Color32,
    pub warn_soft: Color32,
    pub warn_text: Color32,
    pub danger: Color32,
    pub danger_soft: Color32,
    pub danger_text: Color32,
    pub data_primary: Color32,
    pub data_secondary: Color32,
    pub tag_bg: Color32,
    pub tag_text: Color32,
}

impl ThemePalette {
    pub fn from_mode(mode: ThemeMode) -> Self {
        match mode {
            // 暖色工作室亚麻（与 v03_cockpit_preview.html 浅色主题精确对应）
            ThemeMode::Light => Self {
                is_dark: false,
                bg_root: Color32::from_rgb(246, 244, 238), // #F6F4EE
                bg_sidebar: Color32::from_rgb(237, 234, 225), // #EDEAE1
                bg_card: Color32::from_rgb(255, 255, 255), // #FFFFFF
                bg_card_alt: Color32::from_rgb(239, 236, 228), // #EFECE4 (--c-well)
                bg_input: Color32::from_rgb(255, 255, 255),
                bg_nav_active: Color32::from_rgb(255, 255, 255),
                bg_nav_hover: Color32::from_rgb(231, 227, 216), // #E7E3D8 (--c-hover)
                border_subtle: Color32::from_rgb(231, 228, 219), // 画布上的 rgba(28,27,25,0.08)
                border_strong: Color32::from_rgb(211, 207, 196), // rgba(28,27,25,0.16)
                card_shadow: Shadow {
                    offset: [0, 1],
                    blur: 4,
                    spread: 0,
                    color: Color32::from_black_alpha(8),
                },
                text_primary: Color32::from_rgb(27, 26, 24), // #1B1A18
                text_secondary: Color32::from_rgb(81, 78, 72), // #514E48
                text_muted: Color32::from_rgb(111, 106, 96), // #6F6A60（在画布、卡片和标签上对比度至少 4.5:1）
                accent: Color32::from_rgb(217, 119, 87),     // #D97757
                accent_soft: Color32::from_rgb(249, 235, 228), // #F9EBE4
                accent_text: Color32::from_rgb(173, 72, 40), // #AD4828
                success_soft: Color32::from_rgb(226, 243, 236), // #E2F3EC
                success_text: Color32::from_rgb(21, 122, 80), // #157A50
                warn_soft: Color32::from_rgb(253, 241, 220), // #FDF1DC
                warn_text: Color32::from_rgb(180, 105, 14),  // #B4690E
                danger: Color32::from_rgb(196, 59, 55),      // #C43B37
                danger_soft: Color32::from_rgb(252, 234, 233), // #FCEAE9
                danger_text: Color32::from_rgb(196, 59, 55),
                data_primary: Color32::from_rgb(73, 99, 122), // #49637A
                data_secondary: Color32::from_rgb(127, 161, 142), // #7FA18E
                tag_bg: Color32::from_rgb(239, 236, 228),
                tag_text: Color32::from_rgb(111, 106, 96), // #6F6A60
            },
            // 工作室黑曜石（与 v03_cockpit_preview.html 深色主题精确对应）
            ThemeMode::Dark => Self {
                is_dark: true,
                bg_root: Color32::from_rgb(29, 29, 27), // #1D1D1B
                bg_sidebar: Color32::from_rgb(22, 22, 21), // #161615
                bg_card: Color32::from_rgb(38, 37, 35), // #262523
                bg_card_alt: Color32::from_rgb(24, 24, 22), // #181816 (--c-well)
                bg_input: Color32::from_rgb(24, 24, 22),
                bg_nav_active: Color32::from_rgb(38, 37, 35), // #262523 (--c-surface)
                bg_nav_hover: Color32::from_rgb(49, 48, 44),  // #31302C (--c-hover)
                border_subtle: Color32::from_rgb(53, 52, 48),
                border_strong: Color32::from_rgb(74, 72, 66),
                card_shadow: Shadow::NONE,
                text_primary: Color32::from_rgb(243, 241, 235), // #F3F1EB
                text_secondary: Color32::from_rgb(196, 192, 183), // #C4C0B7
                text_muted: Color32::from_rgb(139, 135, 126),   // #8B877E
                accent: Color32::from_rgb(217, 119, 87),        // #D97757
                accent_soft: Color32::from_rgb(66, 43, 35),     // #422B23
                accent_text: Color32::from_rgb(243, 166, 140),  // #F3A68C
                success_soft: Color32::from_rgb(27, 54, 43),    // #1B362B
                success_text: Color32::from_rgb(71, 209, 149),  // #47D195
                warn_soft: Color32::from_rgb(59, 46, 24),       // #3B2E18
                warn_text: Color32::from_rgb(244, 183, 82),     // #F4B752
                danger: Color32::from_rgb(240, 121, 117),       // #F07975
                danger_soft: Color32::from_rgb(64, 32, 32),     // #402020
                danger_text: Color32::from_rgb(240, 121, 117),
                data_primary: Color32::from_rgb(136, 166, 194), // #88A6C2
                data_secondary: Color32::from_rgb(104, 184, 148), // #68B894
                tag_bg: Color32::from_rgb(24, 24, 22),
                tag_text: Color32::from_rgb(139, 135, 126),
            },
        }
    }
}

/// 共享的、归一化的流畅品牌闪电几何，在 `[-1, 1]` 空间里（垂直大约占 58%，
/// 即使悬停或脉动放大，圆角方块里也留有足够呼吸空间）。
/// `BRAND_BOLT_UPPER` 并上 `BRAND_BOLT_LOWER` 正好是 6 顶点的边界 `BRAND_BOLT_OUTLINE`；
/// `BRAND_BOLT_BRIDGE` 盖住它们内部的对角缝，免得抗锯齿羽毛边露出来。
pub const BRAND_BOLT_UPPER: [(f32, f32); 3] = [(0.12, -0.58), (-0.43, 0.06), (0.00, 0.06)];
pub const BRAND_BOLT_LOWER: [(f32, f32); 3] = [(-0.12, 0.58), (0.43, -0.06), (0.00, -0.06)];
pub const BRAND_BOLT_BRIDGE: [(f32, f32); 4] = [
    (-0.06, -0.045),
    (0.06, -0.045),
    (0.06, 0.045),
    (-0.06, 0.045),
];
pub const BRAND_BOLT_OUTLINE: [(f32, f32); 6] = [
    (0.12, -0.58),
    (-0.43, 0.06),
    (-0.0225, 0.06),
    (-0.12, 0.58),
    (0.43, -0.06),
    (0.0225, -0.06),
];

pub(crate) fn point_in_triangle(px: f32, py: f32, tri: [(f32, f32); 3]) -> bool {
    let (x1, y1) = tri[0];
    let (x2, y2) = tri[1];
    let (x3, y3) = tri[2];
    let d1 = (px - x2) * (y1 - y2) - (x1 - x2) * (py - y2);
    let d2 = (px - x3) * (y2 - y3) - (x2 - x3) * (py - y3);
    let d3 = (px - x1) * (y3 - y1) - (x3 - x1) * (py - y1);
    let has_neg = d1 < 0.0 || d2 < 0.0 || d3 < 0.0;
    let has_pos = d1 > 0.0 || d2 > 0.0 || d3 > 0.0;
    !(has_neg && has_pos)
}

fn point_to_segment_dist(px: f32, py: f32, a: (f32, f32), b: (f32, f32)) -> f32 {
    let abx = b.0 - a.0;
    let aby = b.1 - a.1;
    let len_sq = abx * abx + aby * aby;
    if len_sq <= 1e-8 {
        return (px - a.0).hypot(py - a.1);
    }
    let t = (((px - a.0) * abx + (py - a.1) * aby) / len_sq).clamp(0.0, 1.0);
    let proj_x = a.0 + abx * t;
    let proj_y = a.1 + aby * t;
    (px - proj_x).hypot(py - proj_y)
}

fn dist_to_bolt_outline(px: f32, py: f32) -> f32 {
    let n = BRAND_BOLT_OUTLINE.len();
    let mut best = f32::MAX;
    for i in 0..n {
        let d = point_to_segment_dist(
            px,
            py,
            BRAND_BOLT_OUTLINE[i],
            BRAND_BOLT_OUTLINE[(i + 1) % n],
        );
        if d < best {
            best = d;
        }
    }
    best
}

/// 生成 32x32 抗锯齿的 RGBA 品牌图标，和 `icons::draw_brand_logo` 一致
/// （`fill_ratio`：`0.0` 为空闲镂空线框，`0.5` 为连接中的充能，`1.0` 为实心活动态）。
pub fn build_brand_icon(fill_ratio: f32) -> egui::IconData {
    let size = 32usize;
    let mut rgba = vec![0u8; size * size * 4];
    let bg_top = [227.0_f32, 134.0, 103.0]; // #E38667
    let bg_bot = [204.0_f32, 104.0, 72.0]; // #CC6848
    let fg = [255.0_f32, 255.0, 255.0];

    let fill_clamped = fill_ratio.clamp(0.0, 1.0);
    let y_cut = 0.58 - 1.16 * fill_clamped;
    // 32x32 上大约 1.8 像素的清晰描边（缩小到 16x16 的 Windows 托盘仍然干净）
    let stroke_half = if fill_clamped < 0.99 {
        0.056_f32
    } else {
        0.042_f32
    };

    let half = size as f32 * 0.5;
    let corner_r = size as f32 * 0.25;
    let inner_box = half - corner_r;

    for y in 0..size {
        for x in 0..size {
            let mut r_acc = 0.0_f32;
            let mut g_acc = 0.0_f32;
            let mut b_acc = 0.0_f32;
            let mut a_acc = 0.0_f32;

            for sy in 0..4 {
                for sx in 0..4 {
                    let fx = x as f32 + (sx as f32 + 0.5) * 0.25;
                    let fy = y as f32 + (sy as f32 + 0.5) * 0.25;
                    let dx = (fx - half).abs() - inner_box;
                    let dy = (fy - half).abs() - inner_box;
                    let dist = dx.max(0.0).hypot(dy.max(0.0));
                    if dist <= corner_r {
                        let nx = (fx - half) / half;
                        let ny = (fy - half) / half;
                        let on_outline = dist_to_bolt_outline(nx, ny) <= stroke_half;
                        let in_fill = fill_clamped > 0.01
                            && ny >= y_cut
                            && (point_in_triangle(nx, ny, BRAND_BOLT_UPPER)
                                || point_in_triangle(nx, ny, BRAND_BOLT_LOWER));
                        let col = if on_outline || in_fill {
                            fg
                        } else {
                            let ty = (fy / size as f32).clamp(0.0, 1.0);
                            let mut c = [
                                bg_top[0] + (bg_bot[0] - bg_top[0]) * ty,
                                bg_top[1] + (bg_bot[1] - bg_top[1]) * ty,
                                bg_top[2] + (bg_bot[2] - bg_top[2]) * ty,
                            ];
                            // 轻微的对称外轮廓，和 `draw_brand_logo` 一致
                            let edge_dist = if dx > 0.0 && dy > 0.0 {
                                corner_r - dist
                            } else {
                                (half - (fx - half).abs()).min(half - (fy - half).abs())
                            };
                            if edge_dist <= 0.9 {
                                let shade = 0.93_f32;
                                c[0] *= shade;
                                c[1] *= shade;
                                c[2] *= shade;
                            }
                            c
                        };
                        r_acc += col[0];
                        g_acc += col[1];
                        b_acc += col[2];
                        a_acc += 255.0;
                    }
                }
            }

            let idx = (y * size + x) * 4;
            if a_acc > 0.0 {
                let samples = a_acc / 255.0;
                rgba[idx] = (r_acc / samples).round() as u8;
                rgba[idx + 1] = (g_acc / samples).round() as u8;
                rgba[idx + 2] = (b_acc / samples).round() as u8;
                rgba[idx + 3] = (a_acc / 16.0).round() as u8;
            }
        }
    }

    egui::IconData {
        rgba,
        width: size as u32,
        height: size as u32,
    }
}

/// 生成实心的 32x32 窗口和任务栏 RGBA 图标，和 `assets/app.ico` 一致。
/// macOS 不走这里：Dock 图标来自 bundle 里的 `GameAccel.icns`，运行时再设一次
/// 会用这张全出血位图盖掉它（见 `main` 里 viewport icon 的说明）。
#[cfg_attr(target_os = "macos", allow(dead_code))]
pub fn build_app_icon() -> egui::IconData {
    build_brand_icon(1.0)
}

const MONO_PROBE_SAMPLE: &str = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ.:/-+%";
const MONO_CALIB_SAMPLE: &str = "0123456789ABCDEF";
const CN_PROBE_SAMPLE: &str = "连接总览加速节点分流日志设置";
const CN_MONO_CALIB_SAMPLE: &str = "主国内不限测速超时";
const CALIB_FONT_SIZE: f32 = 32.0;
const CALIB_PPP: f32 = 2.0;
const CALIB_STEP: f32 = 0.25;
const CALIB_MAX_ABS: f32 = 0.25;

/// 用 `epaint` 真实解析并光栅化样例字形，验证候选字体文件：
/// 1. 不会在 `ab_glyph` 解析或 `units_per_em` 校验时触发 panic；
/// 2. 独立包含 `sample` 的全部字形（不依赖内置回退字体）；
/// 3. 确实能光栅化出可见墨水轮廓（排除空字形/纯位图字体）。
pub(crate) fn validate_font_candidate(bytes: Vec<u8>, sample: &str) -> Result<Vec<u8>, String> {
    let font_data = Arc::new(FontData::from_owned(bytes));
    let probe_data = Arc::clone(&font_data);
    let sample_owned = sample.to_owned();

    let probe_res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
        let mut defs = FontDefinitions::empty();
        defs.font_data.insert("probe".to_owned(), probe_data);
        defs.families
            .insert(FontFamily::Proportional, vec!["probe".to_owned()]);

        let mut fonts = egui::epaint::text::FontsImpl::new(CALIB_PPP, 1024, defs);
        let font_id = FontId::new(CALIB_FONT_SIZE, FontFamily::Proportional);
        if !fonts.has_glyphs(&font_id, &sample_owned) {
            return Err("缺少必需字形".to_owned());
        }
        let job =
            egui::text::LayoutJob::simple(sample_owned, font_id, Color32::WHITE, f32::INFINITY);
        let galley = egui::epaint::text::layout(&mut fonts, Arc::new(job));
        if !galley.mesh_bounds.is_positive() || galley.mesh_bounds.height() < 8.0 {
            return Err("字形未能光栅化出有效轮廓".to_owned());
        }
        Ok(())
    }));

    match probe_res {
        Ok(Ok(())) => {
            let owned = Arc::into_inner(font_data)
                .expect("probe FontsImpl has already been dropped")
                .font
                .into_owned();
            Ok(owned)
        }
        Ok(Err(reason)) => Err(reason),
        Err(_) => Err("ab_glyph 解析失败".to_owned()),
    }
}

/// 测量单行样例文本在 `epaint` 中的行框中心 (`galley.rect.center().y`) 与
/// 实际渲染墨水中心 (`galley.mesh_bounds.center().y`)。
fn measure_row_and_ink_center(
    defs: FontDefinitions,
    family: FontFamily,
    sample: &str,
) -> Option<(f32, f32)> {
    let mut fonts = egui::epaint::text::FontsImpl::new(CALIB_PPP, 1024, defs);
    let job = egui::text::LayoutJob::simple(
        sample.to_owned(),
        FontId::new(CALIB_FONT_SIZE, family),
        Color32::WHITE,
        f32::INFINITY,
    );
    let galley = egui::epaint::text::layout(&mut fonts, Arc::new(job));
    if galley.mesh_bounds.is_positive() {
        Some((galley.rect.center().y, galley.mesh_bounds.center().y))
    } else {
        None
    }
}

/// 通过 `epaint` 实测字形墨水中心与行框中心的偏差，自动计算 `y_offset_factor`：
/// 让不同操作系统、不同字体族的字形都落在行框正中，不再把 Windows 的
/// `consola.ttf` / `msyh.ttc` 经验偏移量硬套到 macOS 字体上。
fn calibrate_y_offset_factor(
    mut build_defs: impl FnMut(f32) -> FontDefinitions,
    family: FontFamily,
    sample: &str,
) -> f32 {
    let Some((row_cy, ink_cy_0)) =
        measure_row_and_ink_center(build_defs(0.0), family.clone(), sample)
    else {
        return 0.0;
    };
    let Some((_, ink_cy_step)) = measure_row_and_ink_center(build_defs(CALIB_STEP), family, sample)
    else {
        return 0.0;
    };
    let slope = (ink_cy_step - ink_cy_0) / CALIB_STEP;
    if slope.abs() < 1.0 {
        return 0.0;
    }
    ((row_cy - ink_cy_0) / slope).clamp(-CALIB_MAX_ABS, CALIB_MAX_ABS)
}

#[derive(Debug, Clone)]
pub(crate) struct FontSetupReport {
    pub mono_path: Option<&'static str>,
    pub cn_path: Option<&'static str>,
    pub mono_y_offset_factor: f32,
    pub prop_cn_y_offset_factor: f32,
    pub mono_cn_y_offset_factor: f32,
}

pub(crate) fn build_font_definitions() -> (FontDefinitions, FontSetupReport) {
    let mut fonts = FontDefinitions::default();

    #[cfg(target_os = "macos")]
    let mono_candidates: &[&'static str] = &[
        "/System/Library/Fonts/Menlo.ttc",
        "/System/Library/Fonts/Monaco.ttf",
        "/System/Library/Fonts/Supplemental/Courier New.ttf",
    ];
    // 先用真正的等宽数字字体，给 IP:port 列、速度、RTT 和日志时间戳用
    #[cfg(not(target_os = "macos"))]
    let mono_candidates: &[&'static str] = &[
        r"C:\Windows\Fonts\consola.ttf",
        r"C:\Windows\Fonts\CascadiaMono.ttf",
        r"C:\Windows\Fonts\lucon.ttf",
    ];

    let mut mono_bytes: Option<Vec<u8>> = None;
    let mut mono_path: Option<&'static str> = None;
    for &path in mono_candidates {
        let Ok(raw) = std::fs::read(path) else {
            continue;
        };
        match validate_font_candidate(raw, MONO_PROBE_SAMPLE) {
            Ok(valid) => {
                mono_bytes = Some(valid);
                mono_path = Some(path);
                break;
            }
            Err(reason) => {
                crate::logger::log_line(
                    "WARN",
                    &format!("跳过不可用的等宽字体候选 {path}: {reason}"),
                );
            }
        }
    }

    let mut mono_y_offset_factor = 0.0_f32;
    if let Some(ref bytes) = mono_bytes {
        mono_y_offset_factor = calibrate_y_offset_factor(
            |factor| {
                let mut defs = FontDefinitions::empty();
                let mut data = FontData::from_owned(bytes.clone());
                data.tweak.y_offset_factor = factor;
                defs.font_data.insert("m".to_owned(), Arc::new(data));
                defs.families
                    .insert(FontFamily::Monospace, vec!["m".to_owned()]);
                defs
            },
            FontFamily::Monospace,
            MONO_CALIB_SAMPLE,
        );

        let mut mono_data = FontData::from_owned(bytes.clone());
        mono_data.tweak.y_offset_factor = mono_y_offset_factor;
        fonts
            .font_data
            .insert("system_mono".to_owned(), Arc::new(mono_data));
        fonts
            .families
            .entry(FontFamily::Monospace)
            .or_default()
            .insert(0, "system_mono".to_owned());
    }

    #[cfg(target_os = "macos")]
    let cn_candidates: &[&'static str] = &[
        "/System/Library/Fonts/Hiragino Sans GB.ttc",
        "/System/Library/Fonts/STHeiti Medium.ttc",
        "/System/Library/Fonts/STHeiti Light.ttc",
        "/System/Library/Fonts/PingFang.ttc",
        "/System/Library/Fonts/Supplemental/Songti.ttc",
    ];
    // 界面文案和等宽回退用的中文字体。
    #[cfg(not(target_os = "macos"))]
    let cn_candidates: &[&'static str] = &[
        r"C:\Windows\Fonts\msyh.ttc",
        r"C:\Windows\Fonts\msyh.ttf",
        r"C:\Windows\Fonts\simhei.ttf",
    ];

    let mut cn_path: Option<&'static str> = None;
    let mut prop_cn_y_offset_factor = 0.0_f32;
    let mut mono_cn_y_offset_factor = 0.0_f32;
    for &path in cn_candidates {
        let Ok(raw) = std::fs::read(path) else {
            continue;
        };
        let bytes = match validate_font_candidate(raw, CN_PROBE_SAMPLE) {
            Ok(valid) => valid,
            Err(reason) => {
                crate::logger::log_line(
                    "WARN",
                    &format!("跳过不可用的中文字体候选 {path}: {reason}"),
                );
                continue;
            }
        };

        prop_cn_y_offset_factor = calibrate_y_offset_factor(
            |factor| {
                let mut defs = FontDefinitions::empty();
                let mut data = FontData::from_owned(bytes.clone());
                data.tweak.y_offset_factor = factor;
                defs.font_data.insert("cn".to_owned(), Arc::new(data));
                defs.families
                    .insert(FontFamily::Proportional, vec!["cn".to_owned()]);
                defs
            },
            FontFamily::Proportional,
            CN_PROBE_SAMPLE,
        );

        // 在等宽字体行框 (`system_mono` 为主，中文为回退) 里单独校准中文回退偏移，
        // 把 `epaint` 混排时的 `0.5 * (font_height - font_impl_height)` 一并纳入计算，
        // 确保 `主 164 ms`、`国内 20 ms`、`13.83 GB / 不限` 中英文落在同一条光学中线上。
        mono_cn_y_offset_factor = if let Some(ref m_bytes) = mono_bytes {
            calibrate_y_offset_factor(
                |factor| {
                    let mut defs = FontDefinitions::empty();
                    let mut m_data = FontData::from_owned(m_bytes.clone());
                    m_data.tweak.y_offset_factor = mono_y_offset_factor;
                    let mut cn_data = FontData::from_owned(bytes.clone());
                    cn_data.tweak.y_offset_factor = factor;
                    defs.font_data.insert("m".to_owned(), Arc::new(m_data));
                    defs.font_data.insert("cn".to_owned(), Arc::new(cn_data));
                    defs.families
                        .insert(FontFamily::Monospace, vec!["m".to_owned(), "cn".to_owned()]);
                    defs
                },
                FontFamily::Monospace,
                CN_MONO_CALIB_SAMPLE,
            )
        } else {
            prop_cn_y_offset_factor
        };

        let mut prop_data = FontData::from_owned(bytes.clone());
        prop_data.tweak.y_offset_factor = prop_cn_y_offset_factor;
        fonts
            .font_data
            .insert("cn_font".to_owned(), Arc::new(prop_data));
        fonts
            .families
            .entry(FontFamily::Proportional)
            .or_default()
            .insert(0, "cn_font".to_owned());

        let mut mono_cn = FontData::from_owned(bytes);
        mono_cn.tweak.y_offset_factor = mono_cn_y_offset_factor;
        fonts
            .font_data
            .insert("cn_font_mono".to_owned(), Arc::new(mono_cn));
        fonts
            .families
            .entry(FontFamily::Monospace)
            .or_default()
            .push("cn_font_mono".to_owned());

        cn_path = Some(path);
        break;
    }

    let report = FontSetupReport {
        mono_path,
        cn_path,
        mono_y_offset_factor,
        prop_cn_y_offset_factor,
        mono_cn_y_offset_factor,
    };
    (fonts, report)
}

pub fn configure_fonts(ctx: &egui::Context) {
    let (fonts, report) = build_font_definitions();

    // egui 自带的 `default_fonts` 没有中文，缺了系统字体就会把每个中文标签画成方框。
    // 说出来，不要静默失败。
    if let Some(path) = report.cn_path {
        crate::logger::log_line(
            "INFO",
            &format!(
                "已加载中文字体: {path} (prop_y={:+.3}, mono_cn_y={:+.3})",
                report.prop_cn_y_offset_factor, report.mono_cn_y_offset_factor
            ),
        );
    } else {
        crate::logger::log_line("WARN", "未找到可用的中文字体，界面中文可能显示为方框");
    }
    if let Some(path) = report.mono_path {
        crate::logger::log_line(
            "INFO",
            &format!(
                "已加载等宽字体: {path} (mono_y={:+.3})",
                report.mono_y_offset_factor
            ),
        );
    } else {
        crate::logger::log_line("WARN", "未找到系统等宽字体，数字与地址回退到内置字体");
    }

    ctx.set_fonts(fonts);
}

pub fn apply_theme(ctx: &egui::Context, p: ThemePalette) {
    let mut style = (*ctx.style()).clone();
    style.spacing.item_spacing = Vec2::new(8.0, 8.0);
    style.spacing.button_padding = Vec2::new(12.0, 6.0);

    let mut scroll = egui::style::ScrollStyle::floating();
    scroll.bar_width = 5.0;
    scroll.floating_width = 2.5;
    scroll.floating_allocated_width = 0.0;
    scroll.dormant_handle_opacity = 0.12;
    scroll.active_handle_opacity = 0.28;
    scroll.interact_handle_opacity = 0.48;
    style.spacing.scroll = scroll;

    let mut visuals = if p.is_dark {
        egui::Visuals::dark()
    } else {
        egui::Visuals::light()
    };

    visuals.panel_fill = p.bg_root;
    visuals.window_fill = p.bg_card;
    visuals.extreme_bg_color = p.bg_input;
    visuals.selection.bg_fill = p.accent_soft;
    visuals.selection.stroke = Stroke::new(1.0_f32, p.accent);

    visuals.widgets.noninteractive.bg_fill = p.bg_card;
    visuals.widgets.noninteractive.bg_stroke = Stroke::new(1.0_f32, p.border_subtle);
    visuals.widgets.noninteractive.fg_stroke = Stroke::new(1.0_f32, p.text_primary);

    visuals.widgets.inactive.bg_fill = p.bg_card_alt;
    visuals.widgets.inactive.weak_bg_fill = p.bg_card_alt;
    visuals.widgets.inactive.bg_stroke = Stroke::new(1.0_f32, p.border_subtle);
    visuals.widgets.inactive.fg_stroke = Stroke::new(1.0_f32, p.text_primary);
    visuals.widgets.inactive.corner_radius = CornerRadius::same(8);

    visuals.widgets.hovered.bg_fill = p.bg_nav_hover;
    visuals.widgets.hovered.weak_bg_fill = p.bg_nav_hover;
    visuals.widgets.hovered.bg_stroke = Stroke::new(1.0_f32, p.border_strong);
    visuals.widgets.hovered.fg_stroke = Stroke::new(1.0_f32, p.text_primary);
    visuals.widgets.hovered.corner_radius = CornerRadius::same(8);

    visuals.widgets.active.bg_fill = p.bg_nav_active;
    visuals.widgets.active.weak_bg_fill = p.bg_nav_active;
    visuals.widgets.active.bg_stroke = Stroke::new(1.0_f32, p.border_strong);
    visuals.widgets.active.fg_stroke = Stroke::new(1.0_f32, p.text_primary);
    visuals.widgets.active.corner_radius = CornerRadius::same(8);

    visuals.widgets.open.bg_fill = p.bg_nav_active;
    visuals.widgets.open.weak_bg_fill = p.bg_nav_active;
    visuals.widgets.open.bg_stroke = Stroke::new(1.0_f32, p.border_strong);
    visuals.widgets.open.fg_stroke = Stroke::new(1.0_f32, p.text_primary);
    visuals.widgets.open.corner_radius = CornerRadius::same(8);

    style.visuals = visuals;
    ctx.set_style(style);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_font_candidate_rejects_corrupt_bytes_without_panicking() {
        let err = validate_font_candidate(b"not a valid ttf or ttc file".to_vec(), CN_PROBE_SAMPLE)
            .expect_err("corrupt bytes must be rejected instead of panicking");
        assert!(!err.is_empty());
    }

    #[test]
    fn system_fonts_load_cover_ui_glyphs_and_align_optically() {
        let (defs, report) = build_font_definitions();
        eprintln!("font report: {report:?}");

        assert!(
            report.cn_path.is_some(),
            "expected a valid system CJK font on this OS"
        );
        assert!(
            report.mono_path.is_some(),
            "expected a valid system monospace font on this OS"
        );

        let mut fonts = egui::epaint::text::FontsImpl::new(2.0, 2048, defs);

        let ui_chars = "连接总览隧道保护中游戏分流节点设置日志自定义规则国内出口主节点\
                        0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz\
                        ·…›±「」→↑↓●○:/.-+%()";
        for family in [FontFamily::Proportional, FontFamily::Monospace] {
            let font_id = FontId::new(FONT_BODY, family.clone());
            let missing: Vec<char> = ui_chars
                .chars()
                .filter(|&c| !fonts.has_glyph(&font_id, c))
                .collect();
            assert!(
                missing.is_empty(),
                "family {family:?} missing UI glyphs: {missing:?}"
            );
        }

        let measure = |fonts: &mut egui::epaint::text::FontsImpl,
                       family: FontFamily,
                       size: f32,
                       text: &str| {
            let job = egui::text::LayoutJob::simple(
                text.to_owned(),
                FontId::new(size, family),
                Color32::WHITE,
                f32::INFINITY,
            );
            let galley = egui::epaint::text::layout(fonts, Arc::new(job));
            assert!(
                galley.mesh_bounds.is_positive(),
                "empty mesh_bounds for {text:?}"
            );
            (galley.rect, galley.mesh_bounds)
        };

        for size in [FONT_XS, FONT_SM, FONT_BODY, FONT_SUB, FONT_TITLE] {
            let (prop_rect, prop_cn_mesh) = measure(
                &mut fonts,
                FontFamily::Proportional,
                size,
                "连接总览加速节点",
            );
            let prop_row_cy = prop_rect.center().y;
            let prop_cn_cy = prop_cn_mesh.center().y;
            let prop_err = (prop_cn_cy - prop_row_cy).abs();
            assert!(
                prop_err <= 1.0,
                "Proportional CJK vertical offset too large at {size}pt: \
                 row_cy={prop_row_cy:.2}, ink_cy={prop_cn_cy:.2}, err={prop_err:.2}"
            );

            let (mono_rect, mono_ascii_mesh) =
                measure(&mut fonts, FontFamily::Monospace, size, "127.0.0.1:1080");
            let mono_row_cy = mono_rect.center().y;
            let mono_ascii_cy = mono_ascii_mesh.center().y;
            let mono_ascii_err = (mono_ascii_cy - mono_row_cy).abs();
            assert!(
                mono_ascii_err <= 1.0,
                "Monospace ASCII vertical offset too large at {size}pt: \
                 row_cy={mono_row_cy:.2}, ink_cy={mono_ascii_cy:.2}, err={mono_ascii_err:.2}"
            );

            let (_, mono_desc_mesh) =
                measure(&mut fonts, FontFamily::Monospace, size, "Agjpqy0123");
            assert!(
                mono_desc_mesh.min.y >= -1.0 && mono_desc_mesh.max.y <= mono_rect.max.y + 1.0,
                "Monospace ascender/descender clips row box at {size}pt: \
                 row={mono_rect:?}, mesh={mono_desc_mesh:?}"
            );

            let (_, mono_cn_mesh) = measure(
                &mut fonts,
                FontFamily::Monospace,
                size,
                "主国内不限测速超时",
            );
            let mono_cn_cy = mono_cn_mesh.center().y;
            let mono_cn_err = (mono_cn_cy - mono_row_cy).abs();
            assert!(
                mono_cn_err <= 1.0,
                "Monospace CJK fallback vertical offset too large at {size}pt: \
                 row_cy={mono_row_cy:.2}, ink_cy={mono_cn_cy:.2}, err={mono_cn_err:.2}"
            );

            let mixed_step = (mono_ascii_cy - mono_cn_cy).abs();
            assert!(
                mixed_step <= 1.0,
                "Monospace ASCII vs CJK vertical stair-step too large at {size}pt: \
                 ascii_cy={mono_ascii_cy:.2}, cn_cy={mono_cn_cy:.2}, step={mixed_step:.2}"
            );

            if (size - FONT_BODY).abs() < 0.01 {
                eprintln!(
                    "metrics@{size}pt: prop_row=[0..{:.2}] prop_cn=[{:.2}..{:.2}] \
                     mono_row=[0..{:.2}] mono_ascii=[{:.2}..{:.2}] mono_desc=[{:.2}..{:.2}] \
                     mono_cn=[{:.2}..{:.2}]",
                    prop_rect.max.y,
                    prop_cn_mesh.min.y,
                    prop_cn_mesh.max.y,
                    mono_rect.max.y,
                    mono_ascii_mesh.min.y,
                    mono_ascii_mesh.max.y,
                    mono_desc_mesh.min.y,
                    mono_desc_mesh.max.y,
                    mono_cn_mesh.min.y,
                    mono_cn_mesh.max.y,
                );
            }
        }
    }
}
