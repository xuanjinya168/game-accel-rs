use crate::theme::{BRAND_BOLT_LOWER, BRAND_BOLT_UPPER, point_in_triangle};
use eframe::egui::{self, Color32, FontData, FontDefinitions, FontFamily, FontId};
use std::sync::Arc;

/// macOS 顶部菜单栏 2x Retina 模板图尺寸（`64 × 22 pt`）。
/// `tray-icon` 会把 `height > 22` 的图像等比缩放到 `22 pt` 逻辑高度，
/// 因此 `44 px` 物理高度在 Retina 屏上正好 1:1 物理像素对齐、不发糊，
/// 固定 `128 px` 宽度可避免速率位数波动时菜单栏左右抖动。
pub(crate) const MENUBAR_W: u32 = 128;
pub(crate) const MENUBAR_H: u32 = 44;

const ICON_LEFT: f32 = 2.0;
const ICON_TOP: f32 = 5.0;
const ICON_SIZE: f32 = 34.0;

const ARROW_CX: f32 = 46.5;
const ROW_UP_CY: f32 = 11.5;
const ROW_DOWN_CY: f32 = 32.5;
const TEXT_MIN_X: f32 = 55.0;
const TEXT_RIGHT_X: f32 = 125.0;
const SPEED_FONT_PX: f32 = 17.0;

/// 把字节每秒速率格式化为紧凑字符串（最多 6 个字符，如 `0K/s`、`12K/s`、`1.4M/s`、`1.2G/s`）。
pub(crate) fn compact_rate(bps: f64) -> String {
    let bps = if bps.is_finite() { bps.max(0.0) } else { 0.0 };
    const KB: f64 = 1024.0;
    const MB: f64 = KB * 1024.0;
    const GB: f64 = MB * 1024.0;
    if bps < KB {
        "0K/s".to_string()
    } else if bps < 999.5 * KB {
        format!("{:.0}K/s", bps / KB)
    } else if bps < 9.95 * MB {
        format!("{:.1}M/s", bps / MB)
    } else if bps < 999.5 * MB {
        format!("{:.0}M/s", bps / MB)
    } else if bps < 99.95 * GB {
        format!("{:.1}G/s", bps / GB)
    } else {
        format!("{:.0}G/s", bps / GB)
    }
}

/// 生成 macOS 菜单栏上下两行的实时速度文本：上行上传、下行下载。
pub(crate) fn format_menubar_speed_lines(tx_bps: f64, rx_bps: f64) -> (String, String) {
    (compact_rate(tx_bps), compact_rate(rx_bps))
}

/// 缓存 `epaint` 等宽字体与图集，按秒将品牌图标与上下双行实时网速光栅化为 2x Retina 模板 RGBA。
pub(crate) struct MenubarSpeedRenderer {
    fonts: egui::epaint::text::Fonts,
}

impl MenubarSpeedRenderer {
    pub(crate) fn new() -> Self {
        let mut defs = FontDefinitions::default();

        #[cfg(target_os = "macos")]
        let candidates: &[&str] = &[
            "/System/Library/Fonts/Menlo.ttc",
            "/System/Library/Fonts/Monaco.ttf",
            "/System/Library/Fonts/Supplemental/Courier New.ttf",
        ];
        #[cfg(not(target_os = "macos"))]
        let candidates: &[&str] = &[
            r"C:\Windows\Fonts\consola.ttf",
            r"C:\Windows\Fonts\CascadiaMono.ttf",
            r"C:\Windows\Fonts\lucon.ttf",
        ];

        for &path in candidates {
            let Ok(bytes) = std::fs::read(path) else {
                continue;
            };
            if let Ok(valid) = crate::theme::validate_font_candidate(bytes, "0123456789.KMGB/s") {
                defs.font_data.insert(
                    "menubar_mono".to_owned(),
                    Arc::new(FontData::from_owned(valid)),
                );
                defs.families
                    .entry(FontFamily::Monospace)
                    .or_default()
                    .insert(0, "menubar_mono".to_owned());
                break;
            }
        }

        // `ppp = 1.0` 直接以目标 2x 物理像素坐标光栅化，无需额外缩放。
        let fonts = egui::epaint::text::Fonts::new(1.0, 1024, defs);
        Self { fonts }
    }

    /// 渲染 `128 × 44` 的 RGBA 模板图（RGB 固定黑色、信息在 Alpha 通道），
    /// macOS `NSImage.isTemplate = true` 会按浅色/深色菜单栏与点击高亮自动着色。
    pub(crate) fn render_rgba(&mut self, up_text: &str, down_text: &str) -> Vec<u8> {
        let w = MENUBAR_W as usize;
        let h = MENUBAR_H as usize;
        let mut rgba = vec![0u8; w * h * 4];

        // 1. 左侧品牌闪电圆角方块（镂空闪电，浅/深色菜单栏均清晰可辨）
        draw_template_brand_mark(&mut rgba, w, h);

        // 2. 右侧上下双行矢量箭头 + 等宽右对齐速度
        draw_template_arrow(&mut rgba, w, h, ARROW_CX, ROW_UP_CY, true);
        draw_template_arrow(&mut rgba, w, h, ARROW_CX, ROW_DOWN_CY, false);

        self.blit_row_text(&mut rgba, w, h, up_text, ROW_UP_CY);
        self.blit_row_text(&mut rgba, w, h, down_text, ROW_DOWN_CY);

        rgba
    }

    fn blit_row_text(&mut self, rgba: &mut [u8], w: usize, h: usize, text: &str, row_cy: f32) {
        let galley = self.fonts.layout_no_wrap(
            text.to_owned(),
            FontId::monospace(SPEED_FONT_PX),
            Color32::WHITE,
        );
        let Some(row) = galley.rows.first() else {
            return;
        };
        if !galley.mesh_bounds.is_positive() {
            return;
        }

        // 水平右对齐到 `TEXT_RIGHT_X`（并保证不撞左侧箭头），垂直按真实墨水边界居中到 `row_cy`。
        let ink_w = galley.mesh_bounds.max.x;
        let origin_x = (TEXT_RIGHT_X - ink_w).max(TEXT_MIN_X);
        let origin_y = row_cy - galley.mesh_bounds.center().y;

        let atlas_arc = self.fonts.texture_atlas();
        let atlas = atlas_arc.lock();
        let img = atlas.image();

        for glyph in &row.glyphs {
            let uv = glyph.uv_rect;
            if uv.is_nothing() {
                continue;
            }
            let dst_x0 = (origin_x + glyph.pos.x + uv.offset.x).round() as i32;
            let dst_y0 = (origin_y + glyph.pos.y + uv.offset.y).round() as i32;
            let u0 = uv.min[0] as usize;
            let v0 = uv.min[1] as usize;
            let u1 = uv.max[0] as usize;
            let v1 = uv.max[1] as usize;

            for v in v0..v1 {
                let dy = dst_y0 + (v - v0) as i32;
                if dy < 0 || dy >= h as i32 {
                    continue;
                }
                for u in u0..u1 {
                    let dx = dst_x0 + (u - u0) as i32;
                    if dx < 0 || dx >= w as i32 {
                        continue;
                    }
                    let cov = img[(u, v)];
                    if cov <= 0.0 {
                        continue;
                    }
                    // 对齐 `epaint::FontImage::srgba_pixels` 的覆盖率伽马曲线，
                    // 让 8.5pt @ 2x 的细笔画在 Retina 菜单栏上保持饱满清晰。
                    let alpha = (cov.powf(0.65) * 245.0).round().clamp(0.0, 255.0) as u8;
                    blend_alpha(rgba, w, dx as usize, dy as usize, alpha);
                }
            }
        }
    }
}

#[inline]
fn blend_alpha(rgba: &mut [u8], w: usize, x: usize, y: usize, a: u8) {
    let idx = (y * w + x) * 4 + 3;
    if a > rgba[idx] {
        rgba[idx] = a;
    }
}

/// 4×4 超采样绘制左侧 34×34 品牌圆角方块（闪电内部镂空为透明）。
fn draw_template_brand_mark(rgba: &mut [u8], w: usize, h: usize) {
    let half = ICON_SIZE * 0.5;
    let cx = ICON_LEFT + half;
    let cy = ICON_TOP + half;
    let corner_r = ICON_SIZE * 0.25;
    let inner_box = half - corner_r;

    let x_start = (ICON_LEFT.floor() as isize).max(0) as usize;
    let x_end = ((ICON_LEFT + ICON_SIZE).ceil() as usize).min(w);
    let y_start = (ICON_TOP.floor() as isize).max(0) as usize;
    let y_end = ((ICON_TOP + ICON_SIZE).ceil() as usize).min(h);

    for y in y_start..y_end {
        for x in x_start..x_end {
            let mut hits = 0u32;
            for sy in 0..4 {
                for sx in 0..4 {
                    let fx = x as f32 + (sx as f32 + 0.5) * 0.25;
                    let fy = y as f32 + (sy as f32 + 0.5) * 0.25;
                    let dx = (fx - cx).abs() - inner_box;
                    let dy = (fy - cy).abs() - inner_box;
                    let dist = dx.max(0.0).hypot(dy.max(0.0));
                    if dist <= corner_r {
                        let nx = (fx - cx) / half;
                        let ny = (fy - cy) / half;
                        let in_bolt = point_in_triangle(nx, ny, BRAND_BOLT_UPPER)
                            || point_in_triangle(nx, ny, BRAND_BOLT_LOWER)
                            || (nx.abs() <= 0.06 && ny.abs() <= 0.045);
                        if !in_bolt {
                            hits += 1;
                        }
                    }
                }
            }
            if hits > 0 {
                let alpha = ((hits as f32 / 16.0) * 235.0).round() as u8;
                blend_alpha(rgba, w, x, y, alpha);
            }
        }
    }
}

/// 4×4 超采样绘制清晰的上下矢量流向箭头。
fn draw_template_arrow(rgba: &mut [u8], w: usize, h: usize, cx: f32, cy: f32, up: bool) {
    let half_h = 5.0_f32;
    let wing = 3.4_f32;
    let stroke_r = 1.0_f32;

    let top = (cx, cy - half_h);
    let bot = (cx, cy + half_h);
    let segs = if up {
        [
            (bot, top),
            (top, (cx - wing, top.1 + wing)),
            (top, (cx + wing, top.1 + wing)),
        ]
    } else {
        [
            (top, bot),
            (bot, (cx - wing, bot.1 - wing)),
            (bot, (cx + wing, bot.1 - wing)),
        ]
    };

    let x_start = ((cx - wing - stroke_r - 1.0).floor() as isize).max(0) as usize;
    let x_end = ((cx + wing + stroke_r + 1.0).ceil() as usize).min(w);
    let y_start = ((cy - half_h - stroke_r - 1.0).floor() as isize).max(0) as usize;
    let y_end = ((cy + half_h + stroke_r + 1.0).ceil() as usize).min(h);

    for y in y_start..y_end {
        for x in x_start..x_end {
            let mut hits = 0u32;
            for sy in 0..4 {
                for sx in 0..4 {
                    let px = x as f32 + (sx as f32 + 0.5) * 0.25;
                    let py = y as f32 + (sy as f32 + 0.5) * 0.25;
                    let d = segs
                        .iter()
                        .map(|&(a, b)| dist_point_to_seg(px, py, a, b))
                        .fold(f32::MAX, f32::min);
                    if d <= stroke_r {
                        hits += 1;
                    }
                }
            }
            if hits > 0 {
                let alpha = ((hits as f32 / 16.0) * 235.0).round() as u8;
                blend_alpha(rgba, w, x, y, alpha);
            }
        }
    }
}

fn dist_point_to_seg(px: f32, py: f32, a: (f32, f32), b: (f32, f32)) -> f32 {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_compact_menubar_speed_lines() {
        assert_eq!(
            format_menubar_speed_lines(0.0, 512.0),
            ("0K/s".to_string(), "0K/s".to_string())
        );
        assert_eq!(
            format_menubar_speed_lines(-50.0, f64::NAN),
            ("0K/s".to_string(), "0K/s".to_string())
        );
        assert_eq!(
            format_menubar_speed_lines(f64::INFINITY, 1024.0),
            ("0K/s".to_string(), "1K/s".to_string())
        );
        assert_eq!(
            format_menubar_speed_lines(12.0 * 1024.0, 1.45 * 1024.0 * 1024.0),
            ("12K/s".to_string(), "1.4M/s".to_string())
        );
        assert_eq!(
            format_menubar_speed_lines(15.2 * 1024.0 * 1024.0, 128.0 * 1024.0 * 1024.0),
            ("15M/s".to_string(), "128M/s".to_string())
        );
        assert_eq!(
            format_menubar_speed_lines(1.25 * 1024.0 * 1024.0 * 1024.0, 999.0 * 1024.0),
            ("1.2G/s".to_string(), "999K/s".to_string())
        );
    }

    #[test]
    fn stacked_menubar_speed_renders_crisp_two_rows_without_clipping_or_overlap() {
        let mut renderer = MenubarSpeedRenderer::new();
        let w = MENUBAR_W as usize;
        let h = MENUBAR_H as usize;

        for (up, down) in [
            ("0K/s", "0K/s"),
            ("12K/s", "1.4M/s"),
            ("999K/s", "999M/s"),
            ("12.8G/s", "1.2G/s"),
        ] {
            let rgba = renderer.render_rgba(up, down);
            assert_eq!(rgba.len(), w * h * 4);

            let alpha_at = |x: usize, y: usize| rgba[(y * w + x) * 4 + 3];

            // 顶边与底边不裁切
            for x in 0..w {
                assert_eq!(
                    alpha_at(x, 0),
                    0,
                    "top edge clipped at x={x} for ({up}, {down})"
                );
                assert_eq!(
                    alpha_at(x, h - 1),
                    0,
                    "bottom edge clipped at x={x} for ({up}, {down})"
                );
            }

            // 右边缘留白、文字不溢出
            for y in 0..h {
                assert_eq!(
                    alpha_at(w - 1, y),
                    0,
                    "right edge overflow at y={y} for ({up}, {down})"
                );
            }

            // 左侧品牌方块有实心外圈与透明闪电中心
            assert!(
                alpha_at(6, 10) > 200,
                "brand squircle body should be opaque"
            );
            assert_eq!(
                alpha_at(19, 22),
                0,
                "brand lightning center should be cutout"
            );

            // 上下两行文字之间在 y=21..=22 保持清晰分隔，无粘连
            for y in 21..=22 {
                for x in 40..w {
                    assert_eq!(
                        alpha_at(x, y),
                        0,
                        "top/bottom rows bled into separator y={y} x={x} for ({up}, {down})"
                    );
                }
            }

            // 箭头与文字之间保持空隙（x=52..=53）
            for y in 0..h {
                for x in 52..=53 {
                    assert_eq!(
                        alpha_at(x, y),
                        0,
                        "arrow collided with text at x={x} y={y} for ({up}, {down})"
                    );
                }
            }

            // 计算上下两行文字的真实墨水垂直范围与中线
            let ink_y_bounds = |y_range: std::ops::Range<usize>| -> (usize, usize) {
                let mut min_y = usize::MAX;
                let mut max_y = 0usize;
                for y in y_range {
                    for x in 54..w {
                        if alpha_at(x, y) > 64 {
                            min_y = min_y.min(y);
                            max_y = max_y.max(y);
                        }
                    }
                }
                (min_y, max_y)
            };

            let (up_min, up_max) = ink_y_bounds(0..22);
            let (dn_min, dn_max) = ink_y_bounds(22..h);
            assert!(up_min < up_max, "top row text empty for {up}");
            assert!(dn_min < dn_max, "bottom row text empty for {down}");

            let up_cy = (up_min + up_max) as f32 * 0.5;
            let dn_cy = (dn_min + dn_max) as f32 * 0.5;
            assert!(
                (up_cy - ROW_UP_CY).abs() <= 1.5,
                "top row off-center for {up}: bounds=[{up_min}..={up_max}], cy={up_cy:.1}"
            );
            assert!(
                (dn_cy - ROW_DOWN_CY).abs() <= 1.5,
                "bottom row off-center for {down}: bounds=[{dn_min}..={dn_max}], cy={dn_cy:.1}"
            );
        }
    }
}
