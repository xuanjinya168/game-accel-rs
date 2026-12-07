#[cfg(target_os = "windows")]
use super::{CARD_H, CARD_RADIUS, FLOATING_CARD_TITLE};
use super::{MENU_H, MENU_W};
use eframe::egui::{self, Pos2};

/// Win32 window title of the floating card viewport, used to find its `HWND` by name.
#[cfg(target_os = "windows")]
fn card_window_title() -> &'static str {
    FLOATING_CARD_TITLE
}

pub(super) fn default_card_pos(ppp: f32, card_w: f32) -> Pos2 {
    #[cfg(target_os = "windows")]
    {
        #[link(name = "user32")]
        unsafe extern "system" {
            fn GetSystemMetrics(n_index: i32) -> i32;
        }
        const SM_CXSCREEN: i32 = 0;
        let screen_w = unsafe { GetSystemMetrics(SM_CXSCREEN) };
        if screen_w > 0 {
            let logical_w = screen_w as f32 / ppp.max(1.0);
            let x = (logical_w - card_w - 28.0).max(20.0);
            return Pos2::new(x, 36.0);
        }
    }
    let _ = (ppp, card_w);
    Pos2::new(960.0, 36.0)
}

/// Pure geometry: place a `(menu_w, menu_h)` popup strictly outside `card` `(x, y, w, h)`
/// with `gap` spacing, clamped inside `work` `(left, top, right, bottom)` inset by `margin`.
#[cfg(any(target_os = "windows", target_os = "macos", test))]
fn place_menu_outside_card(
    card: [i32; 4],
    menu_size: [i32; 2],
    work: [i32; 4],
    gap: i32,
    margin: i32,
) -> [i32; 2] {
    let [cx, cy, cw, ch] = card;
    let [mw, mh] = menu_size;
    let [wl_raw, wt_raw, wr_raw, wb_raw] = work;

    let wl = wl_raw + margin;
    let wt = wt_raw + margin;
    let wr = (wr_raw - margin).max(wl + mw);
    let wb = (wb_raw - margin).max(wt + mh);

    // Clamp only to the work-area edge (not `wb_raw - ch`) so a card placed on top of the
    // taskbar anchors the menu directly `gap` above the taskbar instead of leaving a phantom
    // card-height gap.
    let cl = cx.clamp(wl_raw, (wr_raw - cw).max(wl_raw));
    let ct = cy.clamp(wt_raw, wb_raw);
    let cr = cl + cw;
    let cb = (cy + ch).clamp(wt_raw, wb_raw);

    let centered_x = cl + (cw - mw) / 2;
    let aligned_x = centered_x.clamp(wl, (wr - mw).max(wl));

    let above_y = ct - gap - mh;
    let below_y = cb + gap;
    let fits_above = above_y >= wt;
    let fits_below = below_y + mh <= wb;
    let in_lower_half = (ct + cb) > (wt + wb);

    if in_lower_half && fits_above {
        [aligned_x, above_y]
    } else if !in_lower_half && fits_below {
        [aligned_x, below_y]
    } else if fits_above {
        [aligned_x, above_y]
    } else if fits_below {
        [aligned_x, below_y]
    } else {
        // Ultra-short screen fallback: place beside the card so it still never covers it.
        let side_x = if cl - gap - mw >= wl {
            cl - gap - mw
        } else {
            (cr + gap).min((wr - mw).max(wl))
        };
        let side_y = ct.clamp(wt, (wb - mh).max(wt));
        [side_x, side_y]
    }
}

/// Anchor the context menu strictly outside the floating card's bounds so the speed readout
/// remains completely unobstructed while the menu is open.
pub(super) fn compute_card_menu_pos(
    card_vppp: f32,
    card_w: f32,
    fallback_outer: Option<egui::Rect>,
    zoom: f32,
) -> (Pos2, Option<[i32; 2]>) {
    let ppp = card_vppp.max(1.0);
    #[cfg(not(target_os = "windows"))]
    let _ = (ppp, card_w);
    #[cfg(target_os = "windows")]
    {
        if let Some((hwnd, cx, cy, cw, ch)) = find_own_window_by_size(
            &CARD_HWND,
            (card_w * ppp).round() as i32,
            (CARD_H * ppp).round() as i32,
        ) && let Some((wl, wt, wr, wb)) = monitor_work_rect_for_hwnd(hwnd)
        {
            let mw = (MENU_W * ppp).round() as i32;
            let mh = (MENU_H * ppp).round() as i32;
            let gap = (8.0 * ppp).round() as i32;
            let margin = (8.0 * ppp).round() as i32;
            let [mx, my] =
                place_menu_outside_card([cx, cy, cw, ch], [mw, mh], [wl, wt, wr, wb], gap, margin);
            return (Pos2::new(mx as f32 / ppp, my as f32 / ppp), Some([mx, my]));
        }
    }

    #[cfg(not(target_os = "macos"))]
    let _ = zoom;
    #[cfg(target_os = "macos")]
    if let Some(outer) = fallback_outer
        && let Some((work, _)) = crate::tray::macos_work_area(zoom, None)
    {
        let [x, y] = place_menu_outside_card(
            [
                outer.left() as i32,
                outer.top() as i32,
                outer.width() as i32,
                outer.height() as i32,
            ],
            [MENU_W as i32, MENU_H as i32],
            [
                work.left() as i32,
                work.top() as i32,
                work.right() as i32,
                work.bottom() as i32,
            ],
            8,
            8,
        );
        return (Pos2::new(x as f32, y as f32), None);
    }
    if let Some(outer) = fallback_outer {
        let x = (outer.center().x - MENU_W * 0.5).max(12.0);
        let y = if outer.top() > MENU_H + 20.0 {
            outer.top() - MENU_H - 8.0
        } else {
            outer.bottom() + 8.0
        };
        (Pos2::new(x, y), None)
    } else {
        (Pos2::new(600.0, 200.0), None)
    }
}

/// Cached HWND so we don't `EnumWindows` over every top-level window on each frame.
#[cfg(target_os = "windows")]
static CARD_HWND: std::sync::atomic::AtomicIsize = std::sync::atomic::AtomicIsize::new(0);

/// Whether the taskbar guard should keep the card above the taskbar.
#[cfg(target_os = "windows")]
static KEEP_ABOVE_TASKBAR: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

pub(super) fn set_taskbar_guard(enabled: bool) {
    #[cfg(target_os = "windows")]
    {
        use std::sync::atomic::{AtomicBool, Ordering};
        KEEP_ABOVE_TASKBAR.store(enabled, Ordering::Relaxed);
        if !enabled {
            return;
        }
        static INSTALLED: AtomicBool = AtomicBool::new(false);
        if INSTALLED.swap(true, Ordering::Relaxed) {
            return;
        }
        type WinEventProc = unsafe extern "system" fn(isize, u32, isize, i32, i32, u32, u32);
        #[link(name = "user32")]
        unsafe extern "system" {
            fn SetWinEventHook(
                event_min: u32,
                event_max: u32,
                hmod: isize,
                callback: WinEventProc,
                pid: u32,
                tid: u32,
                flags: u32,
            ) -> isize;
        }
        const EVENT_SYSTEM_FOREGROUND: u32 = 0x0003;
        const WINEVENT_OUTOFCONTEXT: u32 = 0x0000;
        const WINEVENT_SKIPOWNPROCESS: u32 = 0x0002;

        /// The taskbar is itself a topmost window: on Windows 11, not only activating
        /// `Shell_TrayWnd` directly but also opening/closing Start, tray overflow, Quick
        /// Settings, or switching windows can push `Shell_TrayWnd` above our card in the
        /// topmost Z-band. Check the real Z-order and re-assert immediately when buried.
        unsafe extern "system" fn on_foreground(
            _hook: isize,
            _event: u32,
            hwnd: isize,
            _id_object: i32,
            _id_child: i32,
            _thread: u32,
            _time: u32,
        ) {
            if KEEP_ABOVE_TASKBAR.load(Ordering::Relaxed) {
                let card = CARD_HWND.load(Ordering::Relaxed);
                if is_taskbar_window(hwnd) || (card != 0 && is_card_behind_taskbar(card)) {
                    raise_card_topmost();
                }
            }
        }

        // Out-of-context hooks are delivered through this (UI) thread's message loop.
        unsafe {
            let _ = SetWinEventHook(
                EVENT_SYSTEM_FOREGROUND,
                EVENT_SYSTEM_FOREGROUND,
                0,
                on_foreground,
                0,
                0,
                WINEVENT_OUTOFCONTEXT | WINEVENT_SKIPOWNPROCESS,
            );
        }
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = enabled;
    }
}

#[cfg(target_os = "windows")]
fn is_taskbar_window(hwnd: isize) -> bool {
    #[link(name = "user32")]
    unsafe extern "system" {
        fn GetAncestor(hwnd: *mut std::ffi::c_void, flags: u32) -> *mut std::ffi::c_void;
        fn GetClassNameW(hwnd: *mut std::ffi::c_void, buf: *mut u16, max_count: i32) -> i32;
    }
    const GA_ROOT: u32 = 2;
    if hwnd == 0 {
        return false;
    }
    unsafe {
        let hwnd = hwnd as *mut std::ffi::c_void;
        let root = GetAncestor(hwnd, GA_ROOT);
        let root = if !root.is_null() { root } else { hwnd };
        let mut buf = [0u16; 32];
        let n = GetClassNameW(root, buf.as_mut_ptr(), buf.len() as i32);
        if n <= 0 {
            return false;
        }
        let cls = String::from_utf16_lossy(&buf[..n as usize]);
        cls == "Shell_TrayWnd" || cls == "Shell_SecondaryTrayWnd"
    }
}

/// Returns `true` when `Shell_TrayWnd` or `Shell_SecondaryTrayWnd` currently sits ABOVE
/// `card_hwnd` in the Win32 Z-order (meaning a card parked over the taskbar is buried behind it).
#[cfg(target_os = "windows")]
fn is_card_behind_taskbar(card_hwnd: isize) -> bool {
    #[link(name = "user32")]
    unsafe extern "system" {
        fn GetWindow(hwnd: isize, cmd: u32) -> isize;
        fn IsWindowVisible(hwnd: *mut std::ffi::c_void) -> i32;
        fn GetWindowLongPtrW(hwnd: isize, index: i32) -> isize;
    }
    const GW_HWNDPREV: u32 = 3;
    const GWL_EXSTYLE: i32 = -20;
    const WS_EX_TOPMOST: isize = 0x0000_0008;
    if card_hwnd == 0 {
        return false;
    }
    unsafe {
        let mut cur = GetWindow(card_hwnd, GW_HWNDPREV);
        let mut steps = 0usize;
        while cur != 0 && steps < 64 {
            steps += 1;
            if IsWindowVisible(cur as *mut std::ffi::c_void) != 0
                && (GetWindowLongPtrW(cur, GWL_EXSTYLE) & WS_EX_TOPMOST) != 0
                && is_taskbar_window(cur)
            {
                return true;
            }
            cur = GetWindow(cur, GW_HWNDPREV);
        }
    }
    false
}

#[cfg(target_os = "windows")]
fn raise_card_topmost() {
    use std::sync::atomic::Ordering;
    #[link(name = "user32")]
    unsafe extern "system" {
        fn IsWindowVisible(hwnd: *mut std::ffi::c_void) -> i32;
        fn SetWindowPos(
            hwnd: isize,
            insert_after: isize,
            x: i32,
            y: i32,
            cx: i32,
            cy: i32,
            flags: u32,
        ) -> i32;
    }
    const HWND_TOPMOST: isize = -1;
    const SWP_NOSIZE: u32 = 0x0001;
    const SWP_NOMOVE: u32 = 0x0002;
    const SWP_NOACTIVATE: u32 = 0x0010;
    let hwnd = CARD_HWND.load(Ordering::Relaxed);
    if hwnd == 0 {
        return;
    }
    unsafe {
        if IsWindowVisible(hwnd as *mut std::ffi::c_void) != 0 {
            let _ = SetWindowPos(
                hwnd,
                HWND_TOPMOST,
                0,
                0,
                0,
                0,
                SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE,
            );
        }
    }
}

#[cfg(target_os = "windows")]
fn window_rect(hwnd: isize) -> Option<(i32, i32, i32, i32)> {
    #[repr(C)]
    struct WinRect {
        left: i32,
        top: i32,
        right: i32,
        bottom: i32,
    }

    #[link(name = "user32")]
    unsafe extern "system" {
        fn GetWindowRect(hwnd: isize, rect: *mut WinRect) -> i32;
    }

    let mut rc = WinRect {
        left: 0,
        top: 0,
        right: 0,
        bottom: 0,
    };
    if unsafe { GetWindowRect(hwnd, &mut rc) } == 0 {
        return None;
    }
    Some((rc.left, rc.top, rc.right - rc.left, rc.bottom - rc.top))
}

#[cfg(target_os = "windows")]
fn find_own_window_by_size(
    cache: &std::sync::atomic::AtomicIsize,
    exp_w: i32,
    exp_h: i32,
) -> Option<(isize, i32, i32, i32, i32)> {
    use std::ffi::c_void;
    use std::sync::atomic::Ordering;
    type Hwnd = *mut c_void;
    type EnumProc = unsafe extern "system" fn(Hwnd, isize) -> i32;

    #[repr(C)]
    struct WinRect {
        left: i32,
        top: i32,
        right: i32,
        bottom: i32,
    }

    struct FindCtx {
        pid: u32,
        exp_w: i32,
        exp_h: i32,
        found: Option<(isize, i32, i32, i32, i32)>,
    }

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetCurrentProcessId() -> u32;
    }
    #[link(name = "user32")]
    unsafe extern "system" {
        fn EnumWindows(cb: EnumProc, lparam: isize) -> i32;
        fn GetWindowThreadProcessId(hwnd: Hwnd, pid: *mut u32) -> u32;
        fn GetWindowRect(hwnd: isize, rect: *mut WinRect) -> i32;
    }

    /// Returns `(x, y, w, h)` if `hwnd` belongs to `pid` and roughly has the expected size.
    unsafe fn probe(hwnd: Hwnd, pid: u32, exp_w: i32, exp_h: i32) -> Option<(i32, i32, i32, i32)> {
        unsafe {
            let mut wpid: u32 = 0;
            if GetWindowThreadProcessId(hwnd, &mut wpid) == 0 || wpid != pid {
                return None;
            }
            let mut rc = WinRect {
                left: 0,
                top: 0,
                right: 0,
                bottom: 0,
            };
            if GetWindowRect(hwnd as isize, &mut rc) == 0 {
                return None;
            }
            let w = rc.right - rc.left;
            let h = rc.bottom - rc.top;
            ((w - exp_w).abs() <= 24 && (h - exp_h).abs() <= 24).then_some((rc.left, rc.top, w, h))
        }
    }

    unsafe extern "system" fn enum_cb(hwnd: Hwnd, lparam: isize) -> i32 {
        unsafe {
            let ctx = &mut *(lparam as *mut FindCtx);
            if let Some((x, y, w, h)) = probe(hwnd, ctx.pid, ctx.exp_w, ctx.exp_h) {
                ctx.found = Some((hwnd as isize, x, y, w, h));
                return 0;
            }
        }
        1
    }

    unsafe {
        let pid = GetCurrentProcessId();
        let cached = cache.load(Ordering::Relaxed);
        if cached != 0 {
            if let Some((x, y, w, h)) = probe(cached as Hwnd, pid, exp_w, exp_h) {
                return Some((cached, x, y, w, h));
            }
            cache.store(0, Ordering::Relaxed);
        }

        let mut fctx = FindCtx {
            pid,
            exp_w,
            exp_h,
            found: None,
        };
        let _ = EnumWindows(enum_cb, (&mut fctx as *mut FindCtx) as isize);
        if let Some((hwnd, ..)) = fctx.found {
            cache.store(hwnd, Ordering::Relaxed);
        }
        fctx.found
    }
}

/// Keep the floating card detached from the main window owner, respect topmost/fullscreen
/// visibility settings, and clip its Win32 region to an exact rounded rectangle.
pub(super) fn ensure_floating_card_window(
    ppp: f32,
    card_w: f32,
    always_on_top: bool,
    fs_hidden: bool,
    force_raise: bool,
    own_popup_open: bool,
) {
    #[cfg(target_os = "windows")]
    {
        use std::ffi::c_void;
        type Hwnd = *mut c_void;

        #[repr(C)]
        struct WinRect {
            left: i32,
            top: i32,
            right: i32,
            bottom: i32,
        }

        #[link(name = "user32")]
        unsafe extern "system" {
            fn MonitorFromWindow(hwnd: Hwnd, flags: u32) -> isize;
            fn GetAsyncKeyState(key: i32) -> i16;
            fn IsWindowVisible(hwnd: Hwnd) -> i32;
            fn GetForegroundWindow() -> Hwnd;
            fn GetWindowLongPtrW(hwnd: isize, index: i32) -> isize;
            fn SetWindowLongPtrW(hwnd: isize, index: i32, new_long: isize) -> isize;
            fn GetWindowRgnBox(hwnd: isize, lprc: *mut WinRect) -> i32;
            fn SetWindowRgn(hwnd: isize, hrgn: isize, redraw: i32) -> i32;
            fn ShowWindow(hwnd: isize, n_cmd_show: i32) -> i32;
            fn SetWindowPos(
                hwnd: isize,
                insert_after: isize,
                x: i32,
                y: i32,
                cx: i32,
                cy: i32,
                flags: u32,
            ) -> i32;
        }
        #[link(name = "gdi32")]
        unsafe extern "system" {
            fn CreateRoundRectRgn(x1: i32, y1: i32, x2: i32, y2: i32, w: i32, h: i32) -> isize;
        }

        // Resolve by title first: it is unique per viewport and does not depend on the window
        // already having the exact expected pixel size (early frames, DPI transitions and the
        // rounded `HRGN` region all break a size match). The size probe stays as a fallback and
        // keeps `CARD_HWND` warm for the other helpers in this module.
        let exp_w = (card_w * ppp).round() as i32;
        let exp_h = (CARD_H * ppp).round() as i32;
        let by_title = crate::tray::find_own_window(card_window_title());
        let found = if by_title != 0 {
            window_rect(by_title).map(|(x, y, w, h)| (by_title, x, y, w, h))
        } else {
            None
        }
        .or_else(|| find_own_window_by_size(&CARD_HWND, exp_w, exp_h));
        let Some((hwnd, x, y, w, h)) = found else {
            return;
        };
        // Keep the size-based cache pointing at this window for `raise_card_topmost` etc.
        CARD_HWND.store(hwnd, std::sync::atomic::Ordering::Relaxed);
        if w <= 0 || h <= 0 {
            return;
        }

        unsafe {
            // Detach owner so hiding/restoring the main window never flickers the floating card.
            const GWLP_HWNDPARENT: i32 = -8;
            if GetWindowLongPtrW(hwnd, GWLP_HWNDPARENT) != 0 {
                let _ = SetWindowLongPtrW(hwnd, GWLP_HWNDPARENT, 0);
            }

            // The card is frameless in egui's eyes only: `winit` always creates it with
            // `WS_CAPTION | WS_SYSMENU`, and the context menu taking focus fires `WM_NCACTIVATE`,
            // which made the native `— □ ×` buttons flash over the card. Strip the real style
            // bits (idempotent & no-op once applied) so there is nothing left to composite.
            crate::tray::strip_native_chrome(hwnd);

            const SW_HIDE: i32 = 0;
            const SW_SHOWNOACTIVATE: i32 = 4;
            const GWL_EXSTYLE: i32 = -20;
            const WS_EX_TOPMOST: isize = 0x0000_0008;
            const HWND_TOPMOST: isize = -1;
            const HWND_NOTOPMOST: isize = -2;
            const SWP_NOSIZE: u32 = 0x0001;
            const SWP_NOMOVE: u32 = 0x0002;
            const SWP_NOACTIVATE: u32 = 0x0010;
            const SWP_SHOWWINDOW: u32 = 0x0040;

            const SWP_NOZORDER: u32 = 0x0004;
            let visible = IsWindowVisible(hwnd as Hwnd) != 0;
            if fs_hidden {
                if visible {
                    let _ = ShowWindow(hwnd, SW_HIDE);
                }
                return;
            }

            // A saved position can be entirely off-screen after a monitor is unplugged.
            // Keep the intentional edge-hide strip and allow dragging between monitors.
            if MonitorFromWindow(hwnd as Hwnd, 0) == 0
                && GetAsyncKeyState(1) >= 0
                && let Some((left, top, right, bottom)) = monitor_work_rect_for_hwnd(hwnd)
            {
                let _ = SetWindowPos(
                    hwnd,
                    0,
                    x.clamp(left, (right - w).max(left)),
                    y.clamp(top, (bottom - h).max(top)),
                    0,
                    0,
                    SWP_NOSIZE | SWP_NOACTIVATE | SWP_NOZORDER,
                );
            }

            let cur_topmost = (GetWindowLongPtrW(hwnd, GWL_EXSTYLE) & WS_EX_TOPMOST) != 0;
            // Re-assert above the taskbar both when the taskbar itself is foreground and
            // whenever Windows 11 Shell silently pushed `Shell_TrayWnd` above us in Z-order.
            let taskbar_active = always_on_top && is_taskbar_window(GetForegroundWindow() as isize);
            let buried_behind_taskbar =
                always_on_top && !own_popup_open && is_card_behind_taskbar(hwnd);
            if !visible
                || cur_topmost != always_on_top
                || (force_raise && always_on_top)
                || taskbar_active
                || buried_behind_taskbar
            {
                if !visible {
                    let _ = ShowWindow(hwnd, SW_SHOWNOACTIVATE);
                }
                let insert_after = if always_on_top {
                    HWND_TOPMOST
                } else {
                    HWND_NOTOPMOST
                };
                // Only pass SWP_SHOWWINDOW when actually hidden; re-"showing" an already
                // visible window on every raise frame can make it blink.
                let show_flag = if visible { 0 } else { SWP_SHOWWINDOW };
                let _ = SetWindowPos(
                    hwnd,
                    insert_after,
                    0,
                    0,
                    0,
                    0,
                    SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE | show_flag,
                );
            }

            // Prefer Windows 11 native GPU anti-aliased 8px corners; only fall back to 1-bit
            // GDI `CreateRoundRectRgn` on Windows 10 where `DWMWA_WINDOW_CORNER_PREFERENCE`
            // is unsupported.
            static CARD_ROUNDED_HWND: std::sync::atomic::AtomicIsize =
                std::sync::atomic::AtomicIsize::new(0);
            let win11_rounded =
                if CARD_ROUNDED_HWND.load(std::sync::atomic::Ordering::Relaxed) == hwnd {
                    true
                } else if crate::tray::apply_win11_rounded_corners_to(hwnd, true) {
                    CARD_ROUNDED_HWND.store(hwnd, std::sync::atomic::Ordering::Relaxed);
                    true
                } else {
                    false
                };

            if !win11_rounded {
                let mut rgn_rc = WinRect {
                    left: 0,
                    top: 0,
                    right: 0,
                    bottom: 0,
                };
                let rgn_type = GetWindowRgnBox(hwnd, &mut rgn_rc);
                if rgn_type == 0
                    || (rgn_rc.right - rgn_rc.left - w).abs() > 2
                    || (rgn_rc.bottom - rgn_rc.top - h).abs() > 2
                {
                    let diam = (CARD_RADIUS * 2.0 * ppp).round().max(8.0) as i32;
                    let hrgn = CreateRoundRectRgn(0, 0, w + 1, h + 1, diam, diam);
                    if hrgn != 0 {
                        let _ = SetWindowRgn(hwnd, hrgn, 1);
                    }
                }
            }
        }
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = (
            ppp,
            card_w,
            always_on_top,
            fs_hidden,
            force_raise,
            own_popup_open,
        );
    }
}

/// Detect whether another non-desktop foreground window covers its entire monitor.
pub(super) fn is_another_app_fullscreen() -> bool {
    #[cfg(target_os = "windows")]
    {
        use std::ffi::c_void;
        type Hwnd = *mut c_void;

        #[repr(C)]
        struct WinRect {
            left: i32,
            top: i32,
            right: i32,
            bottom: i32,
        }
        #[repr(C)]
        struct MonitorInfo {
            cb_size: u32,
            rc_monitor: WinRect,
            rc_work: WinRect,
            dw_flags: u32,
        }

        #[link(name = "kernel32")]
        unsafe extern "system" {
            fn GetCurrentProcessId() -> u32;
        }
        #[link(name = "shell32")]
        unsafe extern "system" {
            fn SHQueryUserNotificationState(state: *mut i32) -> i32;
        }
        #[link(name = "user32")]
        unsafe extern "system" {
            fn GetForegroundWindow() -> Hwnd;
            fn IsWindowVisible(hwnd: Hwnd) -> i32;
            fn GetWindowThreadProcessId(hwnd: Hwnd, pid: *mut u32) -> u32;
            fn GetClassNameW(hwnd: Hwnd, buf: *mut u16, max_count: i32) -> i32;
            fn GetWindowRect(hwnd: isize, rect: *mut WinRect) -> i32;
            fn GetWindowLongPtrW(hwnd: isize, index: i32) -> isize;
            fn IsZoomed(hwnd: Hwnd) -> i32;
            fn MonitorFromWindow(hwnd: Hwnd, dw_flags: u32) -> isize;
            fn GetMonitorInfoW(hmonitor: isize, lpmi: *mut MonitorInfo) -> i32;
        }

        unsafe {
            let fg = GetForegroundWindow();
            if fg.is_null() || IsWindowVisible(fg) == 0 {
                return false;
            }
            let mut fg_pid: u32 = 0;
            GetWindowThreadProcessId(fg, &mut fg_pid);
            if fg_pid == GetCurrentProcessId() {
                return false;
            }

            // A normal maximized window (title bar present) can cover the whole monitor when the
            // taskbar is auto-hidden; that's not "fullscreen", so don't hide the card for it.
            const GWL_STYLE: i32 = -16;
            const WS_CAPTION: isize = 0x00C0_0000;
            let style = GetWindowLongPtrW(fg as isize, GWL_STYLE);
            if IsZoomed(fg) != 0 && (style & WS_CAPTION) == WS_CAPTION {
                return false;
            }

            let mut cls_buf = [0u16; 64];
            let cls_len = GetClassNameW(fg, cls_buf.as_mut_ptr(), cls_buf.len() as i32);
            if cls_len > 0 {
                let cls = String::from_utf16_lossy(&cls_buf[..cls_len as usize]);
                if matches!(
                    cls.as_str(),
                    "Progman"
                        | "WorkerW"
                        | "Shell_TrayWnd"
                        | "Shell_SecondaryTrayWnd"
                        | "Windows.UI.Core.CoreWindow"
                        | "XamlExplorerHostIslandWindow"
                        | "TopLevelWindowForOverflowXamlIsland"
                        | "Shell_InputSwitchTopLevelWindow"
                        | "MultitaskingViewFrame"
                        | "ForegroundStaging"
                ) {
                    return false;
                }
            }

            let mut wrc = WinRect {
                left: 0,
                top: 0,
                right: 0,
                bottom: 0,
            };
            if GetWindowRect(fg as isize, &mut wrc) == 0 {
                return false;
            }
            const MONITOR_DEFAULTTONEAREST: u32 = 2;
            let hmon = MonitorFromWindow(fg, MONITOR_DEFAULTTONEAREST);
            if hmon == 0 {
                return false;
            }
            let card = CARD_HWND.load(std::sync::atomic::Ordering::Relaxed) as Hwnd;
            if card.is_null() || MonitorFromWindow(card, MONITOR_DEFAULTTONEAREST) != hmon {
                return false;
            }
            // Exclusive (D3D) fullscreen games may not expose a monitor-sized foreground rect.
            const QUNS_RUNNING_D3D_FULL_SCREEN: i32 = 3;
            let mut quns: i32 = 0;
            if SHQueryUserNotificationState(&mut quns) == 0 && quns == QUNS_RUNNING_D3D_FULL_SCREEN
            {
                return true;
            }

            let mut mi = MonitorInfo {
                cb_size: std::mem::size_of::<MonitorInfo>() as u32,
                rc_monitor: WinRect {
                    left: 0,
                    top: 0,
                    right: 0,
                    bottom: 0,
                },
                rc_work: WinRect {
                    left: 0,
                    top: 0,
                    right: 0,
                    bottom: 0,
                },
                dw_flags: 0,
            };
            if GetMonitorInfoW(hmon, &mut mi) == 0 {
                return false;
            }

            wrc.left <= mi.rc_monitor.left
                && wrc.top <= mi.rc_monitor.top
                && wrc.right >= mi.rc_monitor.right
                && wrc.bottom >= mi.rc_monitor.bottom
        }
    }
    #[cfg(not(target_os = "windows"))]
    {
        false
    }
}

#[cfg(target_os = "windows")]
fn monitor_work_rect_for_hwnd(hwnd: isize) -> Option<(i32, i32, i32, i32)> {
    use std::ffi::c_void;
    type Hwnd = *mut c_void;

    #[repr(C)]
    struct WinRect {
        left: i32,
        top: i32,
        right: i32,
        bottom: i32,
    }
    #[repr(C)]
    struct MonitorInfo {
        cb_size: u32,
        rc_monitor: WinRect,
        rc_work: WinRect,
        dw_flags: u32,
    }

    #[link(name = "user32")]
    unsafe extern "system" {
        fn MonitorFromWindow(hwnd: Hwnd, dw_flags: u32) -> isize;
        fn GetMonitorInfoW(hmonitor: isize, lpmi: *mut MonitorInfo) -> i32;
    }

    const MONITOR_DEFAULTTONEAREST: u32 = 2;
    unsafe {
        let hmon = MonitorFromWindow(hwnd as Hwnd, MONITOR_DEFAULTTONEAREST);
        if hmon == 0 {
            return None;
        }
        let mut mi = MonitorInfo {
            cb_size: std::mem::size_of::<MonitorInfo>() as u32,
            rc_monitor: WinRect {
                left: 0,
                top: 0,
                right: 0,
                bottom: 0,
            },
            rc_work: WinRect {
                left: 0,
                top: 0,
                right: 0,
                bottom: 0,
            },
            dw_flags: 0,
        };
        if GetMonitorInfoW(hmon, &mut mi) == 0 {
            return None;
        }
        Some((
            mi.rc_work.left,
            mi.rc_work.top,
            mi.rc_work.right,
            mi.rc_work.bottom,
        ))
    }
}

/// If the floating card is docked near the left, right, or top screen edge, return its
/// physical tucked `[x, y]` leaving a 6px peek strip visible.
pub(super) fn compute_tucked_pos(ppp: f32, card_w: f32) -> Option<[i32; 2]> {
    #[cfg(target_os = "windows")]
    {
        let (hwnd, x, y, w, h) = find_own_window_by_size(
            &CARD_HWND,
            (card_w * ppp).round() as i32,
            (CARD_H * ppp).round() as i32,
        )?;
        let (ml, mt, mr, _mb) = monitor_work_rect_for_hwnd(hwnd)?;
        let snap = (14.0 * ppp).round() as i32;
        let peek = (6.0 * ppp).round().max(5.0) as i32;

        if x <= ml + snap {
            Some([ml - w + peek, y])
        } else if x + w >= mr - snap {
            Some([mr - peek, y])
        } else if y <= mt + snap {
            Some([x, mt - h + peek])
        } else {
            None
        }
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = (ppp, card_w);
        None
    }
}

/// Restore a tucked card back inside its monitor work area.
pub(super) fn compute_untucked_pos(ppp: f32, card_w: f32) -> Option<[i32; 2]> {
    #[cfg(target_os = "windows")]
    {
        let (hwnd, x, y, w, h) = find_own_window_by_size(
            &CARD_HWND,
            (card_w * ppp).round() as i32,
            (CARD_H * ppp).round() as i32,
        )?;
        let (ml, mt, mr, mb) = monitor_work_rect_for_hwnd(hwnd)?;
        let nx = x.clamp(ml, (mr - w).max(ml));
        let ny = y.clamp(mt, (mb - h).max(mt));
        Some([nx, ny])
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = (ppp, card_w);
        None
    }
}

pub(super) fn move_floating_card_physical(ppp: f32, card_w: f32, x: i32, y: i32) {
    #[cfg(target_os = "windows")]
    {
        #[link(name = "user32")]
        unsafe extern "system" {
            fn SetWindowPos(
                hwnd: isize,
                insert_after: isize,
                x: i32,
                y: i32,
                cx: i32,
                cy: i32,
                flags: u32,
            ) -> i32;
        }
        if let Some((hwnd, _ox, _oy, _w, _h)) = find_own_window_by_size(
            &CARD_HWND,
            (card_w * ppp).round() as i32,
            (CARD_H * ppp).round() as i32,
        ) {
            const SWP_NOSIZE: u32 = 0x0001;
            const SWP_NOZORDER: u32 = 0x0004;
            const SWP_NOACTIVATE: u32 = 0x0010;
            unsafe {
                let _ = SetWindowPos(
                    hwnd,
                    0,
                    x,
                    y,
                    0,
                    0,
                    SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE,
                );
            }
        }
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = (ppp, card_w, x, y);
    }
}

#[cfg(test)]
mod tests {
    use super::place_menu_outside_card;

    #[test]
    fn menu_never_overlaps_floating_card() {
        let work = [0, 0, 1920, 1040];
        let menu = [208, 295]; // 125% DPI
        let card_size = [123, 55];
        let gap = 10;
        let margin = 10;

        for (cx, cy) in [
            (1750, 920), // bottom-right
            (900, 880),  // bottom-center
            (20, 900),   // bottom-left
            (1750, 45),  // top-right
            (900, 45),   // top-center
            (900, 500),  // middle
        ] {
            let [mx, my] = place_menu_outside_card(
                [cx, cy, card_size[0], card_size[1]],
                menu,
                work,
                gap,
                margin,
            );
            let separated = mx + menu[0] <= cx
                || mx >= cx + card_size[0]
                || my + menu[1] <= cy - gap + 1
                || my >= cy + card_size[1] + gap - 1;
            assert!(
                separated,
                "menu [{mx}, {my}, {}, {}] overlapped card [{cx}, {cy}, {}, {}]",
                menu[0], menu[1], card_size[0], card_size[1]
            );
        }

        // Card sitting on the bottom taskbar (below work_bottom = 1040): menu should sit
        // directly `gap` above the taskbar with no phantom extra card-height gap.
        let [_mx, my_tb] = place_menu_outside_card([1400, 1042, 123, 55], menu, work, gap, margin);
        assert_eq!(my_tb + menu[1], work[3] - gap);
    }
}
