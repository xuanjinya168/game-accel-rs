//! Win32 窗口边框剥离、DWM 圆角、收到托盘时停到屏幕外，以及弹层视口的生命周期辅助（仅 Windows）。

use super::PopupRect;
use eframe::egui::{self, Pos2};
use std::collections::HashMap;
use std::ffi::c_void;
use std::sync::Mutex;
use std::sync::atomic::{AtomicIsize, Ordering};

static SAVED_WINDOW_RECT: Mutex<Option<(i32, i32, i32, i32)>> = Mutex::new(None);

/// 被去掉边框的子类化窗口原来的窗口过程，按 HWND 索引。
static CHROMELESS_ORIG_PROCS: Mutex<Option<HashMap<isize, isize>>> = Mutex::new(None);

/// 去掉顶层窗口的 Win32 原生边框，这样 Windows 永远不能把最小化、最大化、关闭按钮合成到它上面。
/// 为什么需要：`winit 0.30` 创建每个顶层窗口都会带上
/// 这些样式位是 `WS_CAPTION | WS_BORDER | WS_SYSMENU`（`window_state.rs::to_window_styles`），
/// 而 `with_decorations(false)` 从不清掉这些位——它只在 `WM_NCCALCSIZE` 里扩大客户区，
/// 也就是标题栏只是被我们的 GL 表面盖住。任何 `WM_NCACTIVATE`
/// （右键菜单抢走焦点、一次 `SetForegroundWindow` 等等）都会让合成器重画那块非客户区，
/// 于是按钮会漏出一两帧。
/// 幂等而且便宜：每次调用都读 `GWL_STYLE` / `GWL_EXSTYLE`，
/// 只有真的有差异才发 `SetWindowLongPtrW` 和 `SWP_FRAMECHANGED`，所以每一帧跑一次也安全。
pub(crate) fn strip_native_chrome(hwnd: isize) {
    if hwnd == 0 {
        return;
    }

    #[link(name = "user32")]
    unsafe extern "system" {
        fn GetWindowLongPtrW(hwnd: isize, index: i32) -> isize;
        fn SetWindowLongPtrW(hwnd: isize, index: i32, new_long: isize) -> isize;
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
    #[link(name = "dwmapi")]
    unsafe extern "system" {
        fn DwmSetWindowAttribute(
            hwnd: *mut c_void,
            dw_attribute: u32,
            pv_attribute: *const c_void,
            cb_attribute: u32,
        ) -> i32;
    }

    const GWL_STYLE: i32 = -16;
    const GWL_EXSTYLE: i32 = -20;

    // `u32 as isize` 在 64 位上零扩展，和 `GetWindowLongPtrW` 的返回一致
    // （0x9600_0000，不是 0xFFFF_FFFF_9600_0000）。符号扩展的常量永远对不上样式，
    // 于是每一帧都发 `SWP_FRAMECHANGED`，窗口就会闪。
    const WS_POPUP: isize = 0x8000_0000u32 as isize;
    const WS_CLIPCHILDREN: isize = 0x0200_0000;
    const WS_CLIPSIBLINGS: isize = 0x0400_0000;
    const WS_CAPTION: isize = 0x00C0_0000;
    const WS_BORDER: isize = 0x0080_0000;
    const WS_SYSMENU: isize = 0x0008_0000;
    const WS_THICKFRAME: isize = 0x0004_0000;
    const WS_MINIMIZEBOX: isize = 0x0002_0000;
    const WS_MAXIMIZEBOX: isize = 0x0001_0000;

    const WS_EX_DLGMODALFRAME: isize = 0x0000_0001;
    const WS_EX_TOOLWINDOW: isize = 0x0000_0080;
    const WS_EX_WINDOWEDGE: isize = 0x0000_0100;
    const WS_EX_CLIENTEDGE: isize = 0x0000_0200;
    const WS_EX_STATICEDGE: isize = 0x0002_0000;
    const WS_EX_APPWINDOW: isize = 0x0004_0000;

    const SWP_NOSIZE: u32 = 0x0001;
    const SWP_NOMOVE: u32 = 0x0002;
    const SWP_NOZORDER: u32 = 0x0004;
    const SWP_NOACTIVATE: u32 = 0x0010;
    const SWP_FRAMECHANGED: u32 = 0x0020;

    const DWMWA_TRANSITIONS_FORCEDISABLED: u32 = 3;

    unsafe {
        let mut changed = false;

        let cur_style = GetWindowLongPtrW(hwnd, GWL_STYLE);
        let new_style = (cur_style
            & !(WS_CAPTION
                | WS_BORDER
                | WS_SYSMENU
                | WS_THICKFRAME
                | WS_MINIMIZEBOX
                | WS_MAXIMIZEBOX))
            | WS_POPUP
            | WS_CLIPCHILDREN
            | WS_CLIPSIBLINGS;
        if new_style != cur_style {
            let _ = SetWindowLongPtrW(hwnd, GWL_STYLE, new_style);
            changed = true;
        }

        // 保留调用方已经依赖的扩展位（置顶、分层等等），
        // 只规范化那些会画出边框或任务栏项的边框类位。
        let cur_ex = GetWindowLongPtrW(hwnd, GWL_EXSTYLE);
        let new_ex = (cur_ex
            & !(WS_EX_DLGMODALFRAME
                | WS_EX_WINDOWEDGE
                | WS_EX_CLIENTEDGE
                | WS_EX_STATICEDGE
                | WS_EX_APPWINDOW))
            | WS_EX_TOOLWINDOW;
        if new_ex != cur_ex {
            let _ = SetWindowLongPtrW(hwnd, GWL_EXSTYLE, new_ex);
            changed = true;
        }

        if changed {
            // 注意：不要把 `DWMWA_NCRENDERING_POLICY` 设成 DISABLED——那会让
            // `DefWindowProc` 在每次激活变化时，退回去在客户区上直接画经典标题栏
            // （标题文字加最小化、最大化、关闭）。
            let no_transitions: i32 = 1;
            let _ = DwmSetWindowAttribute(
                hwnd as *mut c_void,
                DWMWA_TRANSITIONS_FORCEDISABLED,
                (&no_transitions as *const i32).cast::<c_void>(),
                std::mem::size_of::<i32>() as u32,
            );
            let _ = SetWindowPos(
                hwnd,
                0,
                0,
                0,
                0,
                0,
                SWP_FRAMECHANGED | SWP_NOMOVE | SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE,
            );
            crate::logger::log_line(
                "INFO",
                &format!(
                    "已剥离窗口原生边框 (hwnd=0x{hwnd:X}, style 0x{cur_style:X} -> 0x{new_style:X})"
                ),
            );
        }
    }
    install_chromeless_subclass(hwnd);
}

#[link(name = "user32")]
unsafe extern "system" {
    fn CallWindowProcW(prev: isize, hwnd: isize, msg: u32, wparam: usize, lparam: isize) -> isize;
    fn DefWindowProcW(hwnd: isize, msg: u32, wparam: usize, lparam: isize) -> isize;
}

/// 子类化过程：阻止 `DefWindowProc` 画原生标题栏。
unsafe extern "system" fn chromeless_wndproc(
    hwnd: isize,
    msg: u32,
    wparam: usize,
    lparam: isize,
) -> isize {
    const WM_NCDESTROY: u32 = 0x0082;
    const WM_NCPAINT: u32 = 0x0085;
    const WM_NCACTIVATE: u32 = 0x0086;
    const WM_NCUAHDRAWCAPTION: u32 = 0x00AE;
    const WM_NCUAHDRAWFRAME: u32 = 0x00AF;

    let orig = CHROMELESS_ORIG_PROCS
        .lock()
        .ok()
        .and_then(|g| g.as_ref().and_then(|m| m.get(&hwnd).copied()))
        .unwrap_or(0);
    unsafe {
        if orig == 0 {
            return DefWindowProcW(hwnd, msg, wparam, lparam);
        }
        match msg {
            WM_NCPAINT | WM_NCUAHDRAWCAPTION | WM_NCUAHDRAWFRAME => 0,
            WM_NCACTIVATE => CallWindowProcW(orig, hwnd, msg, wparam, -1),
            WM_NCDESTROY => {
                if let Ok(mut g) = CHROMELESS_ORIG_PROCS.lock()
                    && let Some(m) = g.as_mut()
                {
                    m.remove(&hwnd);
                }
                CallWindowProcW(orig, hwnd, msg, wparam, lparam)
            }
            _ => CallWindowProcW(orig, hwnd, msg, wparam, lparam),
        }
    }
}

/// 给 `hwnd` 装上 [`chromeless_wndproc`]，只装一次（幂等；必须在拥有它的线程上跑）。
fn install_chromeless_subclass(hwnd: isize) {
    #[link(name = "user32")]
    unsafe extern "system" {
        fn GetWindowLongPtrW(hwnd: isize, index: i32) -> isize;
        fn SetWindowLongPtrW(hwnd: isize, index: i32, new_long: isize) -> isize;
    }
    const GWLP_WNDPROC: i32 = -4;
    if hwnd == 0 {
        return;
    }
    let ours = chromeless_wndproc as *const () as isize;
    unsafe {
        let cur = GetWindowLongPtrW(hwnd, GWLP_WNDPROC);
        if cur == 0 || cur == ours {
            return;
        }
        {
            let Ok(mut g) = CHROMELESS_ORIG_PROCS.lock() else {
                return;
            };
            g.get_or_insert_with(Default::default).insert(hwnd, cur);
        }
        let _ = SetWindowLongPtrW(hwnd, GWLP_WNDPROC, ours);
    }
}

pub(super) fn prepare_popup_window(title: &str, rect: PopupRect) {
    #[link(name = "user32")]
    unsafe extern "system" {
        fn GetWindowLongPtrW(hwnd: isize, index: i32) -> isize;
        fn SetWindowLongPtrW(hwnd: isize, index: i32, new_long: isize) -> isize;
        fn SetLayeredWindowAttributes(hwnd: isize, cr_key: u32, b_alpha: u8, dw_flags: u32) -> i32;
        fn SetWindowRgn(hwnd: isize, hrgn: isize, redraw: i32) -> i32;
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

    let hwnd = find_own_window(title);
    if hwnd == 0 || rect.w <= 0 || rect.h <= 0 {
        return;
    }

    const GWLP_HWNDPARENT: i32 = -8;
    const GWL_EXSTYLE: i32 = -20;

    const WS_EX_TOPMOST: isize = 0x0000_0008;
    const WS_EX_LAYERED: isize = 0x0008_0000;
    const LWA_ALPHA: u32 = 0x0000_0002;

    const HWND_TOPMOST: isize = -1;
    const SWP_NOACTIVATE: u32 = 0x0010;
    const SWP_FRAMECHANGED: u32 = 0x0020;
    const SWP_SHOWWINDOW: u32 = 0x0040;

    unsafe {
        let win11_rounded = apply_win11_rounded_corners_to(hwnd, true);

        if GetWindowLongPtrW(hwnd, GWLP_HWNDPARENT) != 0 {
            let _ = SetWindowLongPtrW(hwnd, GWLP_HWNDPARENT, 0);
        }

        // 通过共用的辅助函数去掉 `WS_CAPTION`、`WS_SYSMENU` 等等，
        // 这样弹层和浮动卡片不会再各走各的。
        strip_native_chrome(hwnd);

        let cur_ex = GetWindowLongPtrW(hwnd, GWL_EXSTYLE);
        let new_ex = cur_ex | WS_EX_TOPMOST | WS_EX_LAYERED;
        if new_ex != cur_ex {
            let _ = SetWindowLongPtrW(hwnd, GWL_EXSTYLE, new_ex);
        }

        // 显示窗口之前先把 alpha 设成 0，这样 DWM 会建立 WGL 重定向表面，
        // 并在完全看不见的情况下收到第一次 OpenGL `swap_buffers()`，
        // 消除 `ShowWindow` 时那一帧空白或发白的 WGL 闪烁。
        let _ = SetLayeredWindowAttributes(hwnd, 0, 0, LWA_ALPHA);

        // 只在 Windows 10 上回退到 1 位的 GDI `SetWindowRgn`；Windows 11 上
        // `DWMWCP_ROUND` 提供平滑的 GPU 抗锯齿 8 像素圆角和软阴影。
        if !win11_rounded {
            let diam = rect.corner_diam.max(8);
            let hrgn = CreateRoundRectRgn(0, 0, rect.w + 1, rect.h + 1, diam, diam);
            if hrgn != 0 {
                let _ = SetWindowRgn(hwnd, hrgn, 0);
            }
        }

        let _ = SetWindowPos(
            hwnd,
            HWND_TOPMOST,
            rect.x,
            rect.y,
            rect.w,
            rect.h,
            SWP_FRAMECHANGED | SWP_NOACTIVATE | SWP_SHOWWINDOW,
        );
    }
}

pub(super) fn reveal_popup_window(title: &str, rect: PopupRect) {
    #[link(name = "user32")]
    unsafe extern "system" {
        fn SetLayeredWindowAttributes(hwnd: isize, cr_key: u32, b_alpha: u8, dw_flags: u32) -> i32;
        fn SetWindowPos(
            hwnd: isize,
            insert_after: isize,
            x: i32,
            y: i32,
            cx: i32,
            cy: i32,
            flags: u32,
        ) -> i32;
        fn SetForegroundWindow(hwnd: isize) -> i32;
        fn SetFocus(hwnd: isize) -> isize;
    }

    let hwnd = find_own_window(title);
    if hwnd == 0 || rect.w <= 0 || rect.h <= 0 {
        return;
    }

    const HWND_TOPMOST: isize = -1;
    const SWP_NOACTIVATE: u32 = 0x0010;
    const LWA_ALPHA: u32 = 0x0000_0002;

    unsafe {
        let _ = SetWindowPos(
            hwnd,
            HWND_TOPMOST,
            rect.x,
            rect.y,
            rect.w,
            rect.h,
            SWP_NOACTIVATE,
        );
        let _ = SetLayeredWindowAttributes(hwnd, 0, 255, LWA_ALPHA);
        let _ = SetForegroundWindow(hwnd);
        let _ = SetFocus(hwnd);
    }
}

pub(super) fn hide_popup_window(title: &str) {
    #[link(name = "user32")]
    unsafe extern "system" {
        fn SetLayeredWindowAttributes(hwnd: isize, cr_key: u32, b_alpha: u8, dw_flags: u32) -> i32;
        fn ShowWindow(hwnd: isize, n_cmd_show: i32) -> i32;
    }
    const SW_HIDE: i32 = 0;
    const LWA_ALPHA: u32 = 0x0000_0002;
    let hwnd = find_own_window(title);
    if hwnd != 0 {
        unsafe {
            let _ = SetLayeredWindowAttributes(hwnd, 0, 0, LWA_ALPHA);
            let _ = ShowWindow(hwnd, SW_HIDE);
        }
    }
}

pub(super) fn any_mouse_button_down() -> bool {
    #[link(name = "user32")]
    unsafe extern "system" {
        fn GetAsyncKeyState(v_key: i32) -> i16;
    }
    const VK_LBUTTON: i32 = 0x01;
    const VK_RBUTTON: i32 = 0x02;
    const VK_MBUTTON: i32 = 0x04;
    unsafe {
        GetAsyncKeyState(VK_LBUTTON) < 0
            || GetAsyncKeyState(VK_RBUTTON) < 0
            || GetAsyncKeyState(VK_MBUTTON) < 0
    }
}

pub(super) fn is_popup_dismissed(title: &str, ever_focused: &mut bool) -> bool {
    #[repr(C)]
    struct Point {
        x: i32,
        y: i32,
    }
    #[repr(C)]
    struct WinRect {
        left: i32,
        top: i32,
        right: i32,
        bottom: i32,
    }
    #[link(name = "user32")]
    unsafe extern "system" {
        fn GetForegroundWindow() -> *mut c_void;
        fn GetCursorPos(lp_point: *mut Point) -> i32;
        fn GetWindowRect(hwnd: isize, rect: *mut WinRect) -> i32;
    }

    let hwnd = find_own_window(title);
    if hwnd == 0 {
        return false;
    }
    unsafe {
        let fg = GetForegroundWindow() as isize;
        if fg == hwnd {
            *ever_focused = true;
        } else if *ever_focused {
            return true;
        }

        if any_mouse_button_down() {
            let mut pt = Point { x: 0, y: 0 };
            let mut rc = WinRect {
                left: 0,
                top: 0,
                right: 0,
                bottom: 0,
            };
            if GetCursorPos(&mut pt) != 0
                && GetWindowRect(hwnd, &mut rc) != 0
                && (pt.x < rc.left || pt.x >= rc.right || pt.y < rc.top || pt.y >= rc.bottom)
            {
                return true;
            }
        }
    }
    false
}

/// 找当前进程里标题正好是 `title` 的顶层窗口。
/// 按 PID 限定范围，避免干扰另一个正在跑的 GameAccel 实例。
pub(crate) fn find_own_window(title: &str) -> isize {
    type Hwnd = *mut c_void;
    type EnumProc = unsafe extern "system" fn(Hwnd, isize) -> i32;

    struct SearchCtx<'a> {
        target_pid: u32,
        target_title: &'a str,
        found: isize,
    }

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetCurrentProcessId() -> u32;
    }
    #[link(name = "user32")]
    unsafe extern "system" {
        fn EnumWindows(cb: EnumProc, lparam: isize) -> i32;
        fn GetWindowThreadProcessId(hwnd: Hwnd, pid: *mut u32) -> u32;
        fn GetWindowTextW(hwnd: Hwnd, buf: *mut u16, max_count: i32) -> i32;
    }

    unsafe extern "system" fn enum_cb(hwnd: Hwnd, lparam: isize) -> i32 {
        unsafe {
            let ctx = &mut *(lparam as *mut SearchCtx<'_>);
            let mut pid: u32 = 0;
            GetWindowThreadProcessId(hwnd, &mut pid);
            if pid == ctx.target_pid {
                let mut buf = [0u16; 256];
                let len = GetWindowTextW(hwnd, buf.as_mut_ptr(), buf.len() as i32);
                if len > 0 {
                    let text = String::from_utf16_lossy(&buf[..len as usize]);
                    if text == ctx.target_title {
                        ctx.found = hwnd as isize;
                        return 0;
                    }
                }
            }
        }
        1
    }

    unsafe {
        let mut ctx = SearchCtx {
            target_pid: GetCurrentProcessId(),
            target_title: title,
            found: 0,
        };
        let _ = EnumWindows(enum_cb, (&mut ctx as *mut SearchCtx<'_>) as isize);
        ctx.found
    }
}

/// 请求 Windows 11 原生 GPU 抗锯齿圆角（`DWMWCP_ROUND`，半径 8 像素）
/// 或直角（`DWMWCP_DONOTROUND`）。Windows 11 上返回 `true`（`S_OK`），
/// Windows 10 上返回 `false`，调用方应回退。
pub(crate) fn apply_win11_rounded_corners_to(hwnd: isize, round: bool) -> bool {
    if hwnd == 0 {
        return false;
    }
    #[link(name = "dwmapi")]
    unsafe extern "system" {
        fn DwmSetWindowAttribute(
            hwnd: *mut c_void,
            dw_attribute: u32,
            pv_attribute: *const c_void,
            cb_attribute: u32,
        ) -> i32;
    }
    const DWMWA_WINDOW_CORNER_PREFERENCE: u32 = 33;
    const DWMWCP_DONOTROUND: u32 = 1;
    const DWMWCP_ROUND: u32 = 2;
    let pref: u32 = if round {
        DWMWCP_ROUND
    } else {
        DWMWCP_DONOTROUND
    };
    unsafe {
        DwmSetWindowAttribute(
            hwnd as *mut c_void,
            DWMWA_WINDOW_CORNER_PREFERENCE,
            (&pref as *const u32).cast::<c_void>(),
            std::mem::size_of::<u32>() as u32,
        ) == 0
    }
}

pub(super) fn ensure_main_window_region(
    is_maximized: bool,
    radius_points: f32,
    border_col: egui::Color32,
    bg_col: egui::Color32,
    ppp: f32,
) -> bool {
    static MAIN_HWND: AtomicIsize = AtomicIsize::new(0);
    static WIN11_APPLIED: Mutex<Option<(bool, u32, u32)>> = Mutex::new(None);
    static WIN10_APPLIED: Mutex<Option<(i32, i32, i32, bool)>> = Mutex::new(None);

    #[repr(C)]
    struct WinRect {
        left: i32,
        top: i32,
        right: i32,
        bottom: i32,
    }

    #[link(name = "user32")]
    unsafe extern "system" {
        fn GetClientRect(hwnd: isize, rect: *mut WinRect) -> i32;
        fn SetWindowRgn(hwnd: isize, hrgn: isize, redraw: i32) -> i32;
    }
    #[link(name = "gdi32")]
    unsafe extern "system" {
        fn CreateRoundRectRgn(x1: i32, y1: i32, x2: i32, y2: i32, w: i32, h: i32) -> isize;
    }
    #[link(name = "dwmapi")]
    unsafe extern "system" {
        fn DwmSetWindowAttribute(
            hwnd: *mut c_void,
            dw_attribute: u32,
            pv_attribute: *const c_void,
            cb_attribute: u32,
        ) -> i32;
    }

    let mut hwnd = MAIN_HWND.load(Ordering::Relaxed);
    if hwnd == 0 {
        hwnd = find_own_window("GameAccel");
        if hwnd == 0 {
            return false;
        }
        MAIN_HWND.store(hwnd, Ordering::Relaxed);
    }

    const DWMWA_BORDER_COLOR: u32 = 34;
    const DWMWA_CAPTION_COLOR: u32 = 35;
    const DWMWA_COLOR_NONE: u32 = 0xFFFF_FFFE;
    let to_colorref = |c: egui::Color32| -> u32 {
        u32::from(c.r()) | (u32::from(c.g()) << 8) | (u32::from(c.b()) << 16)
    };
    let border_ref = if is_maximized {
        DWMWA_COLOR_NONE
    } else {
        to_colorref(border_col)
    };
    let bg_ref = to_colorref(bg_col);

    {
        let applied = WIN11_APPLIED.lock().unwrap_or_else(|p| p.into_inner());
        if *applied == Some((is_maximized, border_ref, bg_ref)) {
            return true;
        }
    }

    if apply_win11_rounded_corners_to(hwnd, !is_maximized) {
        unsafe {
            let _ = DwmSetWindowAttribute(
                hwnd as *mut c_void,
                DWMWA_BORDER_COLOR,
                (&border_ref as *const u32).cast::<c_void>(),
                std::mem::size_of::<u32>() as u32,
            );
            let _ = DwmSetWindowAttribute(
                hwnd as *mut c_void,
                DWMWA_CAPTION_COLOR,
                (&bg_ref as *const u32).cast::<c_void>(),
                std::mem::size_of::<u32>() as u32,
            );
        }
        let mut applied = WIN11_APPLIED.lock().unwrap_or_else(|p| p.into_inner());
        *applied = Some((is_maximized, border_ref, bg_ref));
        return true;
    }

    // Windows 10 回退：裁成圆角 GDI 区域。
    let mut rc = WinRect {
        left: 0,
        top: 0,
        right: 0,
        bottom: 0,
    };
    if unsafe { GetClientRect(hwnd, &mut rc) } == 0 {
        return false;
    }
    let (w, h) = (rc.right - rc.left, rc.bottom - rc.top);
    if w <= 0 || h <= 0 {
        return false;
    }

    let diam = if is_maximized {
        0
    } else {
        (radius_points * 2.0 * ppp).round().max(8.0) as i32
    };

    let mut applied = WIN10_APPLIED.lock().unwrap_or_else(|p| p.into_inner());
    if *applied == Some((w, h, diam, is_maximized)) {
        return false;
    }

    let ok = unsafe {
        if is_maximized {
            SetWindowRgn(hwnd, 0, 1) != 0
        } else {
            let hrgn = CreateRoundRectRgn(0, 0, w + 1, h + 1, diam, diam);
            hrgn != 0 && SetWindowRgn(hwnd, hrgn, 1) != 0
        }
    };
    if ok {
        *applied = Some((w, h, diam, is_maximized));
    }
    false
}

pub(super) fn hide_window_to_tray() {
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
        fn GetWindowLongPtrW(hwnd: isize, index: i32) -> isize;
        fn SetWindowLongPtrW(hwnd: isize, index: i32, new_long: isize) -> isize;
        fn SetWindowPos(
            hwnd: isize,
            insert_after: isize,
            x: i32,
            y: i32,
            cx: i32,
            cy: i32,
            flags: u32,
        ) -> i32;
        fn ShowWindow(hwnd: isize, n_cmd_show: i32) -> i32;
    }

    const GWL_EXSTYLE: i32 = -20;
    const WS_EX_TOOLWINDOW: isize = 0x0000_0080;
    const WS_EX_APPWINDOW: isize = 0x0004_0000;
    const SW_HIDE: i32 = 0;
    const SW_SHOWNOACTIVATE: i32 = 4;
    const SWP_NOSIZE: u32 = 0x0001;
    const SWP_NOZORDER: u32 = 0x0004;
    const SWP_NOACTIVATE: u32 = 0x0010;

    let hwnd = find_own_window("GameAccel");
    if hwnd != 0 {
        unsafe {
            let mut rc = WinRect {
                left: 0,
                top: 0,
                right: 0,
                bottom: 0,
            };
            if GetWindowRect(hwnd, &mut rc) != 0 && rc.left > -10000 && rc.top > -10000 {
                let w = (rc.right - rc.left).max(780);
                let h = (rc.bottom - rc.top).max(508);
                if let Ok(mut guard) = SAVED_WINDOW_RECT.lock() {
                    *guard = Some((rc.left, rc.top, w, h));
                }
            }
            ShowWindow(hwnd, SW_HIDE);
            let ex = GetWindowLongPtrW(hwnd, GWL_EXSTYLE);
            let new_ex = (ex | WS_EX_TOOLWINDOW) & !WS_EX_APPWINDOW;
            SetWindowLongPtrW(hwnd, GWL_EXSTYLE, new_ex);
            SetWindowPos(
                hwnd,
                0,
                -32000,
                -32000,
                0,
                0,
                SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE,
            );
            ShowWindow(hwnd, SW_SHOWNOACTIVATE);
        }
    }
}

pub(super) fn show_and_focus_window(title: &str) {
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
        fn GetWindowLongPtrW(hwnd: isize, index: i32) -> isize;
        fn SetWindowLongPtrW(hwnd: isize, index: i32, new_long: isize) -> isize;
        fn SetWindowPos(
            hwnd: isize,
            insert_after: isize,
            x: i32,
            y: i32,
            cx: i32,
            cy: i32,
            flags: u32,
        ) -> i32;
        fn ShowWindow(hwnd: isize, n_cmd_show: i32) -> i32;
        fn SetForegroundWindow(hwnd: isize) -> i32;
        fn BringWindowToTop(hwnd: isize) -> i32;
    }

    const GWL_EXSTYLE: i32 = -20;
    const WS_EX_TOOLWINDOW: isize = 0x0000_0080;
    const WS_EX_APPWINDOW: isize = 0x0004_0000;
    const SW_HIDE: i32 = 0;
    const SW_SHOW: i32 = 5;
    const SW_RESTORE: i32 = 9;
    const SWP_NOZORDER: u32 = 0x0004;

    let hwnd = find_own_window(title);
    if hwnd != 0 {
        unsafe {
            let ex = GetWindowLongPtrW(hwnd, GWL_EXSTYLE);
            let mut rc = WinRect {
                left: 0,
                top: 0,
                right: 0,
                bottom: 0,
            };
            let _ = GetWindowRect(hwnd, &mut rc);
            let was_tray_hidden =
                (ex & WS_EX_TOOLWINDOW) != 0 || rc.left < -10000 || rc.top < -10000;

            if was_tray_hidden {
                ShowWindow(hwnd, SW_HIDE);
                let new_ex = (ex & !WS_EX_TOOLWINDOW) | WS_EX_APPWINDOW;
                SetWindowLongPtrW(hwnd, GWL_EXSTYLE, new_ex);
                let (x, y, w, h) = SAVED_WINDOW_RECT
                    .lock()
                    .ok()
                    .and_then(|g| *g)
                    .unwrap_or((160, 90, 840, 548));
                SetWindowPos(hwnd, 0, x, y, w, h, SWP_NOZORDER);
            }
            ShowWindow(hwnd, SW_SHOW);
            ShowWindow(hwnd, SW_RESTORE);
            BringWindowToTop(hwnd);
            SetForegroundWindow(hwnd);
        }
    }
}

pub(super) fn clamp_popover_to_monitor(
    px: f64,
    py: f64,
    cursor_x: f32,
    cursor_y: f32,
    pop_w: f32,
    pop_h: f32,
    ppp: f32,
) -> Option<Pos2> {
    #[repr(C)]
    struct Point {
        x: i32,
        y: i32,
    }
    #[repr(C)]
    struct Rect {
        left: i32,
        top: i32,
        right: i32,
        bottom: i32,
    }
    #[repr(C)]
    struct MonitorInfo {
        cb_size: u32,
        rc_monitor: Rect,
        rc_work: Rect,
        dw_flags: u32,
    }

    #[link(name = "user32")]
    unsafe extern "system" {
        fn MonitorFromPoint(pt: Point, dw_flags: u32) -> isize;
        fn GetMonitorInfoW(hmonitor: isize, lpmi: *mut MonitorInfo) -> i32;
    }

    const MONITOR_DEFAULTTONEAREST: u32 = 2;
    unsafe {
        let hmon = MonitorFromPoint(
            Point {
                x: px.round() as i32,
                y: py.round() as i32,
            },
            MONITOR_DEFAULTTONEAREST,
        );
        if hmon == 0 {
            return None;
        }
        let mut info = MonitorInfo {
            cb_size: std::mem::size_of::<MonitorInfo>() as u32,
            rc_monitor: Rect {
                left: 0,
                top: 0,
                right: 0,
                bottom: 0,
            },
            rc_work: Rect {
                left: 0,
                top: 0,
                right: 0,
                bottom: 0,
            },
            dw_flags: 0,
        };
        if GetMonitorInfoW(hmon, &mut info) == 0 {
            return None;
        }
        let margin = 10.0_f32;
        let work_left = info.rc_work.left as f32 / ppp + margin;
        let work_top = info.rc_work.top as f32 / ppp + margin;
        let work_right = info.rc_work.right as f32 / ppp - margin;
        let work_bottom = info.rc_work.bottom as f32 / ppp - margin;

        let desired_x = cursor_x - pop_w * 0.5;
        let desired_y = if cursor_y > (work_top + work_bottom) * 0.5 {
            cursor_y - pop_h - 10.0
        } else {
            cursor_y + 10.0
        };

        let max_x = (work_right - pop_w).max(work_left);
        let max_y = (work_bottom - pop_h).max(work_top);
        Some(Pos2::new(
            desired_x.clamp(work_left, max_x),
            desired_y.clamp(work_top, max_y),
        ))
    }
}
