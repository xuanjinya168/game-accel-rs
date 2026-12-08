#[cfg(target_os = "windows")]
use super::{CARD_H, CARD_RADIUS, FLOATING_CARD_TITLE};
use super::{MENU_H, MENU_W};
use eframe::egui::{self, Pos2};

/// 浮动卡片视口的 Win32 窗口标题，用来按名字找它的 `HWND`。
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

/// 纯几何：把一个 `(menu_w, menu_h)` 的弹层严格放在卡片 `(x, y, w, h)` 外面，
/// 间距为 `gap`，并夹在工作区 `(left, top, right, bottom)` 内，内边距为 `margin`。
#[cfg(any(target_os = "windows", test))]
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

    // 只夹到工作区边缘（不是 `wb_raw - ch`），这样压在任务栏上的卡片
    // 会把菜单直接锚在任务栏上方 `gap` 处，而不是留出一块幻影的卡片高度空隙。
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
        // 极矮屏幕的回退：放在卡片旁边，仍然不会盖住它。
        let side_x = if cl - gap - mw >= wl {
            cl - gap - mw
        } else {
            (cr + gap).min((wr - mw).max(wl))
        };
        let side_y = ct.clamp(wt, (wb - mh).max(wt));
        [side_x, side_y]
    }
}

/// 把右键菜单严格锚在浮动卡片边界外面，菜单开着时速度读数完全不被挡住。
pub(super) fn compute_card_menu_pos(
    card_vppp: f32,
    card_w: f32,
    fallback_outer: Option<egui::Rect>,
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

/// 浮动卡片的 HWND。命中时每帧只核对这一个窗口，没命中才 `EnumWindows`。
#[cfg(target_os = "windows")]
static CARD_HWND: std::sync::atomic::AtomicIsize = std::sync::atomic::AtomicIsize::new(0);

/// 任务栏守卫是否应让卡片保持在任务栏之上。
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

        /// 任务栏本身是置顶窗口：在 Windows 11 上，不只是直接激活 `Shell_TrayWnd`，
        /// 打开或关闭开始菜单、托盘溢出、快速设置，或切换窗口，都可能把 `Shell_TrayWnd`
        /// 推到我们卡片之上的置顶 Z 带里。检查真实 Z 序，被压住时立刻重新声明。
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

        // 跨上下文的钩子通过这个（界面）线程的消息循环投递。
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

/// `Shell_TrayWnd` 或 `Shell_SecondaryTrayWnd` 当前在 Win32 Z 序里位于 `card_hwnd` 之上时返回 `true`
///（也就是停在任务栏上的卡片被它压住了）。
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

    /// `hwnd` 属于 `pid` 且大小大致符合预期时，返回 `(x, y, w, h)`。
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

/// 上一帧缓存的卡片窗口还在、还属于本进程、标题没变时，直接返回它和矩形。
/// 呼吸灯动画每帧都要定位这个窗口，这样命中时不用 `EnumWindows`。
#[cfg(target_os = "windows")]
fn cached_card_window() -> Option<(isize, i32, i32, i32, i32)> {
    use std::sync::atomic::Ordering;
    let hwnd = CARD_HWND.load(Ordering::Relaxed);
    if hwnd == 0 || !hwnd_is_our_titled_window(hwnd, card_window_title()) {
        return None;
    }
    let (x, y, w, h) = window_rect(hwnd)?;
    Some((hwnd, x, y, w, h))
}

/// `hwnd` 仍然是本进程里标题正好是 `title` 的窗口。
/// 先核对进程和标题，是因为 Win32 会把销毁掉的句柄重新发给别的窗口。
#[cfg(target_os = "windows")]
fn hwnd_is_our_titled_window(hwnd: isize, title: &str) -> bool {
    use std::ffi::c_void;
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetCurrentProcessId() -> u32;
    }
    #[link(name = "user32")]
    unsafe extern "system" {
        fn IsWindow(hwnd: *mut c_void) -> i32;
        fn GetWindowThreadProcessId(hwnd: *mut c_void, pid: *mut u32) -> u32;
        fn GetWindowTextW(hwnd: *mut c_void, buf: *mut u16, max_count: i32) -> i32;
    }
    unsafe {
        let hwnd = hwnd as *mut c_void;
        if IsWindow(hwnd) == 0 {
            return false;
        }
        let mut pid = 0u32;
        if GetWindowThreadProcessId(hwnd, &mut pid) == 0 || pid != GetCurrentProcessId() {
            return false;
        }
        let mut buf = [0u16; 64];
        let len = GetWindowTextW(hwnd, buf.as_mut_ptr(), buf.len() as i32);
        len > 0 && String::from_utf16_lossy(&buf[..len as usize]) == title
    }
}

/// 让浮动卡片脱离主窗口的所有者，遵守置顶和全屏可见性设置，
/// 并把 Win32 区域裁成精确的圆角矩形。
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

        // 先用上一帧缓存的句柄：呼吸灯每帧都进这里，按标题枚举所有顶层窗口太贵。
        // 句柄失效、被复用，或最初几帧还没缓存时，才按标题枚举；按大小探测留作回退
        // （DPI 切换和圆角区域会让尺寸对不上，所以不能只按大小找）。
        let exp_w = (card_w * ppp).round() as i32;
        let exp_h = (CARD_H * ppp).round() as i32;
        let found = cached_card_window()
            .or_else(|| {
                let by_title = crate::tray::find_own_window(card_window_title());
                if by_title != 0 {
                    window_rect(by_title).map(|(x, y, w, h)| (by_title, x, y, w, h))
                } else {
                    None
                }
            })
            .or_else(|| find_own_window_by_size(&CARD_HWND, exp_w, exp_h));
        let Some((hwnd, x, y, w, h)) = found else {
            return;
        };
        // 让按大小的缓存指向这个窗口，供 `raise_card_topmost` 等使用。
        CARD_HWND.store(hwnd, std::sync::atomic::Ordering::Relaxed);
        if w <= 0 || h <= 0 {
            return;
        }

        unsafe {
            // 拆掉所有者，这样隐藏或恢复主窗口不会让浮动卡片闪一下。
            const GWLP_HWNDPARENT: i32 = -8;
            if GetWindowLongPtrW(hwnd, GWLP_HWNDPARENT) != 0 {
                let _ = SetWindowLongPtrW(hwnd, GWLP_HWNDPARENT, 0);
            }

            // 卡片只在 egui 眼里是无边框的：`winit` 创建时总会带上
            // `WS_CAPTION | WS_SYSMENU`，右键菜单拿到焦点会触发 `WM_NCACTIVATE`，
            // 于是原生的最小化、最大化、关闭按钮会闪在卡片上。把真正的样式位去掉
            // （幂等，已经去掉后再做是空操作），这样就没有东西可合成了。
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

            // 显示器拔掉之后，保存的位置可能完全在屏幕外。
            // 保留有意的贴边隐藏条，并允许在显示器之间拖动。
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
            // 任务栏自己在前台时，以及 Windows 11 的 Shell 悄悄把 `Shell_TrayWnd`
            // 在 Z 序里推到我们上面时，都重新声明在任务栏之上。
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
                // 只有真的隐藏时才传 SWP_SHOWWINDOW；每一帧抬升时再对已经可见的窗口
                // 「显示」一次，会让它闪。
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

            // 优先用 Windows 11 原生 GPU 抗锯齿的 8 像素圆角；只在 Windows 10 上
            // （不支持 `DWMWA_WINDOW_CORNER_PREFERENCE`）回退到 1 位的 GDI `CreateRoundRectRgn`。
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

/// 探测是否有另一个非桌面的前台窗口盖住了它所在的整块显示器。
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

            // 普通的最大化窗口（标题栏还在）在任务栏自动隐藏时可以盖住整块显示器；
            // 那不是「全屏」，不要因此藏起卡片。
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
            // 独占（D3D）全屏游戏可能不会暴露一个和显示器一样大的前台矩形。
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

/// 浮动卡片贴在屏幕左、右或上边缘时，返回它收进去之后的物理 `[x, y]`，
/// 留一条 6 像素的露出条。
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

/// 把收进去的卡片恢复到它所在显示器的工作区里。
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
        let menu = [208, 295]; // 125% 的 DPI
        let card_size = [123, 55];
        let gap = 10;
        let margin = 10;

        for (cx, cy) in [
            (1750, 920), // 右下
            (900, 880),  // 底部居中
            (20, 900),   // 左下
            (1750, 45),  // 右上
            (900, 45),   // 顶部居中
            (900, 500),  // 中间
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

        // 卡片坐在底部任务栏上（低于 work_bottom = 1040）：菜单应直接在任务栏上方 `gap` 处，
        // 不再多出一块幻影的卡片高度空隙。
        let [_mx, my_tb] = place_menu_outside_card([1400, 1042, 123, 55], menu, work, gap, margin);
        assert_eq!(my_tb + menu[1], work[3] - gap);
    }
}
