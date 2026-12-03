// Prevents an extra console window on Windows in release; harmless on Linux.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

fn main() {
    // WebKitGTK's accelerated compositing renders every frame through GL.
    // Without a GPU (VMs, WSL, remote X, Xvfb) that GL is Mesa's llvmpipe,
    // which made the idle window cost ~150 % CPU in the M6 benchmark (vs
    // ~30 % without). This UI is a table with no 3D or heavy animation, so
    // compositing buys nothing; turn it off unless the user decided
    // (`WEBKIT_DISABLE_COMPOSITING_MODE=0` keeps it on). Set before any
    // thread starts, so `set_var` is sound.
    if std::env::var_os("WEBKIT_DISABLE_COMPOSITING_MODE").is_none() {
        std::env::set_var("WEBKIT_DISABLE_COMPOSITING_MODE", "1");
    }
    jabz_gui_lib::run()
}
