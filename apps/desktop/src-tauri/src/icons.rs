use std::collections::HashMap;
use std::path::Path;
use std::sync::{Mutex, OnceLock};

const ICON_PX: usize = 64;
const MAX_CACHE_ENTRIES: usize = 256;

fn icon_cache() -> &'static Mutex<HashMap<String, Option<String>>> {
    static CACHE: OnceLock<Mutex<HashMap<String, Option<String>>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::with_capacity(64)))
}

/// Extracts the outermost `.app` bundle path from an executable or helper path:
/// - `/Applications/Google Chrome.app/Contents/.../Google Chrome Helper` -> `/Applications/Google Chrome.app`
/// - `/Applications/Safari.app` -> `/Applications/Safari.app`
/// - Symlinks pointing into an `.app` bundle (e.g. CLI wrappers) are resolved via `canonicalize`.
/// Returns `None` for standalone CLI binaries or system daemons not housed in an `.app` bundle.
pub fn extract_app_bundle_path(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Some(bundle) = find_outer_app_segment(trimmed) {
        return Some(bundle.to_string());
    }
    if let Ok(canon) = std::fs::canonicalize(Path::new(trimmed)) {
        if let Some(s) = canon.to_str() {
            if let Some(bundle) = find_outer_app_segment(s) {
                return Some(bundle.to_string());
            }
        }
    }
    None
}

fn find_outer_app_segment(path: &str) -> Option<&str> {
    if let Some(idx) = path.find(".app/") {
        return Some(&path[..idx + 4]);
    }
    if path.ends_with(".app") {
        return Some(path);
    }
    None
}

/// Resolves a batch of `process_path` strings into cached `data:image/png;base64,...` icon URLs.
/// Runs AppKit icon extraction on the macOS main thread only for cache misses.
pub async fn resolve_process_icons_batch(
    app: &tauri::AppHandle,
    paths: Vec<String>,
) -> HashMap<String, Option<String>> {
    let mut result: HashMap<String, Option<String>> = HashMap::with_capacity(paths.len());
    let mut pending_bundles: Vec<String> = Vec::new();
    let mut path_to_bundle: Vec<(String, String)> = Vec::new();

    {
        let cache = icon_cache().lock().unwrap_or_else(|e| e.into_inner());
        for raw in paths {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                continue;
            }
            let Some(bundle) = extract_app_bundle_path(trimmed) else {
                result.insert(raw, None);
                continue;
            };
            if let Some(cached) = cache.get(&bundle) {
                result.insert(raw, cached.clone());
            } else {
                if !pending_bundles.contains(&bundle) {
                    pending_bundles.push(bundle.clone());
                }
                path_to_bundle.push((raw, bundle));
            }
        }
    }

    if !pending_bundles.is_empty() {
        let fetched = fetch_bundle_icons_on_main_thread(app, pending_bundles).await;
        {
            let mut cache = icon_cache().lock().unwrap_or_else(|e| e.into_inner());
            if cache.len() + fetched.len() > MAX_CACHE_ENTRIES {
                cache.clear();
            }
            for (bundle, data_url) in &fetched {
                cache.insert(bundle.clone(), data_url.clone());
            }
        }
        for (raw, bundle) in path_to_bundle {
            result.insert(raw, fetched.get(&bundle).cloned().flatten());
        }
    }

    result
}

#[cfg(target_os = "macos")]
async fn fetch_bundle_icons_on_main_thread(
    app: &tauri::AppHandle,
    bundles: Vec<String>,
) -> HashMap<String, Option<String>> {
    let (tx, rx) = tokio::sync::oneshot::channel();
    let dispatched = app.run_on_main_thread(move || {
        let mut out = HashMap::with_capacity(bundles.len());
        for bundle in bundles {
            let icon = extract_macos_file_icon_png_data_url(&bundle);
            out.insert(bundle, icon);
        }
        let _ = tx.send(out);
    });
    if dispatched.is_err() {
        return HashMap::new();
    }
    rx.await.unwrap_or_default()
}

#[cfg(not(target_os = "macos"))]
async fn fetch_bundle_icons_on_main_thread(
    _app: &tauri::AppHandle,
    bundles: Vec<String>,
) -> HashMap<String, Option<String>> {
    bundles.into_iter().map(|b| (b, None)).collect()
}

#[cfg(target_os = "macos")]
fn extract_macos_file_icon_png_data_url(path: &str) -> Option<String> {
    use base64::Engine as _;
    let png_bytes = render_macos_file_icon_png(path, ICON_PX)?;
    if png_bytes.len() < 8 || &png_bytes[..8] != b"\x89PNG\r\n\x1a\n" {
        return None;
    }
    let encoded = base64::engine::general_purpose::STANDARD.encode(png_bytes);
    Some(format!("data:image/png;base64,{encoded}"))
}

/// Renders the native macOS AppKit icon for `path` (supports `.icns` AND macOS Asset Catalog
/// `Assets.car` system apps) into a crisp `size x size` RGBA PNG using pointer-only ObjC FFI +
/// CoreGraphics.
#[cfg(target_os = "macos")]
fn render_macos_file_icon_png(path: &str, size: usize) -> Option<Vec<u8>> {
    use std::ffi::{c_char, c_void, CString};
    use std::ptr;

    #[repr(C)]
    #[derive(Copy, Clone)]
    struct CGPoint {
        x: f64,
        y: f64,
    }
    #[repr(C)]
    #[derive(Copy, Clone)]
    struct CGSize {
        width: f64,
        height: f64,
    }
    #[repr(C)]
    #[derive(Copy, Clone)]
    struct CGRect {
        origin: CGPoint,
        size: CGSize,
    }

    #[link(name = "objc")]
    extern "C" {
        fn objc_getClass(name: *const c_char) -> *mut c_void;
        fn sel_registerName(name: *const c_char) -> *mut c_void;
        fn objc_msgSend();
        fn objc_autoreleasePoolPush() -> *mut c_void;
        fn objc_autoreleasePoolPop(pool: *mut c_void);
    }

    #[link(name = "CoreGraphics", kind = "framework")]
    extern "C" {
        fn CGColorSpaceCreateDeviceRGB() -> *mut c_void;
        fn CGColorSpaceRelease(space: *mut c_void);
        fn CGBitmapContextCreate(
            data: *mut c_void,
            width: usize,
            height: usize,
            bits_per_component: usize,
            bytes_per_row: usize,
            space: *mut c_void,
            bitmap_info: u32,
        ) -> *mut c_void;
        fn CGContextSetInterpolationQuality(ctx: *mut c_void, quality: i32);
        fn CGContextDrawImage(ctx: *mut c_void, rect: CGRect, image: *mut c_void);
        fn CGBitmapContextCreateImage(ctx: *mut c_void) -> *mut c_void;
        fn CGContextRelease(ctx: *mut c_void);
        fn CGImageRelease(image: *mut c_void);
    }

    // Link AppKit so `NSWorkspace` / `NSBitmapImageRep` classes are always registered even in `cargo test`.
    #[link(name = "AppKit", kind = "framework")]
    extern "C" {}

    if !Path::new(path).exists() {
        return None;
    }
    let c_path = CString::new(path).ok()?;

    unsafe {
        let pool = objc_autoreleasePoolPush();
        let result = (|| -> Option<Vec<u8>> {
            type Msg0 = unsafe extern "C" fn(*mut c_void, *mut c_void) -> *mut c_void;
            type Msg1Ptr =
                unsafe extern "C" fn(*mut c_void, *mut c_void, *mut c_void) -> *mut c_void;
            type Msg1Cstr =
                unsafe extern "C" fn(*mut c_void, *mut c_void, *const c_char) -> *mut c_void;
            type Msg3Ptr = unsafe extern "C" fn(
                *mut c_void,
                *mut c_void,
                *mut CGRect,
                *mut c_void,
                *mut c_void,
            ) -> *mut c_void;
            type MsgUsizePtr =
                unsafe extern "C" fn(*mut c_void, *mut c_void, usize, *mut c_void) -> *mut c_void;
            type MsgRetUsize = unsafe extern "C" fn(*mut c_void, *mut c_void) -> usize;
            type MsgVoid = unsafe extern "C" fn(*mut c_void, *mut c_void);

            let msg0: Msg0 = std::mem::transmute(objc_msgSend as *const ());
            let msg1_ptr: Msg1Ptr = std::mem::transmute(objc_msgSend as *const ());
            let msg1_cstr: Msg1Cstr = std::mem::transmute(objc_msgSend as *const ());
            let msg3_ptr: Msg3Ptr = std::mem::transmute(objc_msgSend as *const ());
            let msg_usize_ptr: MsgUsizePtr = std::mem::transmute(objc_msgSend as *const ());
            let msg_ret_usize: MsgRetUsize = std::mem::transmute(objc_msgSend as *const ());
            let msg_void: MsgVoid = std::mem::transmute(objc_msgSend as *const ());

            let cls_nsstring = objc_getClass(c"NSString".as_ptr());
            let cls_workspace = objc_getClass(c"NSWorkspace".as_ptr());
            let cls_bitmap_rep = objc_getClass(c"NSBitmapImageRep".as_ptr());
            if cls_nsstring.is_null() || cls_workspace.is_null() || cls_bitmap_rep.is_null() {
                return None;
            }

            let sel_str_utf8 = sel_registerName(c"stringWithUTF8String:".as_ptr());
            let sel_shared_ws = sel_registerName(c"sharedWorkspace".as_ptr());
            let sel_icon_for_file = sel_registerName(c"iconForFile:".as_ptr());
            let sel_cgimage = sel_registerName(c"CGImageForProposedRect:context:hints:".as_ptr());
            let sel_alloc = sel_registerName(c"alloc".as_ptr());
            let sel_init_cgimage = sel_registerName(c"initWithCGImage:".as_ptr());
            let sel_rep_using_type = sel_registerName(c"representationUsingType:properties:".as_ptr());
            let sel_bytes = sel_registerName(c"bytes".as_ptr());
            let sel_length = sel_registerName(c"length".as_ptr());
            let sel_release = sel_registerName(c"release".as_ptr());

            let ns_path = msg1_cstr(cls_nsstring, sel_str_utf8, c_path.as_ptr());
            if ns_path.is_null() {
                return None;
            }
            let workspace = msg0(cls_workspace, sel_shared_ws);
            if workspace.is_null() {
                return None;
            }
            let ns_image = msg1_ptr(workspace, sel_icon_for_file, ns_path);
            if ns_image.is_null() {
                return None;
            }

            let mut proposed = CGRect {
                origin: CGPoint { x: 0.0, y: 0.0 },
                size: CGSize {
                    width: size as f64,
                    height: size as f64,
                },
            };
            let cg_img = msg3_ptr(
                ns_image,
                sel_cgimage,
                &mut proposed as *mut CGRect,
                ptr::null_mut(),
                ptr::null_mut(),
            );
            if cg_img.is_null() {
                return None;
            }

            let color_space = CGColorSpaceCreateDeviceRGB();
            if color_space.is_null() {
                return None;
            }
            let mut pixels = vec![0u8; size * size * 4];
            // kCGImageAlphaPremultipliedLast (1) | kCGBitmapByteOrder32Big (4 << 12)
            const BITMAP_INFO: u32 = 1 | (4 << 12);
            const K_CG_INTERPOLATION_HIGH: i32 = 3;
            let ctx = CGBitmapContextCreate(
                pixels.as_mut_ptr() as *mut c_void,
                size,
                size,
                8,
                size * 4,
                color_space,
                BITMAP_INFO,
            );
            CGColorSpaceRelease(color_space);
            if ctx.is_null() {
                return None;
            }
            CGContextSetInterpolationQuality(ctx, K_CG_INTERPOLATION_HIGH);
            CGContextDrawImage(
                ctx,
                CGRect {
                    origin: CGPoint { x: 0.0, y: 0.0 },
                    size: CGSize {
                        width: size as f64,
                        height: size as f64,
                    },
                },
                cg_img,
            );
            let scaled_cg = CGBitmapContextCreateImage(ctx);
            CGContextRelease(ctx);
            if scaled_cg.is_null() {
                return None;
            }

            let rep_alloc = msg0(cls_bitmap_rep, sel_alloc);
            let rep = msg1_ptr(rep_alloc, sel_init_cgimage, scaled_cg);
            CGImageRelease(scaled_cg);
            if rep.is_null() {
                return None;
            }

            // NSBitmapImageFileTypePNG = 4
            const NS_BITMAP_IMAGE_FILE_TYPE_PNG: usize = 4;
            let png_data = msg_usize_ptr(
                rep,
                sel_rep_using_type,
                NS_BITMAP_IMAGE_FILE_TYPE_PNG,
                ptr::null_mut(),
            );
            let bytes_out = if !png_data.is_null() {
                let len = msg_ret_usize(png_data, sel_length);
                let ptr_bytes = msg0(png_data, sel_bytes) as *const u8;
                if len > 0 && !ptr_bytes.is_null() {
                    Some(std::slice::from_raw_parts(ptr_bytes, len).to_vec())
                } else {
                    None
                }
            } else {
                None
            };
            msg_void(rep, sel_release);
            bytes_out
        })();
        objc_autoreleasePoolPop(pool);
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_extract_app_bundle_path() {
        assert_eq!(
            extract_app_bundle_path(
                "/Applications/Google Chrome.app/Contents/Frameworks/Google Chrome Framework.framework/Helpers/Google Chrome Helper.app/Contents/MacOS/Google Chrome Helper"
            )
            .as_deref(),
            Some("/Applications/Google Chrome.app")
        );
        assert_eq!(
            extract_app_bundle_path("/System/Applications/Calculator.app").as_deref(),
            Some("/System/Applications/Calculator.app")
        );
        assert_eq!(extract_app_bundle_path("/opt/homebrew/bin/curl"), None);
        assert_eq!(extract_app_bundle_path(""), None);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn test_render_macos_system_app_icon_produces_valid_png() {
        let candidate = [
            "/System/Applications/Calculator.app",
            "/System/Applications/Safari.app",
            "/Applications/Safari.app",
        ]
        .into_iter()
        .find(|p| Path::new(p).exists());

        if let Some(app_path) = candidate {
            let png = render_macos_file_icon_png(app_path, 64)
                .expect("should render native macOS app icon PNG");
            assert!(png.len() > 100);
            assert_eq!(&png[..8], b"\x89PNG\r\n\x1a\n");
            let data_url = extract_macos_file_icon_png_data_url(app_path).unwrap();
            assert!(data_url.starts_with("data:image/png;base64,"));
        }
    }
}
