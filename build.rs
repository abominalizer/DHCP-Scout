//! Draws the app icon (a radar sweep finding devices), writes it as PNG + ICO into OUT_DIR,
//! and on Windows embeds it (plus file details) into the .exe with windres.

use std::path::{Path, PathBuf};

const ACCENT: [f32; 3] = [56.0, 189.0, 248.0];
const GOOD: [f32; 3] = [74.0, 222.0, 128.0];
const WARN: [f32; 3] = [251.0, 191.0, 36.0];
const WHITE: [f32; 3] = [235.0, 250.0, 255.0];

fn blend(dst: &mut [f32; 4], rgb: [f32; 3], a: f32) {
    let a = a.clamp(0.0, 1.0);
    let out_a = a + dst[3] * (1.0 - a);
    if out_a <= 0.0 {
        return;
    }
    for i in 0..3 {
        dst[i] = (rgb[i] * a + dst[i] * dst[3] * (1.0 - a)) / out_a;
    }
    dst[3] = out_a;
}

/// Colour of one sample point (x, y in 0..1).
fn sample(x: f32, y: f32, px: f32) -> [f32; 4] {
    let mut c = [0.0f32; 4];
    // Rounded-square background with a vertical gradient.
    let r = 0.2;
    let (qx, qy) = ((x - 0.5).abs() - (0.5 - r), (y - 0.5).abs() - (0.5 - r));
    let outside = (qx.max(0.0).powi(2) + qy.max(0.0).powi(2)).sqrt() + qx.max(qy).min(0.0) - r;
    if outside > 0.0 {
        return c;
    }
    let t = y;
    let bg = [14.0 + (6.0 - 14.0) * t, 58.0 + (20.0 - 58.0) * t, 84.0 + (34.0 - 84.0) * t];
    blend(&mut c, bg, 1.0);
    if outside > -0.035 {
        blend(&mut c, ACCENT, 0.35);
    }

    let (dx, dy) = (x - 0.5, y - 0.52);
    let d = (dx * dx + dy * dy).sqrt();
    let ang = dy.atan2(dx); // -pi..pi, y down
    let small = px > 1.0 / 30.0;

    // Sweep wedge (from straight up to up-right), fading towards the trailing edge.
    let (a0, a1) = (-std::f32::consts::FRAC_PI_2, -std::f32::consts::FRAC_PI_4);
    if d < 0.36 && ang > a0 && ang < a1 {
        let f = (ang - a0) / (a1 - a0);
        blend(&mut c, ACCENT, 0.05 + 0.33 * f);
    }
    // Rings.
    let rings: &[(f32, f32)] = if small { &[(0.36, 0.42), (0.2, 0.8)] } else { &[(0.36, 0.45), (0.25, 0.65), (0.14, 0.9)] };
    let w = (0.026f32).max(px * 1.1);
    for (rad, alpha) in rings {
        if (d - rad).abs() < w / 2.0 {
            blend(&mut c, ACCENT, *alpha);
        }
    }
    // Sweep line.
    let (ux, uy) = (a1.cos(), a1.sin());
    let along = dx * ux + dy * uy;
    let across = (dx * uy - dy * ux).abs();
    if along > 0.0 && along < 0.37 && across < (0.022f32).max(px * 0.8) {
        blend(&mut c, ACCENT, 1.0);
    }
    // Blips: detected servers.
    let dot = |c: &mut [f32; 4], cx: f32, cy: f32, rr: f32, col: [f32; 3]| {
        let dd = ((x - cx).powi(2) + (y - cy).powi(2)).sqrt();
        if dd < rr * 1.9 {
            blend(c, col, 0.18);
        }
        if dd < rr {
            blend(c, col, 1.0);
        }
    };
    let br = if small { 0.075 } else { 0.05 };
    dot(&mut c, 0.5, 0.52, br * 1.05, ACCENT);
    dot(&mut c, 0.66, 0.31, br, WHITE);
    dot(&mut c, 0.3, 0.66, br, GOOD);
    if !small {
        dot(&mut c, 0.67, 0.71, br, WARN);
    }
    c
}

fn render(size: u32) -> Vec<u8> {
    let ss = 4u32;
    let px = 1.0 / size as f32;
    let mut out = Vec::with_capacity((size * size * 4) as usize);
    for py in 0..size {
        for pxi in 0..size {
            let mut acc = [0.0f32; 4];
            for sy in 0..ss {
                for sx in 0..ss {
                    let x = (pxi as f32 + (sx as f32 + 0.5) / ss as f32) * px;
                    let y = (py as f32 + (sy as f32 + 0.5) / ss as f32) * px;
                    let s = sample(x, y, px);
                    for i in 0..3 {
                        acc[i] += s[i] * s[3];
                    }
                    acc[3] += s[3];
                }
            }
            let n = (ss * ss) as f32;
            let a = acc[3] / n;
            for i in 0..3 {
                let v = if acc[3] > 0.0 { acc[i] / acc[3] } else { 0.0 };
                out.push(v.round().clamp(0.0, 255.0) as u8);
            }
            out.push((a * 255.0).round() as u8);
        }
    }
    out
}

fn find_windres() -> Option<PathBuf> {
    if let Some(p) = std::env::var_os("WINDRES") {
        return Some(PathBuf::from(p));
    }
    let mut candidates: Vec<PathBuf> = std::env::var_os("PATH")
        .map(|p| std::env::split_paths(&p).map(|d| d.join("windres.exe")).collect())
        .unwrap_or_default();
    if let Some(home) = std::env::var_os("USERPROFILE") {
        candidates.push(Path::new(&home).join("scoop/apps/mingw/current/bin/windres.exe"));
    }
    candidates.into_iter().find(|p| p.is_file())
}

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    let out = PathBuf::from(std::env::var("OUT_DIR").unwrap());

    let png256 = render(256);
    image::save_buffer(out.join("icon-256.png"), &png256, 256, 256, image::ExtendedColorType::Rgba8).unwrap();

    let mut frames = Vec::new();
    for s in [16u32, 24, 32, 48, 64, 128, 256] {
        let px = if s == 256 { png256.clone() } else { render(s) };
        frames.push(image::codecs::ico::IcoFrame::as_png(&px, s, s, image::ExtendedColorType::Rgba8).unwrap());
    }
    let ico = out.join("app.ico");
    let f = std::fs::File::create(&ico).unwrap();
    image::codecs::ico::IcoEncoder::new(f).encode_images(&frames).unwrap();

    let target_os = std::env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    let target_env = std::env::var("CARGO_CFG_TARGET_ENV").unwrap_or_default();
    if target_os != "windows" {
        return;
    }
    let version = std::env::var("CARGO_PKG_VERSION").unwrap_or_else(|_| "0.1.0".into());
    let mut parts: Vec<u32> = version.split('.').filter_map(|p| p.parse().ok()).collect();
    parts.resize(4, 0);
    let commas = parts.iter().map(|p| p.to_string()).collect::<Vec<_>>().join(",");
    let rc = format!(
        r#"1 ICON "{ico}"
1 VERSIONINFO
FILEVERSION {commas}
PRODUCTVERSION {commas}
FILEOS 0x40004
FILETYPE 0x1
BEGIN
  BLOCK "StringFileInfo"
  BEGIN
    BLOCK "040904B0"
    BEGIN
      VALUE "CompanyName", "DHCP Scout"
      VALUE "FileDescription", "DHCP Scout"
      VALUE "ProductName", "DHCP Scout"
      VALUE "FileVersion", "{version}"
      VALUE "ProductVersion", "{version}"
      VALUE "OriginalFilename", "DHCP Scout.exe"
    END
  END
  BLOCK "VarFileInfo"
  BEGIN
    VALUE "Translation", 0x409, 1200
  END
END
"#,
        ico = ico.display().to_string().replace('\\', "/"),
    );
    let rc_path = out.join("app.rc");
    std::fs::write(&rc_path, rc).unwrap();

    // Microsoft toolchain: let embed-resource find rc.exe from the Windows SDK.
    if target_env == "msvc" {
        #[cfg(target_env = "msvc")]
        if embed_resource::compile(&rc_path, embed_resource::NONE).manifest_optional().is_err() {
            println!("cargo:warning=could not compile the icon resource: the .exe will use the default icon");
        }
        return;
    }

    // GNU toolchain: use MinGW's windres.
    let Some(windres) = find_windres() else {
        println!("cargo:warning=windres not found: the .exe will use the default icon");
        return;
    };
    let obj = out.join("app_res.o");
    // windres runs gcc as its preprocessor: make sure its own folder is on PATH.
    let mut path = std::env::var_os("PATH").unwrap_or_default();
    if let Some(dir) = windres.parent() {
        let mut dirs = vec![dir.to_path_buf()];
        dirs.extend(std::env::split_paths(&path));
        path = std::env::join_paths(dirs).unwrap();
    }
    let status = std::process::Command::new(&windres)
        .env("PATH", path)
        .arg("-O")
        .arg("coff")
        .arg("-i")
        .arg(&rc_path)
        .arg("-o")
        .arg(&obj)
        .status();
    match status {
        Ok(s) if s.success() => println!("cargo:rustc-link-arg-bins={}", obj.display()),
        other => println!("cargo:warning=windres failed ({other:?}): the .exe will use the default icon"),
    }
}
