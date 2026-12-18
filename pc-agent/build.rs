use std::env;
use std::fs;
use std::path::PathBuf;
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-changed=build.rs");

    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR missing"));

    // Generate 64x64 RGBA icon for runtime window/tray on Windows & Linux
    let rgba64 = render_folder_wifi_rgba(64);
    fs::write(out_dir.join("icon_64.rgba"), &rgba64).expect("failed to write icon_64.rgba");

    // Generate Windows .ico resource and compile with windres when targeting Windows
    let target_os = env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    if target_os == "windows" {
        let sizes = [16u32, 32, 48, 64, 128];
        let ico_bytes = build_ico(&sizes);
        let ico_path = out_dir.join("pasteshared.ico");
        fs::write(&ico_path, ico_bytes).expect("failed to write pasteshared.ico");

        let rc_path = out_dir.join("pasteshared.rc");
        let ico_escaped = ico_path.display().to_string().replace('\\', "/");
        fs::write(&rc_path, format!("1 ICON \"{ico_escaped}\"\n"))
            .expect("failed to write pasteshared.rc");

        let res_obj = out_dir.join("pasteshared_res.o");
        let status = Command::new("windres")
            .args([
                rc_path.to_str().unwrap(),
                "-O",
                "coff",
                "-o",
                res_obj.to_str().unwrap(),
            ])
            .status();

        if let Ok(st) = status {
            if st.success() {
                println!("cargo:rustc-link-arg={}", res_obj.display());
            } else {
                println!("cargo:warning=windres exited with non-zero status");
            }
        } else {
            println!("cargo:warning=windres not found; exe icon resource skipped");
        }
    }
}

fn render_folder_wifi_rgba(size: u32) -> Vec<u8> {
    let mut out = vec![0u8; (size * size * 4) as usize];
    let s = size as f32;
    let samples = 4; // 4x4 supersampling for crisp anti-aliased edges

    for py in 0..size {
        for px in 0..size {
            let mut r_acc = 0.0f32;
            let mut g_acc = 0.0f32;
            let mut b_acc = 0.0f32;
            let mut a_acc = 0.0f32;

            for sy in 0..samples {
                for sx in 0..samples {
                    let u = (px as f32 + (sx as f32 + 0.5) / samples as f32) / s;
                    let v = (py as f32 + (sy as f32 + 0.5) / samples as f32) / s;
                    let (r, g, b, a) = sample_pixel(u, v);
                    r_acc += r * a;
                    g_acc += g * a;
                    b_acc += b * a;
                    a_acc += a;
                }
            }

            let denom = (samples * samples) as f32;
            let a = (a_acc / denom).clamp(0.0, 1.0);
            let idx = ((py * size + px) * 4) as usize;
            if a > 0.001 {
                out[idx] = ((r_acc / denom) / a * 255.0).clamp(0.0, 255.0) as u8;
                out[idx + 1] = ((g_acc / denom) / a * 255.0).clamp(0.0, 255.0) as u8;
                out[idx + 2] = ((b_acc / denom) / a * 255.0).clamp(0.0, 255.0) as u8;
                out[idx + 3] = (a * 255.0).clamp(0.0, 255.0) as u8;
            }
        }
    }
    out
}

fn sample_pixel(u: f32, v: f32) -> (f32, f32, f32, f32) {
    // Folder back tab: (0.08..0.46, 0.14..0.34)
    let in_tab = sd_round_rect(u, v, 0.08, 0.14, 0.48, 0.36, 0.06) <= 0.0;
    // Folder main body: (0.08..0.92, 0.24..0.86)
    let in_body = sd_round_rect(u, v, 0.08, 0.24, 0.92, 0.86, 0.09) <= 0.0;

    if !in_tab && !in_body {
        return (0.0, 0.0, 0.0, 0.0);
    }

    // Top fold accent when inside tab above body
    let (mut r, mut g, mut b) = if in_body {
        // Rich blue gradient inside folder body (#2563EB -> #1D4ED8)
        let t = ((v - 0.24) / 0.62).clamp(0.0, 1.0);
        (
            (59.0 - 22.0 * t) / 255.0,
            (130.0 - 38.0 * t) / 255.0,
            (246.0 - 11.0 * t) / 255.0,
        )
    } else {
        // Slightly darker folder tab (#1E40AF)
        (30.0 / 255.0, 64.0 / 255.0, 175.0 / 255.0)
    };

    // Wi-Fi symbol centered inside the folder body at (0.50, 0.69)
    let cx = 0.50f32;
    let cy = 0.70f32;
    let dx = u - cx;
    let dy = cy - v; // positive upward
    let dist = (dx * dx + dy * dy).sqrt();
    let in_cone = dy > 0.0 && dx.abs() <= dy * 1.05; // +/- ~46 degrees

    let dot = dist <= 0.052;
    let arc1 = in_cone && (0.105..=0.155).contains(&dist);
    let arc2 = in_cone && (0.205..=0.255).contains(&dist);
    let arc3 = in_cone && (0.305..=0.355).contains(&dist);

    if dot || arc1 || arc2 || arc3 {
        r = 1.0;
        g = 1.0;
        b = 1.0;
    }

    (r, g, b, 1.0)
}

fn sd_round_rect(x: f32, y: f32, x0: f32, y0: f32, x1: f32, y1: f32, rad: f32) -> f32 {
    let cx = (x0 + x1) * 0.5;
    let cy = (y0 + y1) * 0.5;
    let hw = (x1 - x0) * 0.5 - rad;
    let hh = (y1 - y0) * 0.5 - rad;
    let qx = (x - cx).abs() - hw;
    let qy = (y - cy).abs() - hh;
    let mx = qx.max(0.0);
    let my = qy.max(0.0);
    (mx * mx + my * my).sqrt() + qx.max(qy).min(0.0) - rad
}

fn build_ico(sizes: &[u32]) -> Vec<u8> {
    let count = sizes.len() as u16;
    let mut images: Vec<(u32, Vec<u8>)> = Vec::with_capacity(sizes.len());

    for &sz in sizes {
        let rgba = render_folder_wifi_rgba(sz);
        let bmp = encode_ico_bmp(sz, &rgba);
        images.push((sz, bmp));
    }

    let header_size = 6 + (sizes.len() * 16);
    let mut out = Vec::new();
    // ICONDIR
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes()); // Type 1 = ICO
    out.extend_from_slice(&count.to_le_bytes());

    let mut offset = header_size as u32;
    for (sz, bmp) in &images {
        let dim = if *sz >= 256 { 0u8 } else { *sz as u8 };
        out.push(dim); // bWidth
        out.push(dim); // bHeight
        out.push(0); // bColorCount
        out.push(0); // bReserved
        out.extend_from_slice(&1u16.to_le_bytes()); // wPlanes
        out.extend_from_slice(&32u16.to_le_bytes()); // wBitCount
        out.extend_from_slice(&(bmp.len() as u32).to_le_bytes());
        out.extend_from_slice(&offset.to_le_bytes());
        offset += bmp.len() as u32;
    }

    for (_, bmp) in images {
        out.extend_from_slice(&bmp);
    }
    out
}

fn encode_ico_bmp(size: u32, rgba: &[u8]) -> Vec<u8> {
    let mask_row_bytes = ((size + 31) / 32) * 4;
    let mask_size = mask_row_bytes * size;
    let mut bmp = Vec::with_capacity((40 + size * size * 4 + mask_size) as usize);

    // BITMAPINFOHEADER (40 bytes)
    bmp.extend_from_slice(&40u32.to_le_bytes());
    bmp.extend_from_slice(&(size as i32).to_le_bytes());
    bmp.extend_from_slice(&((size * 2) as i32).to_le_bytes()); // height * 2 for XOR + AND mask
    bmp.extend_from_slice(&1u16.to_le_bytes()); // planes
    bmp.extend_from_slice(&32u16.to_le_bytes()); // bpp
    bmp.extend_from_slice(&0u32.to_le_bytes()); // BI_RGB
    bmp.extend_from_slice(&(size * size * 4).to_le_bytes());
    bmp.extend_from_slice(&0i32.to_le_bytes());
    bmp.extend_from_slice(&0i32.to_le_bytes());
    bmp.extend_from_slice(&0u32.to_le_bytes());
    bmp.extend_from_slice(&0u32.to_le_bytes());

    // Bottom-up BGRA pixels
    for y in (0..size).rev() {
        for x in 0..size {
            let idx = ((y * size + x) * 4) as usize;
            bmp.push(rgba[idx + 2]); // B
            bmp.push(rgba[idx + 1]); // G
            bmp.push(rgba[idx]); // R
            bmp.push(rgba[idx + 3]); // A
        }
    }

    // AND mask (all 0 since 32-bit alpha channel is used)
    bmp.resize(bmp.len() + mask_size as usize, 0);
    bmp
}
