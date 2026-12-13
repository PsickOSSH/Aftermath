//! Turns `assets/logo.png` into the icon of the program. To change the logo,
//! replace that file (square, 256 pixels or more) and build again.

use image::codecs::ico::{IcoEncoder, IcoFrame};
use image::imageops::{self, FilterType};
use std::fs::{self, File};
use std::path::Path;

fn main() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let logo = root.join("assets/logo.png");
    println!("cargo:rerun-if-changed={}", logo.display());

    let image = image::open(&logo)
        .expect("assets/logo.png must be a readable PNG")
        .into_rgba8();
    // Windows picks the size it needs: title bar, taskbar, Explorer...
    let frames = [16, 24, 32, 48, 64, 128, 256].map(|size| {
        let resized = imageops::resize(&image, size, size, FilterType::Lanczos3);
        IcoFrame::as_png(&resized, size, size, image::ExtendedColorType::Rgba8)
            .expect("the icon can be encoded")
    });

    // Kept in target/ so that the installer can use the same icon.
    let icon = root.join("target/aftermath.ico");
    fs::create_dir_all(icon.parent().unwrap()).unwrap();
    IcoEncoder::new(File::create(&icon).unwrap())
        .encode_images(&frames)
        .expect("the icon can be written");

    if std::env::var("CARGO_CFG_TARGET_OS").is_ok_and(|os| os == "windows") {
        winresource::WindowsResource::new()
            .set_icon(icon.to_str().unwrap())
            // The names shown by Explorer and the Task Manager.
            .set("ProductName", "Aftermath")
            .set("FileDescription", "Aftermath")
            .compile()
            .expect("the icon can be embedded in the program");
    }
}
