//! SpredRust — GUI-утилита для Linux: прошивка и бэкап NVRAM смартфонов
//! Unisoc/Spreadtrum через `spd_dump`.
//!
//! Точка входа: создаёт многопоточный Tokio runtime, поднимает окно `eframe`
//! (`egui`) и передаёт приложению handle runtime для фоновых задач (сеть,
//! разбор PAC, запуск и чтение вывода `spd_dump`, udev).

mod backend;
mod models;
mod ui;

use std::process::ExitCode;

fn main() -> ExitCode {
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .thread_name("spredrust-bg")
        .build()
    {
        Ok(runtime) => runtime,
        Err(err) => {
            eprintln!("Не удалось запустить Tokio runtime: {err}");
            return ExitCode::FAILURE;
        }
    };

    let handle = runtime.handle().clone();
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("SpredRust — Unisoc Flasher")
            .with_inner_size([1360.0, 880.0])
            .with_min_inner_size([1024.0, 680.0]),
        ..Default::default()
    };

    let result = eframe::run_native(
        "SpredRust — Unisoc Flasher",
        options,
        Box::new(move |cc| Ok(Box::new(ui::app::SpredRustApp::new(cc, handle)))),
    );

    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("Ошибка окна SpredRust: {err}");
            ExitCode::FAILURE
        }
    }
}
