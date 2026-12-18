use std::path::{Path, PathBuf};

#[cfg(feature = "desktop-gui")]
const ICON_RGBA_64: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/icon_64.rgba"));

pub fn pick_native_folder() -> Option<PathBuf> {
    #[cfg(feature = "desktop-gui")]
    {
        return rfd::FileDialog::new()
            .set_title("Escolha a pasta para compartilhar no PasteShared")
            .pick_folder();
    }
    #[cfg(not(feature = "desktop-gui"))]
    {
        None
    }
}

#[cfg(feature = "desktop-gui")]
pub fn run_native_desktop_app(
    ui_url: String,
    config_dir: PathBuf,
    shutdown_tx: tokio::sync::watch::Sender<bool>,
    mut show_rx: tokio::sync::mpsc::UnboundedReceiver<()>,
) -> anyhow::Result<()> {
    use tao::dpi::LogicalSize;
    use tao::event::{Event, WindowEvent};
    use tao::event_loop::{ControlFlow, EventLoopBuilder};
    use tao::window::WindowBuilder;
    use tray_icon::menu::{Menu, MenuEvent, MenuItem};
    use tray_icon::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
    use wry::{WebContext, WebViewBuilder};

    #[cfg(target_os = "linux")]
    use tao::platform::unix::WindowExtUnix;
    #[cfg(target_os = "linux")]
    use wry::WebViewBuilderExtUnix;

    #[derive(Debug)]
    enum UserEvent {
        Tray(TrayIconEvent),
        Menu(tray_icon::menu::MenuEvent),
        ShowWindow,
        Shutdown,
    }

    let event_loop = EventLoopBuilder::<UserEvent>::with_user_event().build();
    let proxy_tray = event_loop.create_proxy();
    TrayIconEvent::set_event_handler(Some(move |ev| {
        let _ = proxy_tray.send_event(UserEvent::Tray(ev));
    }));

    let proxy_menu = event_loop.create_proxy();
    MenuEvent::set_event_handler(Some(std::sync::Arc::new(move |ev| {
        let _ = proxy_menu.send_event(UserEvent::Menu(ev));
    })));

    let proxy_show = event_loop.create_proxy();
    tokio::spawn(async move {
        while show_rx.recv().await.is_some() {
            let _ = proxy_show.send_event(UserEvent::ShowWindow);
        }
    });

    let proxy_shutdown = event_loop.create_proxy();
    let mut shutdown_rx = shutdown_tx.subscribe();
    tokio::spawn(async move {
        if shutdown_rx.changed().await.is_ok() {
            let _ = proxy_shutdown.send_event(UserEvent::Shutdown);
        }
    });

    let win_icon = tao::window::Icon::from_rgba(ICON_RGBA_64.to_vec(), 64, 64).ok();
    let window = WindowBuilder::new()
        .with_title("PasteShared")
        .with_inner_size(LogicalSize::new(1120.0, 800.0))
        .with_min_inner_size(LogicalSize::new(860.0, 620.0))
        .with_window_icon(win_icon)
        .build(&event_loop)
        .map_err(|e| anyhow::anyhow!("Erro ao criar janela nativa: {e}"))?;

    let webview_dir = config_dir.join("webview");
    let _ = std::fs::create_dir_all(&webview_dir);
    let mut web_context = WebContext::new(Some(webview_dir));

    let builder = WebViewBuilder::new_with_web_context(&mut web_context)
        .with_url(&ui_url)
        .with_clipboard(true);

    #[cfg(not(target_os = "linux"))]
    let _webview = builder
        .build(&window)
        .map_err(|e| anyhow::anyhow!("Erro ao iniciar WebView nativa: {e}"))?;

    #[cfg(target_os = "linux")]
    let _webview = builder
        .build_gtk(window.gtk_window())
        .map_err(|e| anyhow::anyhow!("Erro ao iniciar WebView GTK: {e}"))?;

    let open_item = MenuItem::new("Abrir PasteShared", true, None);
    let quit_item = MenuItem::new("Encerrar Servidor", true, None);
    let open_id = open_item.id().clone();
    let quit_id = quit_item.id().clone();

    let tray_menu = Menu::new();
    let _ = tray_menu.append(&open_item);
    let _ = tray_menu.append(&quit_item);

    let tray_icon_img = tray_icon::Icon::from_rgba(ICON_RGBA_64.to_vec(), 64, 64).ok();
    let mut tray_builder = TrayIconBuilder::new()
        .with_menu(Box::new(tray_menu))
        .with_tooltip("PasteShared — Ativo (clique para abrir)");
    if let Some(ic) = tray_icon_img {
        tray_builder = tray_builder.with_icon(ic);
    }
    let mut tray_holder = tray_builder.build().ok();

    event_loop.run(move |event, _, control_flow| {
        *control_flow = ControlFlow::Wait;

        match event {
            Event::WindowEvent {
                event: WindowEvent::CloseRequested,
                ..
            } => {
                // Keep server alive silently in tray when closing the window
                window.set_visible(false);
            }
            Event::UserEvent(UserEvent::ShowWindow) => {
                window.set_visible(true);
                window.set_focus();
            }
            Event::UserEvent(UserEvent::Tray(ev)) => {
                let should_show = matches!(
                    ev,
                    TrayIconEvent::Click {
                        button: MouseButton::Left,
                        button_state: MouseButtonState::Up,
                        ..
                    } | TrayIconEvent::DoubleClick {
                        button: MouseButton::Left,
                        ..
                    }
                );
                if should_show {
                    window.set_visible(true);
                    window.set_focus();
                }
            }
            Event::UserEvent(UserEvent::Menu(ev)) => {
                if ev.id == open_id {
                    window.set_visible(true);
                    window.set_focus();
                } else if ev.id == quit_id {
                    tray_holder.take();
                    let _ = shutdown_tx.send(true);
                    *control_flow = ControlFlow::Exit;
                }
            }
            Event::UserEvent(UserEvent::Shutdown) => {
                tray_holder.take();
                *control_flow = ControlFlow::Exit;
            }
            _ => {}
        }
    });
}

#[cfg(not(feature = "desktop-gui"))]
pub fn run_native_desktop_app(
    _ui_url: String,
    _config_dir: PathBuf,
    _shutdown_tx: tokio::sync::watch::Sender<bool>,
    _show_rx: tokio::sync::mpsc::UnboundedReceiver<()>,
) -> anyhow::Result<()> {
    anyhow::bail!("Este binário foi compilado sem suporte à interface gráfica (desktop-gui).")
}

pub fn notify_existing_instance(config_dir: &Path) -> bool {
    let lock_path = config_dir.join("active_ui.json");
    let Ok(text) = std::fs::read_to_string(&lock_path) else {
        return false;
    };
    let Ok(val) = serde_json::from_str::<serde_json::Value>(&text) else {
        return false;
    };
    let Some(port) = val.get("port").and_then(|v| v.as_u64()) else {
        return false;
    };
    let Some(token) = val.get("token").and_then(|v| v.as_str()) else {
        return false;
    };

    let addr = std::net::SocketAddr::from(([127, 0, 0, 1], port as u16));
    let Ok(mut stream) =
        std::net::TcpStream::connect_timeout(&addr, std::time::Duration::from_millis(350))
    else {
        let _ = std::fs::remove_file(&lock_path);
        return false;
    };

    use std::io::Write;
    let req = format!(
        "POST /api/ui/show-window HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nX-PasteShared-UI: {token}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
    );
    let _ = stream.write_all(req.as_bytes());
    true
}
