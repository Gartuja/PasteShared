use anyhow::{bail, Context, Result};
#[cfg(target_os = "linux")]
use std::fs;
use std::path::Path;
use std::process::Command;

pub fn install_autostart(config_dir: &Path) -> Result<()> {
    let exe_path =
        std::env::current_exe().context("Não foi possível localizar o executável atual")?;

    #[cfg(target_os = "linux")]
    {
        let home = dirs::home_dir().context("Diretório HOME não encontrado")?;
        let unit_dir = home.join(".config/systemd/user");
        fs::create_dir_all(&unit_dir)?;
        let unit_path = unit_dir.join("pasteshared.service");

        let unit = format!(
            "[Unit]\n\
             Description=PasteShared Secure Remote File Server\n\
             After=network-online.target tailscaled.service\n\
             Wants=network-online.target\n\n\
             [Service]\n\
             Type=simple\n\
             ExecStart=\"{}\" --config-dir \"{}\" start\n\
             Restart=on-failure\n\
             RestartSec=5\n\n\
             [Install]\n\
             WantedBy=default.target\n",
            exe_path.display(),
            config_dir.display()
        );
        fs::write(&unit_path, unit)?;
        println!("Unit systemd criado em: {}", unit_path.display());

        let reload = Command::new("systemctl")
            .args(["--user", "daemon-reload"])
            .status();
        let enable = Command::new("systemctl")
            .args(["--user", "enable", "--now", "pasteshared.service"])
            .status();

        match (reload, enable) {
            (Ok(r), Ok(e)) if r.success() && e.success() => {
                println!("Serviço systemd habilitado e iniciado com sucesso!");
            }
            _ => {
                println!("Arquivo criado. Execute: systemctl --user daemon-reload && systemctl --user enable --now pasteshared.service");
            }
        }
        return Ok(());
    }

    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        let task_cmd = format!(
            "\"{}\" --config-dir \"{}\" start",
            exe_path.display(),
            config_dir.display()
        );
        let status = Command::new("schtasks")
            .args([
                "/Create",
                "/TN",
                "PasteSharedServer",
                "/TR",
                &task_cmd,
                "/SC",
                "ONLOGON",
                "/RL",
                "LIMITED",
                "/F",
            ])
            .creation_flags(CREATE_NO_WINDOW)
            .status()
            .context("Falha ao executar schtasks")?;

        if !status.success() {
            bail!("schtasks retornou erro ao registrar a tarefa agendada.");
        }

        println!("Tarefa agendada 'PasteSharedServer' instalada (início silencioso no logon).");
        return Ok(());
    }

    #[cfg(not(any(target_os = "linux", target_os = "windows")))]
    {
        let _ = config_dir;
        let _ = exe_path;
        bail!("Instalação automática suportada apenas no Windows e Linux.");
    }
}

pub fn uninstall_autostart(_config_dir: &Path) -> Result<()> {
    #[cfg(target_os = "linux")]
    {
        let _ = Command::new("systemctl")
            .args(["--user", "disable", "--now", "pasteshared.service"])
            .status();
        if let Some(home) = dirs::home_dir() {
            let unit_path = home.join(".config/systemd/user/pasteshared.service");
            if unit_path.exists() {
                fs::remove_file(&unit_path)?;
            }
        }
        let _ = Command::new("systemctl")
            .args(["--user", "daemon-reload"])
            .status();
        return Ok(());
    }

    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        let _ = Command::new("schtasks")
            .args(["/Delete", "/TN", "PasteSharedServer", "/F"])
            .creation_flags(0x0800_0000)
            .status();
        return Ok(());
    }

    #[cfg(not(any(target_os = "linux", target_os = "windows")))]
    {
        bail!("Sistema operacional não suportado.");
    }
}
