//! Diskless QEMU host. The serial port carries command IDs and the kernel log.
//! A virtio-9p share carries scripts and results even when the NIC is down.

use std::{
    fs,
    io::Write as _,
    os::unix::process::ExitStatusExt as _,
    path::{Path, PathBuf},
    process::{Child, Command, ExitStatus, Output, Stdio},
    sync::{
        Mutex,
        atomic::{AtomicU64, Ordering},
    },
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use anyhow::{Context as _, bail, ensure};
use serde::Deserialize;

use crate::case::shell_path;

/// The guest's NIC model, emulated by QEMU.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Nic {
    /// virtio-net with one queue pair per TAP queue.
    #[default]
    Virtio,
    /// Intel 82576, driven by igb: native XDP, adjustable channels.
    Igb,
    /// Intel 82574L, driven by e1000e: no native XDP, no channel settings.
    E1000e,
}

pub struct Guest {
    control: PathBuf,
    command_timeout: Duration,
    qemu: Mutex<Child>,
    next: AtomicU64,
}

impl Guest {
    /// Run QEMU in the gateway's network namespace. Its only NIC is the
    /// gateway's eth0 TAP, with no QEMU network setup or teardown scripts.
    pub fn boot(
        dir: &Path,
        namespace: &str,
        nic: Nic,
        queues: u8,
        probe_timeout: Duration,
    ) -> anyhow::Result<Self> {
        let control = dir.join("control");
        fs::create_dir(&control)?;
        fs::write(
            control.join("guest-path"),
            dir.as_os_str().as_encoded_bytes(),
        )?;
        fs::write(
            control.join("time"),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)?
                .as_secs()
                .to_string(),
        )?;
        let (binary, machine, console) = match std::env::consts::ARCH {
            "aarch64" => ("qemu-system-aarch64", "virt", "ttyAMA0"),
            "x86_64" => ("qemu-system-x86_64", "q35", "ttyS0"),
            arch => bail!("unsupported guest architecture {arch}"),
        };
        let share = dir
            .to_str()
            .context("guest directory is not UTF-8")?
            .replace(',', ",,");
        let child = Command::new("ip")
            .args(["netns", "exec", namespace, binary])
            .args(["-machine", machine, "-cpu", "max", "-m", "768"])
            .args(["-accel", "kvm", "-accel", "tcg"])
            .args([
                "-nodefaults",
                "-no-reboot",
                "-display",
                "none",
                "-monitor",
                "none",
            ])
            .args(["-kernel", "/opt/vm/kernel", "-initrd", "/opt/vm/initramfs"])
            .args([
                "-append",
                &format!("console={console} panic=-1"),
                "-serial",
                "stdio",
            ])
            .args([
                "-netdev",
                &format!("tap,id=link,ifname=eth0,queues={queues},script=no,downscript=no"),
            ])
            .args([
                "-device",
                match nic {
                    Nic::Virtio => "virtio-net-pci,netdev=link,mq=on,romfile=",
                    Nic::Igb => "igb,netdev=link,romfile=",
                    Nic::E1000e => "e1000e,netdev=link,romfile=",
                },
            ])
            .args([
                "-fsdev",
                &format!("local,id=run,path={share},security_model=none"),
            ])
            .args(["-device", "virtio-9p-pci,fsdev=run,mount_tag=lab"])
            .stdin(Stdio::piped())
            .stdout(fs::File::create(dir.join("console.log"))?)
            .stderr(fs::File::create(dir.join("qemu.log"))?)
            .spawn()
            .context("start QEMU")?;
        let guest = Self {
            control,
            // Allow time for curl to report its own timeout and for the guest
            // to publish the result. Keep the full budget for setup scripts.
            command_timeout: probe_timeout
                .saturating_add(Duration::from_secs(10))
                .max(Duration::from_secs(120)),
            qemu: Mutex::new(child),
            next: AtomicU64::new(0),
        };
        guest.wait_for(&guest.control.join("ready"), Duration::from_secs(180))?;
        // The init script lists the links it booted with.
        let links = fs::read_to_string(guest.control.join("interfaces.txt"))?;
        let names: Vec<&str> = links
            .lines()
            .filter_map(|line| line.split_whitespace().next())
            .collect();
        ensure!(names == ["lo", "eth0"], "guest booted with links {names:?}");
        Ok(guest)
    }

    /// Run sukima as a foreground command so the guest reaps it and records
    /// its exit status in sukima.done. Each guest starts sukima only once.
    pub fn start_sukima(&self, config: &Path, log: &Path, filter: &str) -> anyhow::Result<()> {
        fs::File::create(log)?;
        self.submit(
            "sukima",
            &format!(
                "echo $$ >sukima.pid\nRUST_LOG={filter} exec /bin/sukima {} >{} 2>&1",
                shell_path(config),
                shell_path(log)
            ),
        )
    }

    /// The PID is written before exec, so it is available once sukima listens.
    pub fn sukima_pid(&self) -> anyhow::Result<u32> {
        fs::read_to_string(self.control.join("sukima.pid"))?
            .trim()
            .parse()
            .context("read guest sukima PID")
    }

    pub fn check_sukima(&self) -> anyhow::Result<()> {
        self.check_qemu()?;
        if let Some(code) = self.sukima_exit()? {
            bail!("guest sukima exited with status {code}");
        }
        Ok(())
    }

    /// Returns sukima's exit status once the guest has recorded it.
    pub fn sukima_exit(&self) -> anyhow::Result<Option<i32>> {
        let done = self.control.join("sukima.done");
        if !done.try_exists()? {
            return Ok(None);
        }
        let code = fs::read_to_string(done)?;
        Ok(Some(
            code.trim().parse().context("read guest sukima status")?,
        ))
    }

    /// Direct and proxied requests can run at the same time. Serialize only
    /// the notification, then wait for each command's own completion file.
    pub fn sh(&self, script: &str) -> anyhow::Result<Output> {
        let id = self.next.fetch_add(1, Ordering::Relaxed).to_string();
        self.submit(&id, script)?;
        let path = self.control.join(id);
        let done = path.with_extension("done");
        self.wait_for(&done, self.command_timeout)?;
        let code: i32 = fs::read_to_string(done)?.trim().parse()?;
        Ok(Output {
            status: ExitStatus::from_raw(code << 8),
            stdout: fs::read(path.with_extension("out"))?,
            stderr: fs::read(path.with_extension("err"))?,
        })
    }

    fn submit(&self, id: &str, script: &str) -> anyhow::Result<()> {
        fs::write(self.control.join(format!("{id}.sh")), script)?;
        let mut child = self.qemu.lock().unwrap();
        writeln!(
            child.stdin.as_mut().context("guest serial port closed")?,
            "{id}"
        )?;
        Ok(())
    }

    fn check_qemu(&self) -> anyhow::Result<()> {
        if let Some(status) = self.qemu.lock().unwrap().try_wait()? {
            bail!("QEMU exited with {status}, see qemu.log and console.log");
        }
        Ok(())
    }

    fn wait_for(&self, path: &Path, timeout: Duration) -> anyhow::Result<()> {
        let start = Instant::now();
        while !path.try_exists()? {
            self.check_qemu()?;
            ensure!(
                start.elapsed() < timeout,
                "guest timed out waiting for {}",
                path.display()
            );
            thread::sleep(Duration::from_millis(50));
        }
        Ok(())
    }
}

impl Drop for Guest {
    fn drop(&mut self) {
        let child = self.qemu.get_mut().unwrap_or_else(|e| e.into_inner());
        let _ = child.kill();
        let _ = child.wait();
    }
}
