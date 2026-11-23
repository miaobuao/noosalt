use std::fs::{self, DirBuilder, File};
use std::io::{Read, Write};
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use zbus::blocking::{Connection, MessageIterator, fdo::DBusProxy};
use zbus::{MatchRule, message::Type};
use zeroize::Zeroizing;

const SERVICE: &str = "org.freedesktop.secrets";
const WATCHDOG: Duration = Duration::from_secs(30);

pub(super) struct Scratch(pub PathBuf);

impl Scratch {
    pub fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        loop {
            let path = std::env::temp_dir().join(format!(
                "noosalt-keyhost-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            match DirBuilder::new().mode(0o700).create(&path) {
                Ok(()) => return Self(path),
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(error) => panic!("{error}"),
            }
        }
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        if let Err(_err) = fs::remove_dir_all(&self.0) {}
    }
}

pub(super) fn isolated_command(root: &Path) -> Command {
    let executable = std::env::var_os("NOOSALT_TEST_KEYRING_DAEMON")
        .expect("set NOOSALT_TEST_KEYRING_DAEMON to a GNOME Keyring daemon executable");
    let executable = fs::canonicalize(executable).unwrap();
    let mut command = Command::new("dbus-run-session");
    command
        .arg("--")
        .arg(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "linux::tests::isolated_provider_worker",
            "--ignored",
            "--nocapture",
        ]);
    for (variable, directory) in [
        ("HOME", "home"),
        ("XDG_DATA_HOME", "data"),
        ("XDG_CONFIG_HOME", "config"),
        ("XDG_CACHE_HOME", "cache"),
        ("XDG_RUNTIME_DIR", "runtime"),
        ("XDG_DATA_DIRS", "system-data"),
    ] {
        let directory = root.join(directory);
        DirBuilder::new().mode(0o700).create(&directory).unwrap();
        command.env(variable, directory);
    }
    for variable in [
        "GNOME_KEYRING_CONTROL",
        "DBUS_STARTER_ADDRESS",
        "DBUS_STARTER_BUS_TYPE",
        "DISPLAY",
        "WAYLAND_DISPLAY",
    ] {
        command.env_remove(variable);
    }
    command
        .env("NOOSALT_TEST_KEYRING_DAEMON", executable)
        .env("NOOSALT_TEST_KEYHOST_ROOT", root)
        .env(
            "NOOSALT_TEST_ORIGINAL_BUS",
            std::env::var_os("DBUS_SESSION_BUS_ADDRESS").unwrap_or_default(),
        );
    command
}

pub(super) fn child_root() -> PathBuf {
    let root = PathBuf::from(std::env::var_os("NOOSALT_TEST_KEYHOST_ROOT").unwrap());
    assert_eq!(
        PathBuf::from(std::env::var_os("XDG_DATA_HOME").unwrap()),
        root.join("data")
    );
    assert_ne!(
        std::env::var_os("DBUS_SESSION_BUS_ADDRESS"),
        std::env::var_os("NOOSALT_TEST_ORIGINAL_BUS")
    );
    root
}

pub(super) fn password() -> Zeroizing<Vec<u8>> {
    let mut random = Zeroizing::new([0; 32]);
    File::open("/dev/urandom")
        .unwrap()
        .read_exact(&mut *random)
        .unwrap();
    Zeroizing::new(hex::encode(random.as_slice()).into_bytes())
}

// Subscribe before each lifecycle action. Readiness is a bus event, not a sleep
// or an assumption based on the daemon having printed its control directory.
struct OwnerWatch {
    changed: Receiver<bool>,
    worker: JoinHandle<()>,
}

impl OwnerWatch {
    fn new(connection: &Connection) -> Self {
        let rule = MatchRule::builder()
            .msg_type(Type::Signal)
            .sender("org.freedesktop.DBus")
            .unwrap()
            .interface("org.freedesktop.DBus")
            .unwrap()
            .member("NameOwnerChanged")
            .unwrap()
            .add_arg(SERVICE)
            .unwrap()
            .build();
        let mut signals = MessageIterator::for_match_rule(rule, connection, None).unwrap();
        let (sender, changed) = mpsc::channel();
        let worker = thread::spawn(move || {
            let message = signals.next().unwrap().unwrap();
            let (name, _, new): (String, String, String) = message.body().deserialize().unwrap();
            assert_eq!(name, SERVICE);
            if let Err(_err) = sender.send(!new.is_empty()) {}
        });
        Self { changed, worker }
    }

    fn wait(self, present: bool) {
        assert_eq!(
            self.changed
                .recv_timeout(WATCHDOG)
                .expect("provider did not change its bus ownership"),
            present
        );
        self.worker.join().unwrap();
    }
}

pub(super) struct Provider {
    child: Option<Child>,
}

impl Provider {
    pub fn start(connection: &Connection, root: &Path, password: &[u8], sequence: u8) -> Self {
        assert!(!has_provider(connection));
        let changed = OwnerWatch::new(connection);
        let child = Command::new(std::env::var_os("NOOSALT_TEST_KEYRING_DAEMON").unwrap())
            .args([
                "--foreground",
                "--unlock",
                "--components=secrets",
                "--control-directory",
            ])
            .arg(root.join("runtime").join(format!("control-{sequence}")))
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .spawn()
            .unwrap();
        let mut provider = Self { child: Some(child) };
        provider
            .child
            .as_mut()
            .unwrap()
            .stdin
            .take()
            .unwrap()
            .write_all(password)
            .unwrap();
        changed.wait(true);
        provider
    }

    pub fn stop(mut self, connection: &Connection) {
        let changed = OwnerWatch::new(connection);
        let mut child = self.child.take().unwrap();
        child.kill().unwrap();
        child.wait().unwrap();
        changed.wait(false);
    }
}

impl Drop for Provider {
    fn drop(&mut self) {
        if let Some(child) = &mut self.child {
            if let Err(_err) = child.kill() {}
            if let Err(_err) = child.wait() {}
        }
    }
}

pub(super) fn has_provider(connection: &Connection) -> bool {
    DBusProxy::new(connection)
        .unwrap()
        .name_has_owner(SERVICE.try_into().unwrap())
        .unwrap()
}

pub(super) fn assert_no_secrets(root: &Path, secrets: &[&[u8]]) {
    let mut pending = vec![root.to_owned()];
    while let Some(path) = pending.pop() {
        for entry in fs::read_dir(path).unwrap() {
            let path = entry.unwrap().path();
            let metadata = fs::symlink_metadata(&path).unwrap();
            if metadata.is_dir() {
                pending.push(path);
            } else if metadata.is_file() {
                let bytes = fs::read(path).unwrap();
                for secret in secrets {
                    assert!(!bytes.windows(secret.len()).any(|window| window == *secret));
                }
            }
        }
    }
}
