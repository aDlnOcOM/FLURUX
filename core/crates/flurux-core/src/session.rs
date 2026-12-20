use crate::protocol::{Request, Scenario, State, Status};
use std::{
    collections::HashMap,
    io::{self, Write},
    os::windows::process::CommandExt,
    process::{Child, Command, ExitCode, Stdio},
    thread,
    time::{Duration, Instant},
};

const CREATE_NO_WINDOW: u32 = 0x08000000;

// This fixture never accepts a command, a path or a network destination.
pub fn fixture() -> ExitCode {
    for step in 1u8..=4 {
        thread::sleep(Duration::from_millis(750));
        if io::stdout()
            .write_all(&[step])
            .and_then(|_| io::stdout().flush())
            .is_err()
        {
            return ExitCode::FAILURE;
        }
        if step == 3 && std::env::args().nth(2).as_deref() == Some("failure") {
            return ExitCode::from(42);
        }
    }
    ExitCode::SUCCESS
}

struct Worker {
    child: Child,
    started: Instant,
}
impl Drop for Worker {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}
#[derive(Default)]
pub struct Session {
    pub state: State,
    worker: Option<Worker>,
    // Never evict a live session's mutation IDs. Reject new starts at the cap.
    starts: HashMap<String, Scenario>,
}
impl Session {
    pub fn stop(&mut self) {
        if self.worker.take().is_some() {
            self.state.status = Status::Cancelled;
            self.state.state_revision += 1;
        }
    }
    pub fn apply(&mut self, r: &Request) -> Option<&'static str> {
        if let Some(scenario) = r.params.scenario {
            if let Some(old) = self.starts.get(&r.request_id) {
                return (*old != scenario).then_some("id_conflict");
            }
            if self.worker.is_some() {
                return Some("busy");
            }
            if self.starts.len() >= 4096 {
                return Some("session_limit");
            }
            self.starts.insert(r.request_id.clone(), scenario);
            self.state = State {
                state_revision: self.state.state_revision + 1,
                operation_id: Some(r.request_id.clone()),
                status: Status::Running,
                ..State::default()
            };
            let spawned = std::env::current_exe().and_then(|exe| {
                Command::new(exe)
                    .arg("--fixture")
                    .arg(match scenario {
                        Scenario::Success => "success",
                        Scenario::Failure => "failure",
                    })
                    .stdin(Stdio::null())
                    .stdout(Stdio::piped())
                    .stderr(Stdio::null())
                    .creation_flags(CREATE_NO_WINDOW)
                    .spawn()
            });
            match spawned {
                Ok(child) => {
                    self.worker = Some(Worker {
                        child,
                        started: Instant::now(),
                    })
                }
                Err(e) => {
                    self.state.status = Status::Failed;
                    self.state.exit_code = e.raw_os_error();
                    return Some("spawn_failed");
                }
            }
        } else if r.method == "Operations.Cancel" {
            if self.state.operation_id != r.params.operation_id {
                return Some("stale_operation");
            }
            self.stop();
        } else if r.method == "Core.Shutdown" {
            self.stop();
        }
        None
    }
    pub fn tick(&mut self) -> io::Result<bool> {
        let Some(w) = self.worker.as_mut() else {
            return Ok(false);
        };
        let status = w.child.try_wait()?;
        let mut changed = false;
        if let Some(out) = w.child.stdout.as_mut() {
            let mut buf = [0u8; 4];
            let n = crate::transport::available_read(out, &mut buf).unwrap_or(0);
            for value in &buf[..n] {
                if *value == self.state.step + 1 && *value <= 4 {
                    self.state.step = *value;
                    changed = true;
                }
            }
        }
        if let Some(exit) = status {
            self.state.exit_code = exit.code();
            self.state.status = if exit.success() && self.state.step == 4 {
                Status::Succeeded
            } else {
                Status::Failed
            };
            self.worker = None;
            changed = true;
        } else if w.started.elapsed() > Duration::from_secs(12) {
            self.worker = None;
            self.state.status = Status::Timeout;
            changed = true;
        }
        if changed {
            self.state.state_revision += 1;
        }
        Ok(changed)
    }
}
