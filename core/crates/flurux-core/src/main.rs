mod components;
mod cpu;
mod protocol;
mod session;
mod transport;

fn main() -> std::process::ExitCode {
    if std::env::args_os().nth(1).as_deref() == Some(std::ffi::OsStr::new("--cpu-status")) {
        return if std::env::args_os().len() == 2 && cpu::emit().is_ok() {
            std::process::ExitCode::SUCCESS
        } else {
            std::process::ExitCode::FAILURE
        };
    }
    if std::env::args_os().nth(1).as_deref() == Some(std::ffi::OsStr::new("--build-id")) {
        println!("{}", option_env!("FLURUX_BUILD_ID").unwrap_or("unknown"));
        return std::process::ExitCode::SUCCESS;
    }
    if std::env::args_os().nth(1).as_deref() == Some(std::ffi::OsStr::new("--component-status")) {
        return if std::env::args_os().len() == 2 && components::emit().is_ok() {
            std::process::ExitCode::SUCCESS
        } else {
            std::process::ExitCode::FAILURE
        };
    }
    if std::env::args().nth(1).as_deref() == Some("--fixture") {
        return session::fixture();
    }
    match transport::run() {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(_) => std::process::ExitCode::FAILURE,
    }
}
