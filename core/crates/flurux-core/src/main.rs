mod protocol;
mod session;
mod transport;

fn main() -> std::process::ExitCode {
    if std::env::args().nth(1).as_deref() == Some("--fixture") {
        return session::fixture();
    }
    match transport::run() {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(_) => std::process::ExitCode::FAILURE,
    }
}
