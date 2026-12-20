use crate::{
    protocol::{Message, Request, V1, frame_size},
    session::Session,
};
use std::{
    fs::{File, OpenOptions},
    io::{self, Read},
    os::windows::{
        fs::OpenOptionsExt,
        io::{AsRawHandle, RawHandle},
    },
    ptr::null_mut,
    thread,
    time::{Duration, Instant},
};

#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetNamedPipeServerProcessId(pipe: RawHandle, pid: *mut u32) -> i32;
    fn PeekNamedPipe(
        pipe: RawHandle,
        data: *mut std::ffi::c_void,
        len: u32,
        read: *mut u32,
        available: *mut u32,
        left: *mut u32,
    ) -> i32;
}

pub fn available_read<T: AsRawHandle + Read>(pipe: &mut T, buf: &mut [u8]) -> io::Result<usize> {
    let mut n = 0;
    // SAFETY: handle borrowed from the sole reader, output remains valid for the call.
    if unsafe {
        PeekNamedPipe(
            pipe.as_raw_handle(),
            null_mut(),
            0,
            null_mut(),
            &mut n,
            null_mut(),
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    let size = buf.len().min(n as usize);
    if size == 0 {
        return Ok(0);
    }
    pipe.read(&mut buf[..size])
}

fn connect(name: &str, owner: u32) -> io::Result<File> {
    let deadline = Instant::now() + Duration::from_secs(4);
    loop {
        match OpenOptions::new()
            .read(true)
            .write(true)
            .security_qos_flags(0x10000)
            .open(name)
        {
            Ok(pipe) => {
                let mut pid = 0;
                // SAFETY: the client pipe is open and pid is a writable DWORD.
                if unsafe { GetNamedPipeServerProcessId(pipe.as_raw_handle(), &mut pid) } == 0
                    || pid != owner
                {
                    return Err(io::ErrorKind::PermissionDenied.into());
                }
                return Ok(pipe);
            }
            Err(e) if matches!(e.raw_os_error(), Some(2 | 231)) && Instant::now() < deadline => {
                thread::sleep(Duration::from_millis(50))
            }
            Err(e) => return Err(e),
        }
    }
}
fn serve(mut pipe: File, s: &mut Session) -> io::Result<()> {
    let mut ready = false;
    let mut frame = vec![0; 4];
    let mut pos = 0;
    let mut deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if s.tick()? && ready {
            Message::new(&s.state, None, None).send(&mut pipe)?;
        }
        let n = available_read(&mut pipe, &mut frame[pos..])?;
        if ready && pos == 0 && n > 0 {
            deadline = Instant::now() + Duration::from_secs(5);
        }
        pos += n;
        if (!ready || pos > 0) && Instant::now() >= deadline {
            return Err(io::ErrorKind::TimedOut.into());
        }
        if n == 0 {
            thread::sleep(Duration::from_millis(30));
            continue;
        }
        if pos < frame.len() {
            continue;
        }
        if frame.len() == 4 {
            let len = frame_size(frame[..4].try_into().unwrap())?;
            frame.resize(len + 4, 0);
            continue;
        }
        let r: Request = serde_json::from_slice(&frame[4..])?;
        if !r.valid() {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let before = s.state.state_revision;
        let reason = if r.protocol != V1 {
            Some("version")
        } else if r.method == "System.Hello" {
            ready = true;
            None
        } else if !ready {
            Some("handshake_required")
        } else {
            s.apply(&r)
        };
        Message::new(&s.state, Some(&r.request_id), reason).send(&mut pipe)?;
        if !ready || r.protocol != V1 {
            return Err(io::ErrorKind::InvalidData.into());
        }
        if r.method == "Core.Shutdown" {
            return Ok(());
        }
        if s.state.state_revision != before {
            Message::new(&s.state, None, None).send(&mut pipe)?;
        }
        frame.truncate(4);
        pos = 0;
    }
}

pub fn run() -> io::Result<()> {
    let args: Vec<_> = std::env::args().collect();
    if args.len() != 3 || args[1].len() != 32 || !args[1].bytes().all(|c| c.is_ascii_hexdigit()) {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let pid = args[2]
        .parse::<u32>()
        .map_err(|_| io::ErrorKind::InvalidInput)?;
    let name = format!(r"\\.\pipe\FLURUX.M1.{}", args[1]);
    let mut session = Session::default();
    loop {
        let stream = connect(&name, pid)?;
        match serve(stream, &mut session) {
            Err(e)
                if matches!(e.raw_os_error(), Some(109 | 232 | 233))
                    || matches!(
                        e.kind(),
                        io::ErrorKind::BrokenPipe | io::ErrorKind::UnexpectedEof
                    ) =>
            {
                continue;
            }
            result => return result,
        }
    }
}
