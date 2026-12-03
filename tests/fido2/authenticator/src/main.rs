//! Test-only CTAP process. No system devices, daemons, or user credentials.
use std::io::{Read, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;

use ciborium::value::Value;
use pqkey_ctap::ctap::presence::AutoApprove;
use pqkey_ctap::ctap::{CtapApp, InterruptFlag};
use pqkey_ctap::store::FileStore;

static INTERRUPT: InterruptFlag = InterruptFlag::new();
const MAX_MESSAGE: usize = 7609;

// Failure injection changes the authenticator's protocol response, never the
// Cryptseal implementation. All successful cryptography comes from pqkey.
fn fault(response: &mut Vec<u8>, request: &[u8], mode: u8) {
    if request.is_empty() || response.first() != Some(&0) {
        return;
    }
    if request[0] == 2 && mode == 1 {
        *response = vec![0x27];
        return;
    }
    if request[0] == 2 && mode == 2 {
        *response = vec![0x2f];
        return;
    }
    let Ok(Value::Map(mut map)) = ciborium::de::from_reader(&response[1..]) else {
        return;
    };
    for (key, value) in &mut map {
        let Value::Integer(key) = key else {
            continue;
        };
        let key = i128::from(*key);
        if request[0] == 4 && key == 2 && (mode == 3 || mode == 4) {
            if let Value::Array(extensions) = value {
                let missing = if mode == 3 {
                    "hmac-secret"
                } else {
                    "credProtect"
                };
                extensions.retain(|v| !matches!(v, Value::Text(s) if s == missing));
            }
        }
        if request[0] == 4 && key == 6 && mode == 7 {
            *value = Value::Array(vec![Value::Integer(1.into())]);
        }
        if request[0] == 2 && key == 2 && mode == 5 {
            if let Value::Bytes(authdata) = value {
                authdata[32] &= !0x04;
            }
        }
        if request[0] == 2 && key == 3 && mode == 6 {
            if let Value::Bytes(signature) = value {
                if let Some(last) = signature.last_mut() {
                    *last ^= 1;
                }
            }
        }
    }
    response.clear();
    response.push(0);
    ciborium::ser::into_writer(&Value::Map(map), response).expect("encode injected response");
}

fn serve(
    stream: &mut UnixStream,
    app: &mut CtapApp<'static>,
    mode: &mut u8,
) -> std::io::Result<()> {
    loop {
        let mut header = [0; 5];
        match stream.read_exact(&mut header) {
            Err(error) if error.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(()),
            result => result?,
        }
        let size = u32::from_be_bytes(header[1..].try_into().unwrap()) as usize;
        if size > MAX_MESSAGE {
            return Err(std::io::Error::other("oversized test message"));
        }
        let mut request = vec![0; size];
        stream.read_exact(&mut request)?;
        let response = match header[0] {
            0x06 if size == 8 => {
                let mut init = request;
                init.extend_from_slice(&[0, 0, 0, 1, 2, 0, 0, 1, 0x04]);
                init
            }
            0x10 => {
                let mut result = app.call(&request);
                fault(&mut result, &request, *mode);
                result
            }
            0xf0 if size == 1 => {
                *mode = request[0];
                vec![]
            }
            _ => return Err(std::io::Error::other("unsupported test transport command")),
        };
        if response.len() > MAX_MESSAGE {
            return Err(std::io::Error::other("oversized CTAP response"));
        }
        stream.write_all(&(response.len() as u32).to_be_bytes())?;
        stream.write_all(&response)?;
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    eprintln!("CRYPTSEAL_TEST_FIXTURE_DO_NOT_DISTRIBUTE");
    let args: Vec<_> = std::env::args_os().collect();
    if args.len() != 3 {
        return Err("Usage: cryptseal-virtual-ctap-test SOCKET STATE_DIRECTORY".into());
    }
    let socket = Path::new(&args[1]);
    // Refuse to overwrite any existing socket or other caller-owned path.
    let listener = UnixListener::bind(socket)?;
    let store = FileStore::open(Path::new(&args[2]))?;
    let mut app = CtapApp::with_file_store(store, AutoApprove, &INTERRUPT, [0x43; 16]);
    let mut mode = 0;
    for connection in listener.incoming() {
        match connection {
            Ok(mut stream) => {
                if let Err(error) = serve(&mut stream, &mut app, &mut mode) {
                    eprintln!("Test transport: {error}");
                }
            }
            Err(error) => return Err(error.into()),
        }
    }
    Ok(())
}
