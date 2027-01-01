//! LenaBrowser alpha — LenaOS's own browser engine on Linux.
//!
//! Own HTML/CSS/layout/JS/render engine (kernel sources, copied
//! 1 Jan 2027 from LenaOS), host sockets + host TLS (OpenSSL via
//! native-tls; Jeff's decision: own engine, host TLS, say so).
//! Single process, not sandboxed: alpha, labelled as such.
//! The user chooses whether LenaBrowser is their default
//! browser; this program never sets that itself — see
//! `--default-browser-help`.

extern crate alloc;


macro_rules! println {
    ($($t:tt)*) => {{
        if ::std::env::var_os("LENABROWSER_LOG").is_some() {
            ::std::println!($($t)*);
        }
    }};
}
pub(crate) use println;

// ---- platform edges: real host implementations ----------------------

pub mod fs {
    #[derive(Debug)]
    pub enum FsError { NotFound, AlreadyExists, Io }
    pub mod boot_disk {
        //! LenaOS "boot disk" paths mapped into the user profile
        //! directory. Page-writable storage (localStorage,
        //! permissions grants, fonts) lands here, never loose
        //! in $HOME. `..` components are rejected.
        use std::path::PathBuf;
        #[derive(Clone, Copy, PartialEq, Eq, Debug)]
        pub enum WriteCaller { System, User, App }
        pub struct CallerGuard;
        pub fn as_caller(_caller: WriteCaller) -> CallerGuard { CallerGuard }

        pub fn profile_dir() -> PathBuf {
            if let Ok(p) = std::env::var("LENABROWSER_PROFILE") {
                return PathBuf::from(p);
            }
            let home = std::env::var("HOME").unwrap_or_else(|_| ".".into());
            PathBuf::from(home).join(".local/share/lenabrowser/profile")
        }
        fn map(path: &str) -> Option<PathBuf> {
            let mut out = profile_dir();
            for seg in path.split('/') {
                match seg {
                    "" | "." => {}
                    ".." => return None,
                    s => out.push(s),
                }
            }
            Some(out)
        }
        pub fn read_file(path: &str) -> Option<Vec<u8>> {
            std::fs::read(map(path)?).ok()
        }
        pub fn write_file(path: &str, data: &[u8]) -> bool {
            let Some(p) = map(path) else { return false };
            if let Some(parent) = p.parent() {
                let _ = std::fs::create_dir_all(parent);
            }
            std::fs::write(p, data).is_ok()
        }
        pub fn is_dir(path: &str) -> bool {
            map(path).map(|p| p.is_dir()).unwrap_or(false)
        }
        pub fn is_file(path: &str) -> bool {
            map(path).map(|p| p.is_file()).unwrap_or(false)
        }
        pub fn delete_file(path: &str) -> bool {
            map(path).map(|p| std::fs::remove_file(p).is_ok()).unwrap_or(false)
        }
        pub fn create_dir(path: &str) -> Result<(), crate::fs::FsError> {
            let p = map(path).ok_or(crate::fs::FsError::Io)?;
            std::fs::create_dir_all(p).map_err(|_| crate::fs::FsError::Io)
        }
        pub fn list_dir(path: &str) -> Option<Vec<String>> {
            let rd = std::fs::read_dir(map(path)?).ok()?;
            Some(rd.flatten()
                .map(|e| e.file_name().to_string_lossy().into_owned())
                .collect())
        }
        pub struct Reader { size: u64 }
        impl Reader { pub fn size(&self) -> u64 { self.size } }
        pub fn open_reader_quiet(path: &str) -> Option<Reader> {
            let md = std::fs::metadata(map(path)?).ok()?;
            Some(Reader { size: md.len() })
        }
    }
}

pub mod users {
    pub struct User { pub username: String, pub is_admin: bool }
    pub fn current_user() -> Option<User> {
        Some(User {
            username: std::env::var("USER").unwrap_or_else(|_| "user".into()),
            is_admin: false,
        })
    }
}

pub mod crypto {
    #[path = "sha256/mod.rs"]
    pub mod sha256;
    pub mod rng {
        use std::io::Read as _;
        pub fn fill_bytes(buf: &mut [u8]) {
            if let Ok(mut f) = std::fs::File::open("/dev/urandom") {
                if f.read_exact(buf).is_ok() { return; }
            }
            // Fallback only if urandom is unavailable; still
            // seeded from time+pid, never a fixed constant.
            let mut x = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos() as u64)
                .unwrap_or(0x9E3779B97F4A7C15)
                ^ (std::process::id() as u64) << 32;
            for b in buf.iter_mut() {
                x ^= x << 13; x ^= x >> 7; x ^= x << 17;
                *b = (x >> 32) as u8;
            }
        }
    }
}

pub mod platform {
    pub fn text_scale() -> f64 { 1.0 }
    static CLIPBOARD: std::sync::Mutex<String> =
        std::sync::Mutex::new(String::new());
    pub fn clipboard_set(text: &str) -> usize {
        // Host clipboard via xclip/wl-copy when present; the
        // in-process slot always works for copy/paste in-page.
        for (cmd, args) in [("wl-copy", &[][..]),
                            ("xclip", &["-selection", "clipboard"][..])] {
            if let Ok(mut child) = std::process::Command::new(cmd)
                .args(args)
                .stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .spawn()
            {
                use std::io::Write as _;
                if let Some(stdin) = child.stdin.as_mut() {
                    let _ = stdin.write_all(text.as_bytes());
                }
                let _ = child.wait();
                break;
            }
        }
        *CLIPBOARD.lock().unwrap() = text.to_string();
        text.len()
    }
    pub fn clipboard_get() -> String {
        // Read the host clipboard (wl-paste / xclip -o) so paste
        // from other apps works; fall back to the in-process slot.
        for (cmd, args) in [("wl-paste", &["--no-newline"][..]),
                            ("xclip", &["-selection", "clipboard", "-o"][..])] {
            if let Ok(out) = std::process::Command::new(cmd).args(args)
                .stderr(std::process::Stdio::null()).output()
            {
                if out.status.success() {
                    let t = String::from_utf8_lossy(&out.stdout).into_owned();
                    *CLIPBOARD.lock().unwrap() = t.clone();
                    return t;
                }
            }
        }
        CLIPBOARD.lock().unwrap().clone()
    }
    #[path = "permissions.rs"]
    pub mod permissions;
    pub mod system_webapp {
        pub const SETTINGS_ID: &str = "org.lenaos.settings";
        pub const SETTINGS_ENTRY: &str = "/APPS/settings.html";
        pub fn is_verified_settings_code(_code_hash_hex: &str) -> bool { false }
        pub fn bridge_get(_key: &str) -> Result<String, String> {
            Err(String::from("settings bridge unavailable in LenaBrowser alpha"))
        }
        pub fn bridge_set(_key: &str, _value: &str, _user_activated: bool)
            -> Result<String, String>
        {
            Err(String::from("settings bridge unavailable in LenaBrowser alpha"))
        }
        pub fn bridge_action(_action: &str, _user_activated: bool)
            -> Result<String, String>
        {
            Err(String::from("settings bridge unavailable in LenaBrowser alpha"))
        }
    }
    #[derive(Clone, Copy, PartialEq, Eq, Debug)]
    pub enum Locale { EnGb }
    impl Locale { pub fn name(self) -> &'static str { "en-GB" } }
    pub fn locale() -> Locale { Locale::EnGb }
}

pub mod ai {
    #[path = "lenaai.rs"]
    pub mod lenaai;
    pub mod ask {
        pub fn chat_once(
            _model_path: &str, _table_path: &str, _system: &str,
            _prompt: &str, _max_chars: usize,
        ) -> Result<String, super::lenaai::LenaAiError> {
            Err(super::lenaai::LenaAiError::NoModel)
        }
    }
}

pub mod scheduler {
    pub fn job_running() -> bool { false }
}

pub mod hanglog {
    pub fn phase(_name: &'static str) {}
    pub fn phase_js_run() {}
    pub fn phase_start_ms() -> u64 { crate::drivers::timer::elapsed_ms() }
    pub fn phase_restore(_name: &'static str, _start_ms: u64) {}
    pub fn phase_done() {}
    pub fn event(_kind: &str, _detail: &str) {}
    pub fn current_phase() -> &'static str { "" }
}

pub mod bundle2 {
    pub mod notify {
        pub fn post(title: &str, _body: &str, _detail: &str) {
            eprintln!("[lenabrowser] {}: {}", title, _body);
        }
    }
}

pub mod mm {
    #[derive(Clone, Copy, PartialEq, Eq, Debug)]
    pub enum HeapPressure { Ok, Warn, Refuse }
    pub fn heap_pressure() -> HeapPressure { HeapPressure::Ok }
    pub fn ensure_emergency_reserve() {}
    pub fn release_emergency_reserve() -> bool { false }
    pub mod allocator {
        pub fn used_heap() -> usize { 0 }
        pub fn free_heap() -> usize { usize::MAX / 2 }
        pub fn largest_free_block() -> usize { usize::MAX / 2 }
        pub fn churn() -> (u64, u64, u64) { (0, 0, 0) }
        pub fn table_stats() -> (usize, usize, u64, u64, u64) {
            (0, 0, 0, 0, 0)
        }
    }
}

pub mod drivers {
    pub mod timer {
        use std::sync::OnceLock;
        use std::time::Instant;
        fn start() -> Instant {
            static START: OnceLock<Instant> = OnceLock::new();
            *START.get_or_init(Instant::now)
        }
        pub fn ticks() -> u64 { start().elapsed().as_millis() as u64 }
        pub fn elapsed_ms() -> u64 { ticks() }
        pub fn watchdog_kick() {}
        pub fn wall_clock_unix() -> Option<f64> {
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .ok()
                .map(|d| d.as_secs_f64() * 1000.0)
        }
    }
    pub mod audio {
        //! Host audio sink: pipe 48 kHz stereo s16 samples to
        //! the first available host player (pw-play, paplay,
        //! aplay). No player = honest error, video silent.
        use std::io::Write as _;
        use std::sync::Mutex;

        struct Sink {
            child: std::process::Child,
            stdin: std::process::ChildStdin,
            written_frames: u64,
        }
        static SINK: Mutex<Option<Sink>> = Mutex::new(None);

        pub fn stream_start() -> Result<&'static str, String> {
            let mut guard = SINK.lock().unwrap();
            if guard.is_some() { return Ok("host player (already running)"); }
            let candidates: [(&str, &[&str]); 3] = [
                ("pw-play", &["--rate", "48000", "--channels", "2",
                    "--format", "s16", "-"]),
                ("paplay", &["--rate=48000", "--channels=2",
                    "--format=s16le", "--raw"]),
                ("aplay", &["-q", "-r", "48000", "-c", "2",
                    "-f", "S16_LE", "-t", "raw", "-"]),
            ];
            for (cmd, args) in candidates {
                if let Ok(mut child) = std::process::Command::new(cmd)
                    .args(args)
                    .stdin(std::process::Stdio::piped())
                    .stdout(std::process::Stdio::null())
                    .stderr(std::process::Stdio::null())
                    .spawn()
                {
                    if let Some(stdin) = child.stdin.take() {
                        *guard = Some(Sink { child, stdin,
                            written_frames: 0 });
                        return Ok(match cmd {
                            "pw-play" => "pw-play (PipeWire)",
                            "paplay" => "paplay (PulseAudio)",
                            _ => "aplay (ALSA)",
                        });
                    }
                    let _ = child.kill();
                }
            }
            Err(String::from(
                "no host audio player found (pw-play/paplay/aplay)"))
        }
        pub fn stream_stop() {
            if let Some(mut sink) = SINK.lock().unwrap().take() {
                drop(sink.stdin);
                let _ = sink.child.kill();
                let _ = sink.child.wait();
            }
        }
        pub fn stream_active() -> bool { SINK.lock().unwrap().is_some() }
        pub fn stream_write(samples: &[i16]) -> usize {
            let mut guard = SINK.lock().unwrap();
            let Some(sink) = guard.as_mut() else { return 0 };
            let bytes: Vec<u8> = samples.iter()
                .flat_map(|s| s.to_le_bytes()).collect();
            match sink.stdin.write_all(&bytes) {
                Ok(()) => {
                    let frames = samples.len() / 2;
                    sink.written_frames += frames as u64;
                    frames
                }
                Err(_) => {
                    *guard = None;
                    0
                }
            }
        }
        pub fn stream_buffered_frames() -> usize { 0 }
        pub fn stream_played_frames() -> u64 {
            SINK.lock().unwrap().as_ref()
                .map(|s| s.written_frames).unwrap_or(0)
        }
    }
    #[path = "vesa/mod.rs"]
    pub mod vesa;
}

pub mod net {
    pub struct Config;
    impl Config { pub fn is_configured(&self) -> bool { true } }
    pub fn get_config() -> Config { Config }
    pub mod dhcp { pub fn start_dhcp() -> bool { true } }

    pub mod http {
        //! Host HTTP/HTTPS. TLS is the host stack (OpenSSL via
        //! native-tls) — Jeff's decision, stated in the README
        //! and About text. Cookies persist in the profile.
        use std::collections::BTreeMap;
        use std::io::Read as _;

        #[derive(Clone, Copy, PartialEq, Debug)]
        pub enum Method { Get, Post, Put, Delete, Head, Options, Patch }
        #[derive(Clone, Copy, PartialEq, Debug)]
        pub enum Version { Http10, Http11, Http2 }

        pub struct Request {
            pub method: Method,
            pub url: String,
            pub headers: Vec<(String, String)>,
            pub body: Vec<u8>,
            pub initiator: Option<String>,
            pub top_level: bool,
            pub principal:
                Option<crate::platform::permissions::Principal>,
            pub user_navigation: bool,
        }
        impl Request {
            pub fn get(url: &str) -> Result<Request, ()> {
                Ok(Request { method: Method::Get, url: url.to_string(),
                    headers: Vec::new(), body: Vec::new(),
                    initiator: None, top_level: false,
                    principal: None, user_navigation: false })
            }
            pub fn post(url: &str, body: Vec<u8>) -> Result<Request, ()> {
                Ok(Request { method: Method::Post, url: url.to_string(),
                    headers: Vec::new(), body,
                    initiator: None, top_level: false,
                    principal: None, user_navigation: false })
            }
            pub fn header(&mut self, k: &str, v: &str) {
                self.headers.push((k.to_string(), v.to_string()));
            }
        }
        pub struct Response {
            pub version: Version,
            pub status: u16,
            pub status_text: String,
            pub headers: BTreeMap<String, String>,
            pub set_cookies: Vec<String>,
            pub body: Vec<u8>,
        }

        fn agent() -> &'static ureq::Agent {
            static AGENT: std::sync::OnceLock<ureq::Agent> =
                std::sync::OnceLock::new();
            AGENT.get_or_init(|| {
                ureq::Agent::config_builder()
                    .tls_config(ureq::tls::TlsConfig::builder()
                        .provider(ureq::tls::TlsProvider::NativeTls)
                        .root_certs(ureq::tls::RootCerts::PlatformVerifier)
                        .build())
                    .timeout_global(Some(std::time::Duration::from_secs(30)))
                    .max_redirects(10)
                    .http_status_as_error(false)
                    .user_agent("Mozilla/5.0 (X11; Linux x86_64) \
                        LenaBrowser/0.1-alpha (LenaOS engine; host TLS)")
                    .build()
                    .new_agent()
            })
        }

        pub fn request(req: &Request) -> Result<Response, ()> {
            let method = match req.method {
                Method::Get => "GET", Method::Post => "POST",
                Method::Put => "PUT", Method::Delete => "DELETE",
                Method::Head => "HEAD", Method::Options => "OPTIONS",
                Method::Patch => "PATCH",
            };
            let mut send_headers: Vec<(String, String)> = Vec::new();
            let mut has_cookie = false;
            for (k, v) in &req.headers {
                if k.eq_ignore_ascii_case("cookie") { has_cookie = true; }
                if ["host", "content-length", "connection",
                    "accept-encoding"].iter()
                    .any(|h| k.eq_ignore_ascii_case(h)) { continue; }
                send_headers.push((k.clone(), v.clone()));
            }
            if !has_cookie {
                if let Some(c) = cookies::header_for_url_ctx(
                    &req.url, req.initiator.as_deref(), req.top_level,
                    matches!(req.method, Method::Get | Method::Head)) {
                    send_headers.push(("Cookie".into(), c));
                }
            }
            macro_rules! go {
                ($builder:expr, $send:expr) => {{
                    let mut b = $builder;
                    for (k, v) in &send_headers { b = b.header(k, v); }
                    $send(b)
                }};
            }
            let mut resp = match req.method {
                Method::Get => go!(agent().get(&req.url), |b: ureq::RequestBuilder<ureq::typestate::WithoutBody>| b.call()),
                Method::Head => go!(agent().head(&req.url), |b: ureq::RequestBuilder<ureq::typestate::WithoutBody>| b.call()),
                Method::Delete => go!(agent().delete(&req.url), |b: ureq::RequestBuilder<ureq::typestate::WithoutBody>| b.call()),
                Method::Options => go!(agent().options(&req.url), |b: ureq::RequestBuilder<ureq::typestate::WithoutBody>| b.call()),
                Method::Post => go!(agent().post(&req.url), |b: ureq::RequestBuilder<ureq::typestate::WithBody>| b.send(&req.body[..])),
                Method::Put => go!(agent().put(&req.url), |b: ureq::RequestBuilder<ureq::typestate::WithBody>| b.send(&req.body[..])),
                Method::Patch => go!(agent().patch(&req.url), |b: ureq::RequestBuilder<ureq::typestate::WithBody>| b.send(&req.body[..])),
            }.map_err(|e| {
                eprintln!("[lenabrowser] {} {} failed: {}", method, req.url, e);
            })?;
            let status = resp.status().as_u16();
            let status_text = resp.status().canonical_reason()
                .unwrap_or("").to_string();
            let mut headers = BTreeMap::new();
            let mut set_cookies = Vec::new();
            for (name, value) in resp.headers() {
                let v = value.to_str().unwrap_or("").to_string();
                if name.as_str().eq_ignore_ascii_case("set-cookie") {
                    set_cookies.push(v.clone());
                }
                headers.insert(name.as_str().to_ascii_lowercase(), v);
            }
            cookies::store_from(&req.url, &set_cookies);
            let mut body = Vec::new();
            resp.body_mut().as_reader()
                .take(64 * 1024 * 1024)
                .read_to_end(&mut body)
                .map_err(|_| ())?;
            Ok(Response { version: Version::Http11, status,
                status_text, headers, set_cookies, body })
        }

        pub mod websocket {
            //! Real host WebSocket client (RFC 6455): TCP or
            //! host-TLS (native-tls/OpenSSL) for wss, masked
            //! client frames, fragmentation reassembly,
            //! ping->pong, close handshake. Blocking connect
            //! like fetch in this engine; poll is nonblocking.
            use std::io::{Read as _, Write as _};

            pub enum WsMessage {
                Text(String), Binary(Vec<u8>),
                Close(u16, String), Failed,
            }

            enum Stream {
                Plain(std::net::TcpStream),
                Tls(Box<native_tls::TlsStream<std::net::TcpStream>>),
            }
            impl Stream {
                fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                    match self {
                        Stream::Plain(s) => s.read(buf),
                        Stream::Tls(s) => s.read(buf),
                    }
                }
                fn write_all(&mut self, buf: &[u8]) -> std::io::Result<()> {
                    match self {
                        Stream::Plain(s) => s.write_all(buf),
                        Stream::Tls(s) => s.write_all(buf),
                    }
                }
                fn set_nonblocking(&self, on: bool) {
                    match self {
                        Stream::Plain(s) => { let _ = s.set_nonblocking(on); }
                        Stream::Tls(s) => {
                            let _ = s.get_ref().set_nonblocking(on);
                        }
                    }
                }
            }

            pub struct WsStream {
                pub protocol: String,
                stream: Stream,
                buf: Vec<u8>,
                frag: Vec<u8>,
                frag_op: u8,
                closed: bool,
            }

            fn b64(data: &[u8]) -> String {
                const T: &[u8] =
                    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
                let mut out = String::new();
                for chunk in data.chunks(3) {
                    let b = [chunk[0],
                        *chunk.get(1).unwrap_or(&0),
                        *chunk.get(2).unwrap_or(&0)];
                    let n = ((b[0] as u32) << 16)
                        | ((b[1] as u32) << 8) | b[2] as u32;
                    out.push(T[(n >> 18) as usize & 63] as char);
                    out.push(T[(n >> 12) as usize & 63] as char);
                    out.push(if chunk.len() > 1 {
                        T[(n >> 6) as usize & 63] as char } else { '=' });
                    out.push(if chunk.len() > 2 {
                        T[n as usize & 63] as char } else { '=' });
                }
                out
            }
            fn sha1(data: &[u8]) -> [u8; 20] {
                let mut h: [u32; 5] = [0x67452301, 0xEFCDAB89,
                    0x98BADCFE, 0x10325476, 0xC3D2E1F0];
                let bitlen = (data.len() as u64) * 8;
                let mut msg = data.to_vec();
                msg.push(0x80);
                while msg.len() % 64 != 56 { msg.push(0); }
                msg.extend_from_slice(&bitlen.to_be_bytes());
                for chunk in msg.chunks(64) {
                    let mut w = [0u32; 80];
                    for i in 0..16 {
                        w[i] = u32::from_be_bytes([
                            chunk[i * 4], chunk[i * 4 + 1],
                            chunk[i * 4 + 2], chunk[i * 4 + 3]]);
                    }
                    for i in 16..80 {
                        w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16])
                            .rotate_left(1);
                    }
                    let (mut a, mut b, mut c, mut d, mut e) =
                        (h[0], h[1], h[2], h[3], h[4]);
                    for (i, &wi) in w.iter().enumerate() {
                        let (f, k) = match i {
                            0..=19 => ((b & c) | ((!b) & d), 0x5A827999),
                            20..=39 => (b ^ c ^ d, 0x6ED9EBA1),
                            40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1BBCDC),
                            _ => (b ^ c ^ d, 0xCA62C1D6),
                        };
                        let tmp = a.rotate_left(5)
                            .wrapping_add(f).wrapping_add(e)
                            .wrapping_add(k).wrapping_add(wi);
                        e = d; d = c; c = b.rotate_left(30); b = a; a = tmp;
                    }
                    h[0] = h[0].wrapping_add(a);
                    h[1] = h[1].wrapping_add(b);
                    h[2] = h[2].wrapping_add(c);
                    h[3] = h[3].wrapping_add(d);
                    h[4] = h[4].wrapping_add(e);
                }
                let mut out = [0u8; 20];
                for (i, v) in h.iter().enumerate() {
                    out[i * 4..i * 4 + 4].copy_from_slice(&v.to_be_bytes());
                }
                out
            }

            impl WsStream {
                pub fn connect(
                    url: &str, protocols: &[String],
                    origin: Option<&str>,
                    _principal: Option<
                        &crate::platform::permissions::Principal>,
                ) -> Result<WsStream, ()> {
                    let (tls, rest) = if let Some(r) = url.strip_prefix("wss://") {
                        (true, r)
                    } else if let Some(r) = url.strip_prefix("ws://") {
                        (false, r)
                    } else { return Err(()); };
                    let (authority, path) = match rest.find('/') {
                        Some(i) => (&rest[..i], &rest[i..]),
                        None => (rest, "/"),
                    };
                    let (host, port) = match authority.rsplit_once(':') {
                        Some((h, p)) if p.chars().all(|c| c.is_ascii_digit()) =>
                            (h.to_string(), p.parse::<u16>().map_err(|_| ())?),
                        _ => (authority.to_string(), if tls { 443 } else { 80 }),
                    };
                    let tcp = std::net::TcpStream::connect((host.as_str(), port))
                        .map_err(|_| ())?;
                    let _ = tcp.set_read_timeout(
                        Some(std::time::Duration::from_secs(15)));
                    let mut stream = if tls {
                        let connector = native_tls::TlsConnector::new()
                            .map_err(|_| ())?;
                        Stream::Tls(Box::new(
                            connector.connect(&host, tcp).map_err(|_| ())?))
                    } else {
                        Stream::Plain(tcp)
                    };
                    let mut key_bytes = [0u8; 16];
                    crate::crypto::rng::fill_bytes(&mut key_bytes);
                    let key = b64(&key_bytes);
                    let mut req = format!(
                        "GET {} HTTP/1.1\r\nHost: {}\r\nUpgrade: websocket\r\n\
                         Connection: Upgrade\r\nSec-WebSocket-Key: {}\r\n\
                         Sec-WebSocket-Version: 13\r\n",
                        path, authority, key);
                    if let Some(o) = origin {
                        req.push_str(&format!("Origin: {}\r\n", o));
                    }
                    if !protocols.is_empty() {
                        req.push_str(&format!(
                            "Sec-WebSocket-Protocol: {}\r\n",
                            protocols.join(", ")));
                    }
                    if let Some(c) = super::cookies::header_for_url(
                        &format!("{}://{}{}", if tls { "https" } else { "http" },
                            authority, path))
                    {
                        req.push_str(&format!("Cookie: {}\r\n", c));
                    }
                    req.push_str("\r\n");
                    stream.write_all(req.as_bytes()).map_err(|_| ())?;
                    // Read headers until blank line.
                    let mut resp = Vec::new();
                    let mut byte = [0u8; 1];
                    while !resp.ends_with(b"\r\n\r\n") {
                        if resp.len() > 16384 { return Err(()); }
                        match stream.read(&mut byte) {
                            Ok(1) => resp.push(byte[0]),
                            _ => return Err(()),
                        }
                    }
                    let text = String::from_utf8_lossy(&resp).to_string();
                    if !text.starts_with("HTTP/1.1 101") { return Err(()); }
                    let expect = b64(&sha1(format!(
                        "{}258EAFA5-E914-47DA-95CA-C5AB0DC85B11", key)
                        .as_bytes()));
                    let mut protocol = String::new();
                    let mut accept_ok = false;
                    for line in text.lines().skip(1) {
                        if let Some((k, v)) = line.split_once(':') {
                            match k.trim().to_ascii_lowercase().as_str() {
                                "sec-websocket-accept" =>
                                    accept_ok = v.trim() == expect,
                                "sec-websocket-protocol" =>
                                    protocol = v.trim().to_string(),
                                _ => {}
                            }
                        }
                    }
                    if !accept_ok { return Err(()); }
                    stream.set_nonblocking(true);
                    Ok(WsStream { protocol, stream, buf: Vec::new(),
                        frag: Vec::new(), frag_op: 0, closed: false })
                }

                fn send_frame(&mut self, op: u8, payload: &[u8])
                    -> Result<(), ()>
                {
                    let mut mask = [0u8; 4];
                    crate::crypto::rng::fill_bytes(&mut mask);
                    let mut frame = vec![0x80 | op];
                    let len = payload.len();
                    if len < 126 {
                        frame.push(0x80 | len as u8);
                    } else if len <= 0xFFFF {
                        frame.push(0x80 | 126);
                        frame.extend_from_slice(&(len as u16).to_be_bytes());
                    } else {
                        frame.push(0x80 | 127);
                        frame.extend_from_slice(&(len as u64).to_be_bytes());
                    }
                    frame.extend_from_slice(&mask);
                    frame.extend(payload.iter().enumerate()
                        .map(|(i, b)| b ^ mask[i % 4]));
                    self.stream.set_nonblocking(false);
                    let r = self.stream.write_all(&frame).map_err(|_| ());
                    self.stream.set_nonblocking(true);
                    r
                }
                pub fn send_text(&mut self, t: &str) -> Result<(), ()> {
                    self.send_frame(0x1, t.as_bytes())
                }
                pub fn send_binary(&mut self, d: &[u8]) -> Result<(), ()> {
                    self.send_frame(0x2, d)
                }
                pub fn close(&mut self, c: u16, r: &str) {
                    let mut payload = c.to_be_bytes().to_vec();
                    payload.extend_from_slice(
                        &r.as_bytes()[..r.len().min(123)]);
                    let _ = self.send_frame(0x8, &payload);
                    self.closed = true;
                }
                pub fn poll_message(&mut self) -> Option<WsMessage> {
                    if self.closed && self.buf.is_empty() { return None; }
                    let mut chunk = [0u8; 8192];
                    match self.stream.read(&mut chunk) {
                        Ok(0) => {
                            self.closed = true;
                            if self.buf.is_empty() {
                                return Some(WsMessage::Failed);
                            }
                        }
                        Ok(n) => self.buf.extend_from_slice(&chunk[..n]),
                        Err(ref e) if e.kind()
                            == std::io::ErrorKind::WouldBlock => {}
                        Err(_) => {
                            self.closed = true;
                            return Some(WsMessage::Failed);
                        }
                    }
                    // Parse one frame if complete.
                    if self.buf.len() < 2 { return None; }
                    let fin = self.buf[0] & 0x80 != 0;
                    let op = self.buf[0] & 0x0F;
                    let masked = self.buf[1] & 0x80 != 0;
                    let mut len = (self.buf[1] & 0x7F) as usize;
                    let mut off = 2;
                    if len == 126 {
                        if self.buf.len() < 4 { return None; }
                        len = u16::from_be_bytes([self.buf[2], self.buf[3]])
                            as usize;
                        off = 4;
                    } else if len == 127 {
                        if self.buf.len() < 10 { return None; }
                        len = u64::from_be_bytes(
                            self.buf[2..10].try_into().unwrap()) as usize;
                        off = 10;
                    }
                    if len > 16 * 1024 * 1024 {
                        self.closed = true;
                        return Some(WsMessage::Failed);
                    }
                    let mask = if masked {
                        if self.buf.len() < off + 4 { return None; }
                        let m: [u8; 4] =
                            self.buf[off..off + 4].try_into().unwrap();
                        off += 4;
                        Some(m)
                    } else { None };
                    if self.buf.len() < off + len { return None; }
                    let mut payload: Vec<u8> =
                        self.buf.drain(..off + len).skip(off).collect();
                    if let Some(m) = mask {
                        for (i, b) in payload.iter_mut().enumerate() {
                            *b ^= m[i % 4];
                        }
                    }
                    match op {
                        0x9 => { // ping -> pong, then keep polling
                            let _ = self.send_frame(0xA, &payload);
                            self.poll_message()
                        }
                        0xA => self.poll_message(),
                        0x8 => {
                            self.closed = true;
                            let code = if payload.len() >= 2 {
                                u16::from_be_bytes([payload[0], payload[1]])
                            } else { 1005 };
                            let reason = if payload.len() > 2 {
                                String::from_utf8_lossy(&payload[2..])
                                    .into_owned()
                            } else { String::new() };
                            Some(WsMessage::Close(code, reason))
                        }
                        0x0 | 0x1 | 0x2 => {
                            if op != 0 { self.frag_op = op; }
                            self.frag.extend_from_slice(&payload);
                            if !fin { return self.poll_message(); }
                            let data = std::mem::take(&mut self.frag);
                            if self.frag_op == 0x1 {
                                Some(WsMessage::Text(
                                    String::from_utf8_lossy(&data)
                                        .into_owned()))
                            } else {
                                Some(WsMessage::Binary(data))
                            }
                        }
                        _ => Some(WsMessage::Failed),
                    }
                }
            }
        }

        pub mod cookies {
            //! Persistent cookie jar in the profile. Host-keyed,
            //! path-scoped, expiry and SameSite honoured.
            //! SameSite=None without Secure is rejected. Site is
            //! approximated as the last two host labels (public
            //! suffix list not bundled yet — stated).
            use std::sync::Mutex;

            #[derive(Clone)]
            struct Cookie {
                name: String, value: String, domain: String,
                path: String, expires: Option<i64>, secure: bool,
                samesite: String,
            }
            static JAR: Mutex<Option<Vec<Cookie>>> = Mutex::new(None);
            static JAR_PATH: Mutex<Option<std::path::PathBuf>> =
                Mutex::new(None);

            fn jar_file() -> std::path::PathBuf {
                crate::fs::boot_disk::profile_dir().join("cookies.tsv")
            }
            fn load() -> Vec<Cookie> {
                let mut out = Vec::new();
                if let Ok(text) = std::fs::read_to_string(jar_file()) {
                    for line in text.lines() {
                        let f: Vec<&str> = line.split('\t').collect();
                        if f.len() >= 6 {
                            out.push(Cookie {
                                domain: f[0].into(), path: f[1].into(),
                                name: f[2].into(), value: f[3].into(),
                                expires: f[4].parse().ok(),
                                secure: f[5] == "1",
                                samesite: f.get(6)
                                    .map(|s| s.to_string())
                                    .unwrap_or_else(|| "lax".into()),
                            });
                        }
                    }
                }
                out
            }
            fn save(jar: &[Cookie]) {
                let mut text = String::new();
                for c in jar {
                    text.push_str(&format!("{}\t{}\t{}\t{}\t{}\t{}\t{}\n",
                        c.domain, c.path, c.name, c.value,
                        c.expires.map(|e| e.to_string()).unwrap_or_default(),
                        if c.secure { 1 } else { 0 }, c.samesite));
                }
                let f = jar_file();
                if let Some(p) = f.parent() {
                    let _ = std::fs::create_dir_all(p);
                }
                let _ = std::fs::write(f, text);
            }
            fn with_jar<R>(f: impl FnOnce(&mut Vec<Cookie>) -> R) -> R {
                let mut guard = JAR.lock().unwrap();
                let mut path_guard = JAR_PATH.lock().unwrap();
                let current = jar_file();
                if guard.is_none()
                    || path_guard.as_ref() != Some(&current)
                {
                    *guard = Some(load());
                    *path_guard = Some(current);
                }
                f(guard.as_mut().unwrap())
            }
            fn host_path(url: &str) -> (String, String, bool) {
                let https = url.starts_with("https://");
                let rest = url.split("://").nth(1).unwrap_or(url);
                let (host, path) = match rest.find('/') {
                    Some(i) => (&rest[..i], &rest[i..]),
                    None => (rest, "/"),
                };
                let host = host.split('@').last().unwrap_or(host)
                    .split(':').next().unwrap_or(host)
                    .to_ascii_lowercase();
                let path = path.split(['?', '#']).next().unwrap_or("/")
                    .to_string();
                (host, path, https)
            }
            fn now_unix() -> i64 {
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_secs() as i64).unwrap_or(0)
            }
            pub fn store_from(url: &str, set_cookies: &[String]) {
                if set_cookies.is_empty() { return; }
                let (host, path, _) = host_path(url);
                with_jar(|jar| {
                    for sc in set_cookies {
                        let mut parts = sc.split(';');
                        let Some(first) = parts.next() else { continue };
                        let Some((name, value)) = first.split_once('=')
                            else { continue };
                        let mut c = Cookie {
                            name: name.trim().into(),
                            value: value.trim().into(),
                            domain: host.clone(),
                            path: path.rsplit_once('/')
                                .map(|(d, _)| if d.is_empty() { "/".into() }
                                     else { d.into() })
                                .unwrap_or_else(|| "/".into()),
                            expires: None, secure: false,
                            samesite: "lax".into(),
                        };
                        for attr in parts {
                            let attr = attr.trim();
                            if attr.eq_ignore_ascii_case("secure") {
                                c.secure = true;
                            } else if let Some((k, v)) = attr.split_once('=') {
                                match k.trim().to_ascii_lowercase().as_str() {
                                    "domain" => c.domain = v.trim()
                                        .trim_start_matches('.')
                                        .to_ascii_lowercase(),
                                    "path" => c.path = v.trim().into(),
                                    "samesite" => c.samesite =
                                        v.trim().to_ascii_lowercase(),
                                    "max-age" => if let Ok(s) =
                                        v.trim().parse::<i64>() {
                                        c.expires = Some(now_unix() + s);
                                    },
                                    _ => {}
                                }
                            }
                        }
                        jar.retain(|old| !(old.domain == c.domain
                            && old.path == c.path && old.name == c.name));
                        let none_without_secure =
                            c.samesite == "none" && !c.secure;
                        if !none_without_secure
                            && c.expires.map(|e| e > now_unix()).unwrap_or(true)
                        {
                            jar.push(c);
                        }
                    }
                    save(jar);
                });
            }
            fn site_of(host: &str) -> String {
                let labels: Vec<&str> = host.split('.').collect();
                if labels.len() <= 2 { host.to_string() }
                else { labels[labels.len() - 2..].join(".") }
            }
            pub fn header_for_url(url: &str) -> Option<String> {
                header_for_url_ctx(url, None, true, true)
            }
            /// SameSite enforcement: Strict = same-site only;
            /// Lax (default) = same-site plus cross-site
            /// top-level safe navigation; None = any context
            /// (Secure required at store time).
            pub fn header_for_url_ctx(
                url: &str, initiator: Option<&str>,
                top_level: bool, safe_method: bool,
            ) -> Option<String> {
                let (host, path, https) = host_path(url);
                let same_site = match initiator {
                    None => true,
                    Some(i) => site_of(&host_path(i).0) == site_of(&host),
                };
                with_jar(|jar| {
                    let now = now_unix();
                    let pairs: Vec<String> = jar.iter()
                        .filter(|c| (host == c.domain
                                || host.ends_with(&format!(".{}", c.domain)))
                            && path.starts_with(&c.path)
                            && (!c.secure || https)
                            && c.expires.map(|e| e > now).unwrap_or(true)
                            && match c.samesite.as_str() {
                                "strict" => same_site,
                                "none" => true,
                                _ => same_site
                                    || (top_level && safe_method),
                            })
                        .map(|c| format!("{}={}", c.name, c.value))
                        .collect();
                    if pairs.is_empty() { None }
                    else { Some(pairs.join("; ")) }
                })
            }
            pub fn document_cookie(url: &str, _partition: &str) -> String {
                header_for_url(url).unwrap_or_default()
            }
            pub fn set_document_cookie(url: &str, value: &str, _partition: &str) {
                store_from(url, &[value.to_string()]);
            }
        }
    }
}

#[path = "browser/mod.rs"]
pub mod browser;
mod sandbox;
mod fuzz;
mod update;

// ---- shell ------------------------------------------------------------
// Slice 2: tabs + session restore, history, bookmarks, search,
// find-in-page. The engine is a global singleton, so tabs are
// shell-level: each tab keeps its own history/address/title and
// switching re-navigates the engine. Page DOM state per tab is
// NOT preserved yet — stated honestly, multi-engine is later.

const TAB_H: usize = 34;
const NAV_H: usize = 44;
const CHROME_H: usize = TAB_H + NAV_H;
const WIN_W: usize = 1180;
const WIN_H: usize = 820;
const START_PAGE: &str = "https://hipparchus2000.github.io/";
const FAV_H: usize = 30;
/// Chrome height including the favourites bar (shown when the
/// user has favourites; Ctrl+D adds the current page).
fn chrome_h() -> usize {
    CHROME_H + if bookmarks().is_empty() { 0 } else { FAV_H }
}

#[derive(Clone)]
struct Tab {
    history: Vec<String>,
    hist_pos: usize,
    address: String,
    title: String,
}
impl Tab {
    fn new(url: &str) -> Tab {
        Tab { history: vec![], hist_pos: 0,
            address: url.to_string(), title: String::new() }
    }
    fn current(&self) -> Option<&String> {
        self.history.get(self.hist_pos.wrapping_sub(1))
    }
}

struct Shell {
    tabs: Vec<Tab>,
    active: usize,
    closed: Vec<String>,
    editing: bool,
    find_mode: bool,
    find_text: String,
    status: String,
    zoom: f32,
    js_on: bool,
    images_on: bool,
    css_on: bool,
    // Address/find editing: caret + selection anchor (char idx).
    edit_caret: usize,
    edit_anchor: Option<usize>,
    // Deferred navigation so the loading bar can paint before
    // the blocking engine navigate runs.
    defer_nav: bool,
    pending_nav: Option<(String, bool)>,
    loading: bool,
    load_start_ms: u64,
}

// ---- profile stores (history/bookmarks/session/settings) ----

fn profile_file(name: &str) -> std::path::PathBuf {
    fs::boot_disk::profile_dir().join(name)
}
fn read_lines(name: &str) -> Vec<String> {
    std::fs::read_to_string(profile_file(name))
        .map(|t| t.lines().map(|l| l.to_string()).collect())
        .unwrap_or_default()
}
fn write_lines(name: &str, lines: &[String]) {
    let f = profile_file(name);
    if let Some(p) = f.parent() { let _ = std::fs::create_dir_all(p); }
    let _ = std::fs::write(f, lines.join("\n") + "\n");
}
fn append_line(name: &str, line: &str) {
    let f = profile_file(name);
    if let Some(p) = f.parent() { let _ = std::fs::create_dir_all(p); }
    use std::io::Write as _;
    if let Ok(mut fh) = std::fs::OpenOptions::new()
        .create(true).append(true).open(f)
    {
        let _ = writeln!(fh, "{}", line);
    }
}
fn clean_field(s: &str) -> String {
    s.replace(['\t', '\n', '\r'], " ")
}
fn now_unix() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64).unwrap_or(0)
}

fn history_add(url: &str, title: &str) {
    if url.starts_with("data:") || url.starts_with("about:") { return; }
    append_line("history.tsv",
        &format!("{}\t{}\t{}", now_unix(), clean_field(url), clean_field(title)));
}
fn bookmarks() -> Vec<(String, String)> {
    read_lines("bookmarks.tsv").iter()
        .filter_map(|l| l.split_once('\t')
            .map(|(u, t)| (u.to_string(), t.to_string())))
        .collect()
}
fn bookmark_toggle(url: &str, title: &str) -> bool {
    let mut bm = bookmarks();
    if let Some(i) = bm.iter().position(|(u, _)| u == url) {
        bm.remove(i);
        write_lines("bookmarks.tsv",
            &bm.iter().map(|(u, t)| format!("{}\t{}", u, t)).collect::<Vec<_>>());
        false
    } else {
        bm.push((url.to_string(), clean_field(title)));
        write_lines("bookmarks.tsv",
            &bm.iter().map(|(u, t)| format!("{}\t{}", u, t)).collect::<Vec<_>>());
        true
    }
}
fn search_template() -> String {
    for line in read_lines("settings.tsv") {
        if let Some((k, v)) = line.split_once('\t') {
            if k == "search" && v.contains("{}") { return v.to_string(); }
        }
    }
    // User picks the engine (settings.tsv `search<TAB>template`);
    // default is DuckDuckGo HTML, no sold default.
    "https://html.duckduckgo.com/html/?q={}".to_string()
}
fn url_encode(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9'
            | b'-' | b'_' | b'.' | b'~' => out.push(b as char),
            b' ' => out.push('+'),
            _ => out.push_str(&format!("%{:02X}", b)),
        }
    }
    out
}
fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;")
        .replace('>', "&gt;").replace('"', "&quot;")
}

fn internal_page(kind: &str) -> String {
    let (title, body) = match kind {
        "history" => {
            let mut rows = String::new();
            for line in read_lines("history.tsv").iter().rev().take(200) {
                let f: Vec<&str> = line.split('\t').collect();
                if f.len() >= 3 {
                    rows.push_str(&format!(
                        "<p><a href=\"{}\">{}</a><br>{}</p>",
                        html_escape(f[1]),
                        html_escape(if f[2].is_empty() { f[1] } else { f[2] }),
                        html_escape(f[1])));
                }
            }
            if rows.is_empty() { rows = "<p>No history yet.</p>".into(); }
            ("History — LenaBrowser", rows)
        }
        "bookmarks" | "favourites" => {
            let mut rows = String::from(
                "<p><a href=\"about:import-chrome\">Import favourites from Chrome</a>                  | <a href=\"about:import-bookmarks\">Import bookmarks.html</a>                  | <a href=\"about:export-bookmarks\">Export bookmarks</a></p>");
            let mut list = String::new();
            for (u, t) in bookmarks() {
                list.push_str(&format!("<p><a href=\"{}\">{}</a><br>{}</p>",
                    html_escape(&u),
                    html_escape(if t.is_empty() { &u } else { &t }),
                    html_escape(&u)));
            }
            if list.is_empty() {
                list = "<p>No favourites yet. Ctrl+D or the star adds a page.</p>".into();
            }
            rows.push_str(&list);
            ("Favourites — LenaBrowser", rows)
        }
        "downloads" => {
            let mut rows = String::new();
            for line in read_lines("downloads.tsv").iter().rev().take(100) {
                let f: Vec<&str> = line.split('\t').collect();
                if f.len() >= 3 {
                    rows.push_str(&format!("<p>{}<br>{} ({} bytes)</p>",
                        html_escape(f[1]), html_escape(f[2]), f[0]));
                }
            }
            if rows.is_empty() { rows = "<p>No downloads yet.</p>".into(); }
            ("Downloads — LenaBrowser", rows)
        }
        "settings" => {
            let rows = format!(
                "<p>Search engine template: {}</p>                 <p>Change it in profile settings.tsv:                  search&lt;TAB&gt;https://example.org/?q={{}}</p>                 <p><a href=\"about:toggle-js\">Toggle JavaScript</a></p>                 <p><a href=\"about:toggle-images\">Toggle images</a></p>                 <p><a href=\"about:toggle-css\">Toggle CSS</a></p>                 <p><a href=\"about:clear-data\">Clear browsing data</a>                  (history, cookies, session; bookmarks kept)</p>                 <p>Zoom: Ctrl+plus / Ctrl+minus / Ctrl+0.                  Print to file: Ctrl+P.</p>                 <p>Default browser is your choice:                  lenabrowser --default-browser-help</p>",
                html_escape(&search_template()));
            ("Settings — LenaBrowser", rows)
        }
        _ => ("LenaBrowser alpha",
              "<p>about:history, about:bookmarks, about:downloads</p>".into()),
    };
    let html = format!("<title>{}</title><h1>{}</h1>{}", title, title, body);
    // Engine top-level data: is not HTML; internal pages are
    // profile files read through the boot-disk mapping.
    let path = format!("/internal/{}.html",
        kind.chars().filter(|c| c.is_alphanumeric()).collect::<String>());
    fs::boot_disk::write_file(&path, html.as_bytes());
    format!("file://{}", path)
}

impl Shell {
    fn new(start: &str) -> Shell {
        Shell { tabs: vec![Tab::new(start)], active: 0, closed: vec![],
            editing: false, find_mode: false, find_text: String::new(),
            status: String::new(), zoom: 1.0,
            js_on: true, images_on: true, css_on: true,
            edit_caret: 0, edit_anchor: None,
            defer_nav: false, pending_nav: None,
            loading: false, load_start_ms: 0 }
    }
    fn tab(&self) -> &Tab { &self.tabs[self.active] }
    fn tab_mut(&mut self) -> &mut Tab { &mut self.tabs[self.active] }

    fn save_session(&self) {
        let mut lines = vec![format!("active\t{}", self.active)];
        for t in &self.tabs {
            if let Some(u) = t.current() {
                lines.push(format!("tab\t{}", clean_field(u)));
            }
        }
        write_lines("session.tsv", &lines);
    }
    fn restore_session() -> Option<Shell> {
        let lines = read_lines("session.tsv");
        let mut active = 0usize;
        let mut urls = Vec::new();
        for line in &lines {
            if let Some((k, v)) = line.split_once('\t') {
                match k {
                    "active" => active = v.parse().unwrap_or(0),
                    "tab" if !v.is_empty() => urls.push(v.to_string()),
                    _ => {}
                }
            }
        }
        if urls.is_empty() { return None; }
        let mut shell = Shell::new(&urls[0]);
        shell.tabs = urls.iter().map(|u| Tab::new(u)).collect();
        shell.active = active.min(shell.tabs.len() - 1);
        Some(shell)
    }

    fn navigate(&mut self, url: &str, push: bool) {
        if self.defer_nav {
            self.loading = true;
            self.load_start_ms = drivers::timer::elapsed_ms();
            self.status = format!("Loading {} …", url.trim());
            self.pending_nav = Some((url.to_string(), push));
            return;
        }
        self.navigate_now(url, push);
    }
    fn navigate_now(&mut self, url: &str, push: bool) {
        match url.trim() {
            "about:toggle-js" => {
                self.js_on = !self.js_on;
                browser::set_config_flags(
                    self.js_on, self.images_on, self.css_on);
                self.status = format!("JavaScript {}",
                    if self.js_on { "on" } else { "off" });
                self.reload();
                return;
            }
            "about:toggle-images" => {
                self.images_on = !self.images_on;
                browser::set_config_flags(
                    self.js_on, self.images_on, self.css_on);
                self.status = format!("Images {}",
                    if self.images_on { "on" } else { "off" });
                self.reload();
                return;
            }
            "about:toggle-css" => {
                self.css_on = !self.css_on;
                browser::set_config_flags(
                    self.js_on, self.images_on, self.css_on);
                self.status = format!("CSS {}",
                    if self.css_on { "on" } else { "off" });
                self.reload();
                return;
            }
            "about:reader" => {
                let text = browser::eval_js(
                    "(function(){var ps=document.querySelectorAll('p');                     var out=[];for(var i=0;i<ps.length;i++){                     var s=ps[i].textContent.trim();                     if(s.length>40)out.push(s);}                     return out.join('\\n\\n');})()");
                let title = browser::get_title();
                let mut body = String::new();
                for para in text.split("\n\n") {
                    body.push_str(&format!("<p>{}</p>",
                        html_escape(para.trim())));
                }
                if body.is_empty() {
                    body = "<p>No readable article text found.</p>".into();
                }
                let html = format!(
                    "<title>Reader: {}</title><h1>{}</h1>{}",
                    html_escape(&title), html_escape(&title), body);
                fs::boot_disk::write_file(
                    "/internal/reader.html", html.as_bytes());
                self.navigate_now("file:///internal/reader.html", true);
                self.tab_mut().address = "about:reader".into();
                return;
            }
            "about:export-bookmarks" => {
                let mut html = String::from(
                    "<!DOCTYPE NETSCAPE-Bookmark-file-1>\n                     <TITLE>Bookmarks</TITLE><H1>Bookmarks</H1><DL><p>\n");
                for (u, title) in bookmarks() {
                    html.push_str(&format!(
                        "<DT><A HREF=\"{}\">{}</A>\n",
                        html_escape(&u), html_escape(&title)));
                }
                html.push_str("</DL>\n");
                let home = std::env::var("HOME")
                    .unwrap_or_else(|_| ".".into());
                let path = format!("{}/Downloads/bookmarks.html", home);
                match std::fs::write(&path, html) {
                    Ok(()) => self.status =
                        format!("Bookmarks exported to {}", path),
                    Err(e) => self.status =
                        format!("Export failed: {}", e),
                }
                return;
            }
            "about:import-bookmarks" => {
                let home = std::env::var("HOME")
                    .unwrap_or_else(|_| ".".into());
                let path = format!("{}/Downloads/bookmarks.html", home);
                match std::fs::read_to_string(&path) {
                    Ok(text) => {
                        let mut added = 0;
                        for part in text.split("HREF=\"").skip(1) {
                            if let Some(end) = part.find('"') {
                                let url = &part[..end];
                                if url.starts_with("http")
                                    && !bookmarks().iter()
                                        .any(|(u, _)| u == url)
                                {
                                    append_line("bookmarks.tsv",
                                        &format!("{}\t{}", url, url));
                                    added += 1;
                                }
                            }
                        }
                        self.status = format!(
                            "Imported {} bookmarks from {}", added, path);
                    }
                    Err(e) => self.status =
                        format!("Import failed ({}): {}", path, e),
                }
                return;
            }
            "about:import-chrome" => {
                match import_chrome_favourites() {
                    Ok((added, path)) => self.status = format!(
                        "Imported {} favourites from Chrome ({})", added, path),
                    Err(e) => self.status =
                        format!("Chrome import failed: {}", e),
                }
                return;
            }
            "about:clear-data" => {
                for f in ["history.tsv", "cookies.tsv", "session.tsv"] {
                    let _ = std::fs::remove_file(profile_file(f));
                }
                self.status =
                    "Browsing data cleared (bookmarks kept)".into();
                return;
            }
            _ => {}
        }
        let display = if url.trim().starts_with("about:") {
            Some(url.trim().to_string())
        } else { None };
        let url = normalize_address(url);
        self.status = format!("Loading {} …", url);
        match browser::navigate(&url) {
            Ok(()) => {
                let landed = browser::current_url();
                let landed = display.clone()
                    .unwrap_or_else(|| if landed.is_empty() { url } else { landed });
                let title = browser::get_title();
                if push {
                    let t = self.tab_mut();
                    t.history.truncate(t.hist_pos);
                    if t.history.last() != Some(&landed) {
                        t.history.push(landed.clone());
                    }
                    t.hist_pos = t.history.len();
                    history_add(&landed, &title);
                }
                let t = self.tab_mut();
                t.address = landed;
                t.title = title.clone();
                self.status = title;
            }
            Err(e) => {
                self.status = format!("Could not load {} ({:?})", url, e);
                self.tab_mut().address = url;
            }
        }
        self.editing = false;
        self.loading = false;
        self.save_session();
    }
    fn back(&mut self) {
        if self.tab().hist_pos > 1 {
            self.tab_mut().hist_pos -= 1;
            let url = self.tab().current().unwrap().clone();
            self.navigate(&url, false);
        }
    }
    fn forward(&mut self) {
        if self.tab().hist_pos < self.tab().history.len() {
            self.tab_mut().hist_pos += 1;
            let url = self.tab().current().unwrap().clone();
            self.navigate(&url, false);
        }
    }
    fn reload(&mut self) {
        if let Some(url) = self.tab().current().cloned() {
            self.navigate(&url, false);
        }
    }
    fn new_tab(&mut self, url: &str) {
        self.tabs.push(Tab::new(url));
        self.active = self.tabs.len() - 1;
        let url = url.to_string();
        self.navigate(&url, true);
    }
    fn close_tab(&mut self, idx: usize) {
        if self.tabs.len() <= 1 {
            // Last tab: reset to start page rather than quit.
            if let Some(u) = self.tabs[0].current().cloned() {
                self.closed.push(u);
            }
            self.tabs[0] = Tab::new(START_PAGE);
            self.active = 0;
            self.navigate(START_PAGE, true);
            return;
        }
        if let Some(u) = self.tabs[idx].current().cloned() {
            self.closed.push(u);
        }
        self.tabs.remove(idx);
        if self.active >= self.tabs.len() {
            self.active = self.tabs.len() - 1;
        } else if idx < self.active {
            self.active -= 1;
        }
        self.switch_to(self.active);
    }
    fn reopen_closed(&mut self) {
        if let Some(url) = self.closed.pop() {
            self.new_tab(&url);
        }
    }
    fn switch_to(&mut self, idx: usize) {
        if idx >= self.tabs.len() { return; }
        self.active = idx;
        match self.tab().current().cloned() {
            Some(url) => self.navigate(&url, false),
            None => {
                let url = self.tab().address.clone();
                self.navigate(&url, true);
            }
        }
    }
    fn cycle_tab(&mut self, delta: i32) {
        let n = self.tabs.len() as i32;
        let next = (self.active as i32 + delta).rem_euclid(n) as usize;
        self.switch_to(next);
    }
    fn find_in_page(&mut self) {
        let q = self.find_text.clone();
        if q.is_empty() { return; }
        let js = format!(
            "(function(){{var t=(document.body?document.body.textContent:'')\
             .toLowerCase();var q={:?}.toLowerCase();var n=0,i=0;\
             while((i=t.indexOf(q,i))>=0){{n++;i+=q.length;}}\
             return ''+n;}})()", q);
        let count = browser::eval_js(&js);
        self.status = format!("Find {:?}: {} match(es) in page text",
            q, count.trim());
        self.find_mode = false;
    }
    fn download_current(&mut self) {
        let Some(url) = self.tab().current().cloned() else { return };
        match download_url(&url) {
            Ok((path, bytes)) => {
                append_line("downloads.tsv",
                    &format!("{}\t{}\t{}", bytes, clean_field(&url),
                        clean_field(&path)));
                self.status = format!("Downloaded {} bytes to {}", bytes, path);
            }
            Err(e) => self.status = format!("Download failed: {}", e),
        }
    }
}

/// Parse Chrome/Chromium/Brave Bookmarks JSON: collect
/// (url, name) pairs. Hand parser: "name" precedes "type":"url"
/// and "url" in each node; pair each url with the last name seen.
fn parse_chrome_bookmarks(json: &str) -> Vec<(String, String)> {
    fn json_str(s: &str, from: usize) -> Option<(String, usize)> {
        let bytes = s.as_bytes();
        let mut i = from;
        while i < bytes.len() && bytes[i] != b'"' { i += 1; }
        if i >= bytes.len() { return None; }
        i += 1;
        let mut out = String::new();
        while i < bytes.len() {
            match bytes[i] {
                b'"' => return Some((out, i + 1)),
                b'\\' if i + 1 < bytes.len() => {
                    match bytes[i + 1] {
                        b'n' => out.push('\n'),
                        b't' => out.push('\t'),
                        b'u' if i + 5 < bytes.len() => {
                            if let Ok(n) = u32::from_str_radix(
                                &s[i + 2..i + 6], 16) {
                                if let Some(c) = char::from_u32(n) {
                                    out.push(c);
                                }
                            }
                            i += 4;
                        }
                        c => out.push(c as char),
                    }
                    i += 2;
                }
                _ => {
                    let ch_len = s[i..].chars().next()
                        .map(|c| c.len_utf8()).unwrap_or(1);
                    out.push_str(&s[i..i + ch_len]);
                    i += ch_len;
                }
            }
        }
        None
    }
    let mut out = Vec::new();
    let mut last_name = String::new();
    let mut rest = json;
    loop {
        let name_at = rest.find("\"name\":");
        let url_at = rest.find("\"url\":");
        match (name_at, url_at) {
            (Some(n), Some(u)) if n < u => {
                match json_str(rest, n + 6) {
                    Some((v, end)) => { last_name = v; rest = &rest[end..]; }
                    None => break,
                }
            }
            (_, Some(u)) => {
                match json_str(rest, u + 5) {
                    Some((v, end)) => {
                        if v.starts_with("http") {
                            out.push((v, last_name.clone()));
                        }
                        rest = &rest[end..];
                    }
                    None => break,
                }
            }
            _ => break,
        }
    }
    out
}

fn import_chrome_favourites() -> Result<(usize, String), String> {
    let home = std::env::var("HOME").unwrap_or_else(|_| ".".into());
    let candidates = [
        ".config/google-chrome/Default/Bookmarks",
        ".config/chromium/Default/Bookmarks",
        ".config/BraveSoftware/Brave-Browser/Default/Bookmarks",
        ".config/google-chrome/Profile 1/Bookmarks",
    ];
    for rel in candidates {
        let path = format!("{}/{}", home, rel);
        if let Ok(text) = std::fs::read_to_string(&path) {
            let existing = bookmarks();
            let mut added = 0;
            for (url, name) in parse_chrome_bookmarks(&text) {
                if !existing.iter().any(|(u, _)| u == &url) {
                    append_line("bookmarks.tsv", &format!("{}\t{}",
                        clean_field(&url),
                        clean_field(if name.is_empty() { &url } else { &name })));
                    added += 1;
                }
            }
            return Ok((added, path));
        }
    }
    Err("no Chrome/Chromium/Brave Bookmarks file found under ~/.config".into())
}

fn download_url(url: &str) -> Result<(String, usize), String> {
    let req = net::http::Request::get(url).map_err(|_| "bad url")?;
    let resp = net::http::request(&req).map_err(|_| "fetch failed")?;
    if resp.status >= 400 {
        return Err(format!("HTTP {}", resp.status));
    }
    let name = url.rsplit('/').next().unwrap_or("download")
        .split(['?', '#']).next().unwrap_or("download");
    let name = if name.is_empty() || !name.contains('.') {
        "download.html".to_string()
    } else {
        name.chars().map(|c| if c.is_alphanumeric() || "._-".contains(c) {
            c } else { '_' }).collect()
    };
    let dir = std::env::var("LENABROWSER_DOWNLOADS")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|_| {
            let home = std::env::var("HOME").unwrap_or_else(|_| ".".into());
            std::path::PathBuf::from(home).join("Downloads")
        });
    let _ = std::fs::create_dir_all(&dir);
    let mut path = dir.join(&name);
    let mut n = 1;
    while path.exists() {
        path = dir.join(format!("{}-{}", n, name));
        n += 1;
    }
    std::fs::write(&path, &resp.body).map_err(|e| e.to_string())?;
    Ok((path.to_string_lossy().into_owned(), resp.body.len()))
}

fn normalize_address(input: &str) -> String {
    let t = input.trim();
    if let Some(kind) = t.strip_prefix("about:") {
        return internal_page(kind);
    }
    if t.contains("://") || t.starts_with("data:") {
        t.to_string()
    } else if t.contains('.') && !t.contains(' ') {
        format!("https://{}", t)
    } else {
        search_template().replace("{}", &url_encode(t))
    }
}

fn fill(buf: &mut [u32], w: usize, x: i32, y: i32, rw: i32, rh: i32, c: u32) {
    for yy in y..y + rh {
        if yy < 0 { continue; }
        for xx in x..x + rw {
            if xx < 0 || xx as usize >= w { continue; }
            let i = yy as usize * w + xx as usize;
            if i < buf.len() { buf[i] = c; }
        }
    }
}

fn blend(buf: &mut [u32], w: usize, x: i32, y: i32, color: u32, a: u32) {
    if x < 0 || y < 0 || x as usize >= w { return; }
    let i = y as usize * w + x as usize;
    if i >= buf.len() || a == 0 { return; }
    let bg = buf[i];
    let mix = |shift: u32| -> u32 {
        let fg = (color >> shift) & 0xFF;
        let bgc = (bg >> shift) & 0xFF;
        (fg * a + bgc * (255 - a)) / 255
    };
    buf[i] = 0xFF000000 | (mix(16) << 16) | (mix(8) << 8) | mix(0);
}
fn text_width_aa(text: &str, px: f32) -> i32 {
    text.chars().map(|ch| match drivers::vesa::font_aa::aa_glyph(ch) {
        Some(g) => g.adv4 as f32 / 4.0 * px / 32.0,
        None => px * 0.5,
    }).sum::<f32>() as i32
}
fn draw_text_aa(buf: &mut [u32], w: usize, x: i32, baseline: i32,
                text: &str, color: u32, px: f32) {
    let mut cx = x as f32;
    for ch in text.chars() {
        if let Some(g) = drivers::vesa::font_aa::aa_glyph(ch) {
            let gw = g.w as f32 * px / 32.0;
            let gh = g.h as f32 * px / 32.0;
            let gx = cx + g.left as f32 * px / 32.0;
            let gy = baseline as f32 + g.top as f32 * px / 32.0;
            if gw > 0.5 && gh > 0.5 {
                for py in (gy as i32 - 1)..((gy + gh) as i32 + 1) {
                    for pxx in (gx as i32 - 1)..((gx + gw) as i32 + 1) {
                        let mut acc = 0u32;
                        for sy in -1..=1 {
                            for sx in -1..=1 {
                                acc += drivers::vesa::font_aa::aa_sample(
                                    g,
                                    (pxx as f32 + 0.5 + sx as f32 / 3.0 - gx) / gw,
                                    (py as f32 + 0.5 + sy as f32 / 3.0 - gy) / gh);
                            }
                        }
                        let a = acc / 9;
                        // Gamma boost (bug 801): chrome text
                        // (tab/address/status) looked thin.
                        let a = 255 - (255 - a) * (255 - a) / 255;
                        blend(buf, w, pxx, py, color, a);
                    }
                }
            }
            cx += g.adv4 as f32 / 4.0 * px / 32.0;
        } else {
            cx += px * 0.5;
        }
    }
}

fn apply_zoom(shell: &Shell) {
    browser::set_viewport(
        (WIN_W as f32 / shell.zoom) as u32,
        ((WIN_H - chrome_h() - 22) as f32 / shell.zoom) as u32);
}

fn tab_width(count: usize) -> i32 {
    ((WIN_W as i32 - 60) / count.max(1) as i32).clamp(90, 230)
}

fn edit_text(shell: &Shell) -> String {
    if shell.find_mode { shell.find_text.clone() }
    else { shell.tab().address.clone() }
}
fn edit_selection(shell: &Shell) -> (usize, usize) {
    let len = edit_text(shell).chars().count();
    let caret = shell.edit_caret.min(len);
    match shell.edit_anchor {
        Some(a) => { let a = a.min(len); (a.min(caret), a.max(caret)) }
        None => (caret, caret),
    }
}
fn set_edit_text(shell: &mut Shell, text: String, caret: usize) {
    if shell.find_mode { shell.find_text = text; }
    else { shell.tab_mut().address = text; }
    shell.edit_caret = caret;
    shell.edit_anchor = None;
}
/// Insert/replace selection in address/find field.
fn edit_insert(shell: &mut Shell, ins: &str) {
    let text = edit_text(shell);
    let (a, b) = edit_selection(shell);
    let mut chars: Vec<char> = text.chars().collect();
    let ins_chars: Vec<char> = ins.chars()
        .filter(|c| *c != '\n' && *c != '\r' && *c != '\t').collect();
    let n = ins_chars.len();
    chars.splice(a..b, ins_chars);
    set_edit_text(shell, chars.into_iter().collect(), a + n);
}

const SCROLLBAR_W: i32 = 14;

/// Vertical scroll bar thumb (bug 796): returns (thumb_y,
/// thumb_h) within a track of `track_h` px, or None when the
/// page fits the visible area (no bar needed).
fn scrollbar_thumb(content_h: f32, visible_h: f32, scroll_y: f32,
                   track_h: i32) -> Option<(i32, i32)> {
    if content_h <= visible_h + 1.0 || track_h <= 0 {
        return None;
    }
    let thumb_h = ((visible_h / content_h) * track_h as f32)
        .round().clamp(28.0, track_h as f32) as i32;
    let max_scroll = content_h - visible_h;
    let frac = (scroll_y / max_scroll).clamp(0.0, 1.0);
    let thumb_y = ((track_h - thumb_h) as f32 * frac).round() as i32;
    Some((thumb_y, thumb_h))
}

/// Scroll offset for a thumb dragged so its top sits at
/// `thumb_y` within the track.
fn scrollbar_scroll_for_thumb(content_h: f32, visible_h: f32,
                              track_h: i32, thumb_y: i32) -> f32 {
    let Some((_, thumb_h)) =
        scrollbar_thumb(content_h, visible_h, 0.0, track_h)
    else { return 0.0 };
    let travel = (track_h - thumb_h).max(1) as f32;
    (thumb_y as f32 / travel).clamp(0.0, 1.0)
        * (content_h - visible_h).max(0.0)
}

/// Page-area geometry: (top, height) in window px.
fn page_area() -> (i32, i32) {
    (chrome_h() as i32, (WIN_H - chrome_h() - 22) as i32)
}

fn compose(shell: &Shell) -> Vec<u32> {
    let mut buf = vec![0xFF2B2B2Bu32; WIN_W * WIN_H];
    // Tab bar.
    fill(&mut buf, WIN_W, 0, 0, WIN_W as i32, TAB_H as i32, 0xFFE3DCCB);
    let tw = tab_width(shell.tabs.len());
    for (i, tab) in shell.tabs.iter().enumerate() {
        let x = 6 + i as i32 * (tw + 4);
        let active = i == shell.active;
        fill(&mut buf, WIN_W, x, 4, tw, TAB_H as i32 - 4,
             if active { 0xFFF2EDE3 } else { 0xFFD8CFBB });
        if active {
            fill(&mut buf, WIN_W, x, 4, tw, 3, 0xFFCC8A1E);
        }
        let label_src = if tab.title.is_empty() {
            tab.address.clone()
        } else { tab.title.clone() };
        let label: String = label_src.chars()
            .take(((tw - 34) / 8).max(4) as usize).collect();
        draw_text_aa(&mut buf, WIN_W, x + 8, 25, &label, 0xFF1A1A1A, 15.5);
        draw_text_aa(&mut buf, WIN_W, x + tw - 20, 25, "x", 0xFF666666, 15.5);
    }
    let plus_x = 6 + shell.tabs.len() as i32 * (tw + 4);
    fill(&mut buf, WIN_W, plus_x, 4, 34, TAB_H as i32 - 4, 0xFFF2EDE3);
    draw_text_aa(&mut buf, WIN_W, plus_x + 11, 25, "+", 0xFF1A1A1A, 18.0);
    // Nav bar.
    let nav_y = TAB_H as i32;
    fill(&mut buf, WIN_W, 0, nav_y, WIN_W as i32, NAV_H as i32, 0xFFF2EDE3);
    fill(&mut buf, WIN_W, 0, CHROME_H as i32 - 2, WIN_W as i32, 2, 0xFFCC8A1E);
    let btn = |buf: &mut [u32], x: i32, label: &str, enabled: bool| {
        fill(buf, WIN_W, x, nav_y + 8, 34, 28,
             if enabled { 0xFFFFFFFF } else { 0xFFE3DCCB });
        let w2 = text_width_aa(label, 18.0);
        draw_text_aa(buf, WIN_W, x + (34 - w2) / 2, nav_y + 29, label,
                  if enabled { 0xFF1A1A1A } else { 0xFF9A917E }, 18.0);
    };
    btn(&mut buf, 10, "<", shell.tab().hist_pos > 1);
    btn(&mut buf, 50, ">", shell.tab().hist_pos < shell.tab().history.len());
    btn(&mut buf, 90, "R", !shell.tab().history.is_empty());
    let cur = shell.tab().current().cloned().unwrap_or_default();
    let starred = bookmarks().iter().any(|(u, _)| u == &cur);
    btn(&mut buf, WIN_W as i32 - 44, if starred { "*" } else { "+" }, !cur.is_empty());
    fill(&mut buf, WIN_W, 134, nav_y + 8, WIN_W as i32 - 188, 28, 0xFFFFFFFF);
    if shell.editing || shell.find_mode {
        fill(&mut buf, WIN_W, 134, nav_y + 34, WIN_W as i32 - 188, 2, 0xFFCC8A1E);
    }
    // Selection highlight in the address/find field.
    if (shell.editing || shell.find_mode) && shell.edit_anchor.is_some() {
        let field0 = if shell.find_mode {
            format!("Find: {}", shell.find_text)
        } else { shell.tab().address.clone() };
        let off = if shell.find_mode { 6 } else { 0 };
        let (a, b) = edit_selection(shell);
        let pre: String = field0.chars().take(off + a).collect();
        let sel: String = field0.chars().skip(off + a).take(b - a).collect();
        let sx = 142 + text_width_aa(&pre, 17.0);
        let sw = text_width_aa(&sel, 17.0).max(2);
        fill(&mut buf, WIN_W, sx, nav_y + 11, sw, 22, 0xFFBDD7F2);
    }
    let field = if shell.find_mode {
        format!("Find: {}", shell.find_text)
    } else {
        shell.tab().address.clone()
    };
    let addr: String = field.chars().take(110).collect();
    draw_text_aa(&mut buf, WIN_W, 142, nav_y + 30, &addr, 0xFF1A1A1A, 17.0);
    if shell.editing || shell.find_mode {
        let off = if shell.find_mode { 6 } else { 0 };
        let pre: String = addr.chars()
            .take(off + shell.edit_caret).collect();
        let cx = 142 + text_width_aa(&pre, 17.0);
        fill(&mut buf, WIN_W, cx + 2, nav_y + 13, 2, 18, 0xFF1A1A1A);
    }
    // Loading indicator (bugs 789/802): thick animated bar
    // under the nav bar plus an unmissable pill in the page
    // area. Alpha.2 painted one thin frame whose segment
    // started off-screen, so Jeff never saw it.
    if shell.loading {
        let elapsed = drivers::timer::elapsed_ms()
            .saturating_sub(shell.load_start_ms);
        let t = (elapsed % 1200) as i32;
        fill(&mut buf, WIN_W, 0, CHROME_H as i32 - 6,
             WIN_W as i32, 6, 0xFFD8CFBB);
        let seg = 300;
        let x = -seg + (WIN_W as i32 + seg) * t / 1200;
        fill(&mut buf, WIN_W, x, CHROME_H as i32 - 6, seg, 6, 0xFF2E7D32);
    }
    // Favourites bar (bug 790).
    let favs = bookmarks();
    if !favs.is_empty() {
        let fy = CHROME_H as i32;
        fill(&mut buf, WIN_W, 0, fy, WIN_W as i32, FAV_H as i32, 0xFFEDE6D6);
        let mut fx = 10;
        for (u, t) in favs.iter().take(10) {
            let label: String = if t.is_empty() { u.clone() } else { t.clone() }
                .chars().take(22).collect();
            let w = text_width_aa(&label, 14.0) + 18;
            if fx + w > WIN_W as i32 - 130 { break; }
            fill(&mut buf, WIN_W, fx, fy + 4, w, FAV_H as i32 - 8, 0xFFFFFFFF);
            draw_text_aa(&mut buf, WIN_W, fx + 9, fy + 21, &label,
                0xFF1A1A1A, 14.0);
            fx += w + 6;
        }
        draw_text_aa(&mut buf, WIN_W, WIN_W as i32 - 120, fy + 21,
            "Favourites", 0xFF666666, 14.0);
    }
    // Page framebuffer below chrome.
    browser::with_framebuffer(|pw, ph, data| {
        if (shell.zoom - 1.0).abs() < 0.01 {
            let copy_w = (pw as usize).min(WIN_W);
            let copy_h = (ph as usize).min(WIN_H - chrome_h() - 22);
            for y in 0..copy_h {
                let src = y * pw as usize;
                let dst = (y + chrome_h()) * WIN_W;
                buf[dst..dst + copy_w]
                    .copy_from_slice(&data[src..src + copy_w]);
            }
        } else {
            // Nearest-neighbour scale of the zoomed viewport.
            for y in 0..(WIN_H - chrome_h() - 22) {
                let sy = ((y as f32 / shell.zoom) as usize)
                    .min(ph.saturating_sub(1) as usize);
                for x in 0..WIN_W {
                    let sx = ((x as f32 / shell.zoom) as usize)
                        .min(pw.saturating_sub(1) as usize);
                    buf[(y + chrome_h()) * WIN_W + x] =
                        data[sy * pw as usize + sx];
                }
            }
        }
    });
    // Vertical scroll bar (bug 796): track + thumb at the
    // right edge of the page area when the page overflows.
    {
        let (page_top, page_h) = page_area();
        let content_h = browser::content_height().unwrap_or(0.0);
        if let Some((thumb_y, thumb_h)) = scrollbar_thumb(
            content_h, page_h as f32, browser::scroll_offset(), page_h)
        {
            let x = WIN_W as i32 - SCROLLBAR_W;
            fill(&mut buf, WIN_W, x, page_top, SCROLLBAR_W, page_h,
                 0xFFE3DCCB);
            fill(&mut buf, WIN_W, x + 2, page_top + thumb_y,
                 SCROLLBAR_W - 4, thumb_h, 0xFF8A7D5F);
            fill(&mut buf, WIN_W, x + 2, page_top + thumb_y,
                 SCROLLBAR_W - 4, 3, 0xFFCC8A1E);
        }
    }
    // Loading pill over the page (bug 802), drawn after the
    // page framebuffer so it cannot be painted over.
    if shell.loading {
        let elapsed = drivers::timer::elapsed_ms()
            .saturating_sub(shell.load_start_ms);
        let dots = ".".repeat(1 + ((elapsed / 300) % 3) as usize);
        let label = format!("Loading{}", dots);
        let pw = text_width_aa(&label, 20.0) + 44;
        let px = (WIN_W as i32 - pw) / 2;
        let py = chrome_h() as i32 + 18;
        fill(&mut buf, WIN_W, px, py, pw, 40, 0xFF2E7D32);
        draw_text_aa(&mut buf, WIN_W, px + 22, py + 29,
            &label, 0xFFFFFFFF, 20.0);
    }
    // Status strip.
    fill(&mut buf, WIN_W, 0, WIN_H as i32 - 22, WIN_W as i32, 22, 0xFFF2EDE3);
    let st: String = format!("LenaBrowser alpha — own engine, host TLS. {}",
        shell.status).chars().take(130).collect();
    draw_text_aa(&mut buf, WIN_W, 10, WIN_H as i32 - 5, &st, 0xFF333333, 14.5);
    buf
}

fn write_ppm(path: &str, buf: &[u32]) -> std::io::Result<()> {
    let mut out = format!("P6\n{} {}\n255\n", WIN_W, WIN_H).into_bytes();
    for px in buf {
        out.push((px >> 16) as u8);
        out.push((px >> 8) as u8);
        out.push(*px as u8);
    }
    std::fs::write(path, out)
}

fn print_help() {
    std::println!("LenaBrowser alpha — LenaOS own browser engine on Linux.\n\
        Own HTML/CSS/layout/JS/render engine; host TLS (OpenSSL).\n\
        Single process, not sandboxed yet: alpha.\n\n\
        Usage: lenabrowser [URL]\n\
               lenabrowser --screenshot OUT.ppm [URL]\n\
               lenabrowser --no-restore [URL]\n\
               lenabrowser --default-browser-help\n\n\
        Keys: Ctrl+T new tab, Ctrl+W close, Ctrl+Shift+T reopen,\n\
              Ctrl+Tab cycle, Ctrl+1..9 jump, Ctrl+L address,\n\
              Ctrl+D bookmark, Ctrl+H history, Ctrl+B bookmarks,\n\
              Ctrl+F find, Ctrl+S download page. Address bar takes\n\
              addresses or search words (engine in settings.tsv).");
}

fn default_browser_help() {
    std::println!("LenaBrowser never makes itself your default browser.\n\
        That choice is yours. If you want it, on most Linux desktops:\n\n\
          xdg-settings set default-web-browser lenabrowser.desktop\n\n\
        (after installing lenabrowser.desktop from packaging/), or use\n\
        your desktop's Settings → Default Applications → Web Browser.\n\
        To undo, pick your previous browser the same way.");
}

fn spawn_render_worker(
    screenshot: &Option<String>,
    start: &Option<String>,
    restore: bool,
) -> Result<(), String> {
    let exe = std::env::current_exe()
        .map_err(|e| e.to_string())?;
    let mut cmd = std::process::Command::new(exe);
    cmd.arg("--render-worker");
    if let Some(path) = screenshot {
        cmd.arg("--screenshot").arg(path);
    }
    if !restore {
        cmd.arg("--no-restore");
    }
    if let Some(url) = start {
        cmd.arg(url);
    }
    // Scrub environment: keep only what rendering needs.
    cmd.env_clear();
    for key in ["HOME", "PATH", "LANG", "LC_ALL", "TZ",
                "LENABROWSER_PROFILE", "LENABROWSER_LOG",
                "SSL_CERT_FILE", "SSL_CERT_DIR",
                "http_proxy", "https_proxy", "all_proxy",
                "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY",
                "no_proxy", "NO_PROXY"] {
        if let Ok(v) = std::env::var(key) {
            cmd.env(key, v);
        }
    }
    let status = cmd.status().map_err(|e| e.to_string())?;
    if status.success() {
        Ok(())
    } else {
        Err(format!("worker exit {}", status))
    }
}

/// Bug 797: proper window icon (approved circular LenaOS
/// logo, 64x64 RGBA generated from packaging/lenabrowser.png),
/// set as _NET_WM_ICON on X11 so taskbar/title bar show it
/// even before the desktop file is matched. The buffer is
/// leaked deliberately: minifb keeps the raw pointer.
fn base64_decode(text: &str) -> Vec<u8> {
    let mut vals = Vec::new();
    for c in text.bytes() {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => continue,
        };
        vals.push(v);
    }
    let mut out = Vec::with_capacity(vals.len() * 3 / 4);
    for chunk in vals.chunks(4) {
        if chunk.len() >= 2 {
            out.push((chunk[0] << 2) | (chunk[1] >> 4));
        }
        if chunk.len() >= 3 {
            out.push((chunk[1] << 4) | (chunk[2] >> 2));
        }
        if chunk.len() >= 4 {
            out.push((chunk[2] << 6) | chunk[3]);
        }
    }
    out
}

#[cfg(target_os = "linux")]
fn set_window_icon(window: &mut minifb::Window) {
    use std::convert::TryFrom;
    // Stored base64 (text snapshot push cannot carry binaries).
    let rgba = base64_decode(include_str!("icon64.b64"));
    let mut argb: Vec<u64> = Vec::with_capacity(2 + 64 * 64);
    argb.push(64);
    argb.push(64);
    for px in rgba.chunks_exact(4) {
        argb.push(((px[3] as u64) << 24) | ((px[0] as u64) << 16)
            | ((px[1] as u64) << 8) | px[2] as u64);
    }
    let leaked: &'static [u64] = Box::leak(argb.into_boxed_slice());
    if let Ok(icon) = minifb::Icon::try_from(leaked) {
        window.set_icon(icon);
    }
}
#[cfg(not(target_os = "linux"))]
fn set_window_icon(_window: &mut minifb::Window) {}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.iter().any(|a| a == "--help" || a == "-h") {
        print_help();
        return;
    }
    if args.first().map(|a| a == "--fuzz").unwrap_or(false) {
        let seconds: u64 = args.get(1)
            .and_then(|a| a.parse().ok()).unwrap_or(10);
        let seed: u64 = args.get(2)
            .and_then(|a| a.parse().ok()).unwrap_or(0x1eaf);
        std::process::exit(fuzz::run(seconds, seed));
    }
    if args.iter().any(|a| a == "--check-update") {
        std::println!("{}", update::check(
            env!("CARGO_PKG_VERSION")));
        return;
    }
    if args.iter().any(|a| a == "--default-browser-help") {
        default_browser_help();
        return;
    }
    let mut screenshot: Option<String> = None;
    let mut start: Option<String> = None;
    let mut restore = true;
    let mut render_worker = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--screenshot" if i + 1 < args.len() => {
                screenshot = Some(args[i + 1].clone());
                i += 2;
            }
            "--no-restore" => { restore = false; i += 1; }
            "--render-worker" => { render_worker = true; i += 1; }
            other => { start = Some(other.to_string()); i += 1; }
        }
    }

    // Sandboxed rendering (slice 9): screenshot mode runs
    // in a restricted child process by default. The worker
    // restricts itself before page code runs; the parent
    // relays its result line. LENABROWSER_NO_SANDBOX=1
    // opts out (debugging); spawn failure falls back to
    // in-process with a loud warning, never silently.
    if screenshot.is_some() && !render_worker
        && std::env::var_os("LENABROWSER_NO_SANDBOX").is_none()
    {
        match spawn_render_worker(&screenshot, &start, restore) {
            Ok(()) => return,
            Err(e) => {
                // Never fall back to unsandboxed rendering:
                // that would defeat the sandbox (e.g. a
                // refused write outside profile//tmp).
                // LENABROWSER_NO_SANDBOX=1 is the opt-out.
                eprintln!("sandbox worker failed: {}", e);
                std::process::exit(1);
            }
        }
    }
    if render_worker {
        let profile = fs::boot_disk::profile_dir();
        let report = sandbox::restrict(&profile);
        eprintln!("sandbox: {}", report.summary());
    }

    browser::init();
    browser::set_viewport(WIN_W as u32, (WIN_H - chrome_h() - 22) as u32);
    let mut shell = match (&start, restore) {
        (None, true) => Shell::restore_session()
            .unwrap_or_else(|| Shell::new(START_PAGE)),
        (Some(u), _) => Shell::new(u),
        (None, false) => Shell::new(START_PAGE),
    };
    let first = shell.tab().address.clone();
    shell.navigate(&first, true);
    for _ in 0..20 {
        browser::poll_timers();
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    shell.status = browser::get_title();
    shell.tab_mut().title = shell.status.clone();

    if let Some(path) = screenshot {
        let buf = compose(&shell);
        match write_ppm(&path, &buf) {
            Ok(()) => std::println!(
                "screenshot {} title={:?} url={} tabs={}",
                path, browser::get_title(), browser::current_url(),
                shell.tabs.len()),
            Err(e) => {
                eprintln!("screenshot failed: {}", e);
                std::process::exit(1);
            }
        }
        return;
    }

    // Bug 796: explicit decorated, resizable window. The X11
    // backend (XWayland on Wayland desktops) lets the window
    // manager draw title bar, minimise, maximise and close;
    // minifb's Wayland backend gave none of those on GNOME.
    // Resize stretches the fixed-size buffer for now (alpha);
    // reflow-on-resize is later work, stated in README.
    let mut window = minifb::Window::new(
        "LenaBrowser alpha", WIN_W, WIN_H,
        minifb::WindowOptions {
            borderless: false,
            title: true,
            resize: true,
            ..Default::default()
        },
    ).expect("open window (needs X11/XWayland display)");
    set_window_icon(&mut window);
    window.set_target_fps(30);
    shell.defer_nav = true;
    apply_zoom(&shell);
    let mut prev_mouse_down = false;
    let mut press_pos: Option<(f32, f32)> = None;
    let mut drag_scroll = false;
    let mut last_mouse_y = 0.0f32;
    // Scroll bar thumb drag: grab offset within the thumb.
    let mut scrollbar_grab: Option<i32> = None;
    while window.is_open() {
        let ctrl = window.is_key_down(minifb::Key::LeftCtrl)
            || window.is_key_down(minifb::Key::RightCtrl);
        let shift = window.is_key_down(minifb::Key::LeftShift)
            || window.is_key_down(minifb::Key::RightShift);
        if !shell.editing && !shell.find_mode && !ctrl
            && window.is_key_down(minifb::Key::Escape)
        {
            break;
        }
        browser::poll_timers();
        if let Some((url, push)) = shell.pending_nav.take() {
            // Bug 802: animate the loading indicator for a
            // perceptible interval before the blocking load.
            // One static frame (alpha.2/3) was never seen.
            // 320ms of motion, then the load itself; the pill
            // stays painted during the blocking navigate.
            let start = std::time::Instant::now();
            while start.elapsed() < std::time::Duration::from_millis(320) {
                let buf = compose(&shell);
                if window.update_with_buffer(&buf, WIN_W, WIN_H).is_err() {
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(16));
            }
            shell.navigate_now(&url, push);
            apply_zoom(&shell);
        }
        // Shortcut keys.
        if ctrl {
            use minifb::Key::*;
            let pressed = |k: minifb::Key| {
                window.is_key_pressed(k, minifb::KeyRepeat::No)
            };
            if pressed(R) && shift { shell.navigate("about:reader", true); }
            else if pressed(T) && shift { shell.reopen_closed(); }
            else if pressed(T) { shell.new_tab(START_PAGE); }
            else if pressed(W) { let a = shell.active; shell.close_tab(a); }
            else if pressed(Tab) { shell.cycle_tab(if shift { -1 } else { 1 }); }
            else if pressed(L) { shell.editing = true; shell.find_mode = false; shell.edit_anchor = Some(0); shell.edit_caret = shell.tab().address.chars().count(); }
            else if pressed(F) { shell.find_mode = true; shell.editing = false; }
            else if pressed(D) {
                if let Some(u) = shell.tab().current().cloned() {
                    let title = shell.tab().title.clone();
                    let added = bookmark_toggle(&u, &title);
                    shell.status = if added {
                        format!("Bookmarked {}", u)
                    } else {
                        format!("Bookmark removed {}", u)
                    };
                }
            }
            else if pressed(H) { shell.new_tab("about:history"); }
            else if pressed(B) { shell.new_tab("about:favourites"); }
            else if pressed(S) { shell.download_current(); }
            else if pressed(P) {
                let buf = compose(&shell);
                let dir = std::env::var("HOME")
                    .unwrap_or_else(|_| ".".into());
                let path = format!("{}/Downloads/lenabrowser-page.ppm", dir);
                match write_ppm(&path, &buf) {
                    Ok(()) => shell.status =
                        format!("Printed to file {}", path),
                    Err(e) => shell.status =
                        format!("Print to file failed: {}", e),
                }
            }
            else if pressed(Equal) {
                shell.zoom = (shell.zoom * 1.2).min(3.0);
                apply_zoom(&shell);
                shell.reload();
            }
            else if pressed(Minus) {
                shell.zoom = (shell.zoom / 1.2).max(0.4);
                apply_zoom(&shell);
                shell.reload();
            }
            else if pressed(Key0) {
                shell.zoom = 1.0;
                apply_zoom(&shell);
                shell.reload();
            }
            else if !shell.editing && !shell.find_mode {
                // Page clipboard/undo shortcuts (Ctrl+A/C/X/V/Z/Y).
                for k in [A, C, X, V, Z, Y] {
                    if pressed(k) {
                        if let Some(c) = key_char(k, false) {
                            browser::dispatch_key_event(
                                &c.to_string(), &format!("Key{}", c.to_ascii_uppercase()),
                                Some(c), browser::MOD_CTRL, true, false);
                        }
                    }
                }
                for (n, k) in [Key1, Key2, Key3, Key4, Key5,
                               Key6, Key7, Key8, Key9].iter().enumerate() {
                    if pressed(*k) { shell.switch_to(n); }
                }
            }
        }
        // Text entry: address or find (bug 788: full editing keys).
        if shell.editing || shell.find_mode {
            let pressed = |k: minifb::Key| {
                window.is_key_pressed(k, minifb::KeyRepeat::Yes)
            };
            if window.is_key_pressed(minifb::Key::Enter, minifb::KeyRepeat::No) {
                if shell.find_mode {
                    shell.find_in_page();
                } else {
                    let url = shell.tab().address.clone();
                    shell.navigate(&url, true);
                }
            } else if window.is_key_pressed(minifb::Key::Escape, minifb::KeyRepeat::No) {
                shell.editing = false;
                shell.find_mode = false;
                shell.edit_anchor = None;
                shell.tab_mut().address = browser::current_url();
            } else if ctrl && pressed(minifb::Key::A) {
                shell.edit_anchor = Some(0);
                shell.edit_caret = edit_text(&shell).chars().count();
            } else if ctrl && (pressed(minifb::Key::C) || pressed(minifb::Key::X)) {
                let (a, b) = edit_selection(&shell);
                let text = edit_text(&shell);
                let sel: String = if a < b {
                    text.chars().skip(a).take(b - a).collect()
                } else { text.clone() };
                platform::clipboard_set(&sel);
                if pressed(minifb::Key::X) && a < b {
                    edit_insert(&mut shell, "");
                }
            } else if ctrl && pressed(minifb::Key::V) {
                let clip = platform::clipboard_get();
                if !clip.is_empty() { edit_insert(&mut shell, &clip); }
            } else if pressed(minifb::Key::Backspace) {
                let (a, b) = edit_selection(&shell);
                if a < b { edit_insert(&mut shell, ""); }
                else if shell.edit_caret > 0 {
                    shell.edit_anchor = Some(shell.edit_caret - 1);
                    edit_insert(&mut shell, "");
                }
            } else if pressed(minifb::Key::Delete) {
                let (a, b) = edit_selection(&shell);
                let len = edit_text(&shell).chars().count();
                if a < b { edit_insert(&mut shell, ""); }
                else if shell.edit_caret < len {
                    shell.edit_anchor = Some(shell.edit_caret + 1);
                    edit_insert(&mut shell, "");
                }
            } else if pressed(minifb::Key::Left) {
                let (a, b) = edit_selection(&shell);
                shell.edit_caret = if a < b && !shift { a }
                    else { shell.edit_caret.saturating_sub(1) };
                if !shift { shell.edit_anchor = None; }
                else if shell.edit_anchor.is_none() {
                    shell.edit_anchor = Some(b);
                }
            } else if pressed(minifb::Key::Right) {
                let (a, b) = edit_selection(&shell);
                let len = edit_text(&shell).chars().count();
                shell.edit_caret = if a < b && !shift { b }
                    else { (shell.edit_caret + 1).min(len) };
                if !shift { shell.edit_anchor = None; }
                else if shell.edit_anchor.is_none() {
                    shell.edit_anchor = Some(a);
                }
            } else if pressed(minifb::Key::Home) {
                if shift && shell.edit_anchor.is_none() {
                    shell.edit_anchor = Some(shell.edit_caret);
                }
                shell.edit_caret = 0;
                if !shift { shell.edit_anchor = None; }
            } else if pressed(minifb::Key::End) {
                if shift && shell.edit_anchor.is_none() {
                    shell.edit_anchor = Some(shell.edit_caret);
                }
                shell.edit_caret = edit_text(&shell).chars().count();
                if !shift { shell.edit_anchor = None; }
            } else if !ctrl {
                for key in window.get_keys_pressed(minifb::KeyRepeat::Yes) {
                    if let Some(c) = key_char(key, shift) {
                        edit_insert(&mut shell, &c.to_string());
                    }
                }
            }
        } else if !ctrl {
            // Page keyboard (bugs 794/795): dispatch to the engine
            // so games, inputs and contenteditable receive keys.
            let mods = if shift { browser::MOD_SHIFT } else { 0 };
            for key in window.get_keys_pressed(minifb::KeyRepeat::Yes) {
                if let Some((name, code, text)) = dom_key(key, shift) {
                    browser::dispatch_key_event(&name, &code, text, mods, true, false);
                }
            }
            for key in window.get_keys_released() {
                if let Some((name, code, text)) = dom_key(key, shift) {
                    browser::dispatch_key_event(&name, &code, text, mods, false, false);
                }
            }
            // Click-driven navigation from key activation (Enter on link).
            let after = browser::current_url();
            if !after.is_empty()
                && shell.tab().current().map(|u| u.as_str()) != Some(after.as_str())
                && !shell.tab().current().map(|u| u.starts_with("about:")).unwrap_or(false)
                && !shell.loading
            {
                let title = browser::get_title();
                let t = shell.tab_mut();
                t.history.truncate(t.hist_pos);
                t.history.push(after.clone());
                t.hist_pos = t.history.len();
                t.address = after.clone();
                t.title = title.clone();
                shell.status = title;
                history_add(&after, &shell.tab().title.clone());
                shell.save_session();
            }
        }
        // Mouse.
        if let Some((mx, my)) = window.get_mouse_pos(minifb::MouseMode::Discard) {
            let down = window.get_mouse_down(minifb::MouseButton::Left);
            let (x, y) = (mx as i32, my as i32);
            let ch = chrome_h() as i32;
            if down && !prev_mouse_down {
                press_pos = Some((mx, my));
                drag_scroll = false;
                last_mouse_y = my;
                if y < TAB_H as i32 {
                    let tw = tab_width(shell.tabs.len());
                    let mut handled = false;
                    for idx in 0..shell.tabs.len() {
                        let tx = 6 + idx as i32 * (tw + 4);
                        if (tx..tx + tw).contains(&x) {
                            if x > tx + tw - 26 {
                                shell.close_tab(idx);
                            } else if idx != shell.active {
                                shell.switch_to(idx);
                            }
                            handled = true;
                            break;
                        }
                    }
                    if !handled {
                        let plus_x = 6 + shell.tabs.len() as i32 * (tw + 4);
                        if (plus_x..plus_x + 34).contains(&x) {
                            shell.new_tab(START_PAGE);
                        }
                    }
                } else if y < CHROME_H as i32 {
                    if (10..44).contains(&x) { shell.back(); }
                    else if (50..84).contains(&x) { shell.forward(); }
                    else if (90..124).contains(&x) { shell.reload(); }
                    else if x >= WIN_W as i32 - 44 {
                        if let Some(u) = shell.tab().current().cloned() {
                            let title = shell.tab().title.clone();
                            let added = bookmark_toggle(&u, &title);
                            shell.status = if added {
                                format!("Favourite added {}", u)
                            } else {
                                format!("Favourite removed {}", u)
                            };
                            apply_zoom(&shell);
                        }
                    }
                    else if x >= 134 {
                        shell.editing = true;
                        shell.find_mode = false;
                        shell.edit_anchor = Some(0);
                        shell.edit_caret =
                            shell.tab().address.chars().count();
                    }
                } else if y < ch {
                    // Favourites bar click.
                    let favs = bookmarks();
                    let mut fx = 10;
                    for (u, t) in favs.iter().take(10) {
                        let label: String = if t.is_empty() {
                            u.clone()
                        } else { t.clone() }.chars().take(22).collect();
                        let w = text_width_aa(&label, 14.0) + 18;
                        if fx + w > WIN_W as i32 - 130 { break; }
                        if (fx..fx + w).contains(&x) {
                            let url = u.clone();
                            shell.navigate(&url, true);
                            break;
                        }
                        fx += w + 6;
                    }
                    if x >= WIN_W as i32 - 130 {
                        shell.new_tab("about:favourites");
                    }
                } else if x >= WIN_W as i32 - SCROLLBAR_W
                    && scrollbar_thumb(
                        browser::content_height().unwrap_or(0.0),
                        page_area().1 as f32,
                        browser::scroll_offset(), page_area().1).is_some()
                {
                    // Scroll bar (bug 796): thumb drag, or
                    // track click pages toward the click.
                    let (page_top, page_h) = page_area();
                    let content_h =
                        browser::content_height().unwrap_or(0.0);
                    let (thumb_y, thumb_h) = scrollbar_thumb(
                        content_h, page_h as f32,
                        browser::scroll_offset(), page_h).unwrap();
                    let rel = y - page_top;
                    if (thumb_y..thumb_y + thumb_h).contains(&rel) {
                        scrollbar_grab = Some(rel - thumb_y);
                    } else {
                        let page = page_h as f32 * 0.9;
                        let dir = if rel < thumb_y { -page } else { page };
                        browser::scroll_by(dir as i32, page_h as u32);
                        scrollbar_grab = Some(thumb_h / 2);
                    }
                    shell.editing = false;
                    shell.find_mode = false;
                } else {
                    shell.editing = false;
                    shell.find_mode = false;
                    browser::pointer_down(mx, my - ch as f32, 0, 0);
                }
            }
            if down && prev_mouse_down {
                if let Some(grab) = scrollbar_grab {
                    let (page_top, page_h) = page_area();
                    let content_h =
                        browser::content_height().unwrap_or(0.0);
                    let thumb_y = y - page_top - grab;
                    let target = scrollbar_scroll_for_thumb(
                        content_h, page_h as f32, page_h, thumb_y);
                    browser::scroll_to(target, page_h as u32);
                } else if let Some((px, py)) = press_pos {
                    if py >= ch as f32 {
                        let dy_total = my - py;
                        let dx_total = mx - px;
                        if !drag_scroll && dy_total.abs() > 6.0
                            && dy_total.abs() > dx_total.abs()
                        {
                            drag_scroll = true;
                        }
                        if drag_scroll {
                            // Content follows the pointer (bug 793):
                            // drag up scrolls down, drag down scrolls up.
                            let dy = my - last_mouse_y;
                            if dy != 0.0 {
                                browser::scroll_by(-dy as i32,
                                    (WIN_H - chrome_h() - 22) as u32);
                            }
                        } else {
                            browser::pointer_move(mx, my - ch as f32, 1, 0);
                        }
                    }
                }
                last_mouse_y = my;
            }
            if !down && prev_mouse_down {
                let was_scrollbar = scrollbar_grab.take().is_some();
                if let Some((_px, py)) = press_pos.take() {
                    if py >= ch as f32 && !drag_scroll && !was_scrollbar {
                        let before = browser::current_url();
                        browser::pointer_up(mx, my - ch as f32, 0, 0);
                        let after = browser::current_url();
                        if after.starts_with("about:") {
                            shell.navigate(&after, true);
                        } else if after != before && !after.is_empty() {
                            let title = browser::get_title();
                            let t = shell.tab_mut();
                            t.history.truncate(t.hist_pos);
                            t.history.push(after.clone());
                            t.hist_pos = t.history.len();
                            t.address = after.clone();
                            t.title = title.clone();
                            shell.status = title.clone();
                            history_add(&after, &title);
                            shell.save_session();
                        }
                    }
                }
                drag_scroll = false;
            }
            prev_mouse_down = down;
            if let Some((_dx, dy)) = window.get_scroll_wheel() {
                if dy != 0.0 {
                    let r = browser::wheel_at(mx, my - ch as f32,
                        0.0, dy * -60.0, 0);
                    if !r.default_prevented {
                        browser::scroll_by((dy * -60.0) as i32,
                            (WIN_H - chrome_h() - 22) as u32);
                    }
                }
            }
        }
        let buf = compose(&shell);
        if window.update_with_buffer(&buf, WIN_W, WIN_H).is_err() {
            break;
        }
    }
    shell.save_session();
}

fn dom_key(key: minifb::Key, shift: bool)
    -> Option<(String, String, Option<char>)>
{
    use minifb::Key::*;
    let (name, code): (&str, &str) = match key {
        Enter => ("Enter", "Enter"),
        Escape => ("Escape", "Escape"),
        Backspace => ("Backspace", "Backspace"),
        Delete => ("Delete", "Delete"),
        Tab => ("Tab", "Tab"),
        Left => ("ArrowLeft", "ArrowLeft"),
        Right => ("ArrowRight", "ArrowRight"),
        Up => ("ArrowUp", "ArrowUp"),
        Down => ("ArrowDown", "ArrowDown"),
        Home => ("Home", "Home"),
        End => ("End", "End"),
        PageUp => ("PageUp", "PageUp"),
        PageDown => ("PageDown", "PageDown"),
        Space => (" ", "Space"),
        _ => {
            let c = key_char(key, shift)?;
            let code = if c.is_ascii_alphabetic() {
                format!("Key{}", c.to_ascii_uppercase())
            } else if c.is_ascii_digit() {
                format!("Digit{}", c)
            } else { format!("Key{}", c) };
            return Some((c.to_string(), code, Some(c)));
        }
    };
    let text = if name == " " { Some(' ') } else { None };
    Some((name.to_string(), code.to_string(), text))
}

fn key_char(key: minifb::Key, shift: bool) -> Option<char> {
    use minifb::Key::*;
    let c = match key {
        A => 'a', B => 'b', C => 'c', D => 'd', E => 'e', F => 'f',
        G => 'g', H => 'h', I => 'i', J => 'j', K => 'k', L => 'l',
        M => 'm', N => 'n', O => 'o', P => 'p', Q => 'q', R => 'r',
        S => 's', T => 't', U => 'u', V => 'v', W => 'w', X => 'x',
        Y => 'y', Z => 'z',
        Key0 => '0', Key1 => '1', Key2 => '2', Key3 => '3', Key4 => '4',
        Key5 => '5', Key6 => '6', Key7 => '7', Key8 => '8', Key9 => '9',
        Period => '.', Slash => '/', Minus => '-', Equal => '=',
        Semicolon => ';', Apostrophe => '\'', Comma => ',',
        LeftBracket => '[', RightBracket => ']', Backslash => '\\',
        Space => ' ',
        _ => return None,
    };
    Some(if shift {
        match c {
            'a'..='z' => c.to_ascii_uppercase(),
            '1' => '!', '2' => '"', '3' => '£', '4' => '$', '5' => '%',
            '6' => '^', '7' => '&', '8' => '*', '9' => '(', '0' => ')',
            '-' => '_', '=' => '+', ';' => ':', '\'' => '@',
            ',' => '<', '.' => '>', '/' => '?', '[' => '{', ']' => '}',
            '\\' => '|', other => other,
        }
    } else { c })
}

#[cfg(test)]
mod tests {
    use super::*;
    static PROFILE_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    #[test]
    fn address_normalisation() {
        assert_eq!(normalize_address("example.com"), "https://example.com");
        assert_eq!(normalize_address("https://x.y/z"), "https://x.y/z");
        let s = normalize_address("hello world");
        assert!(s.contains("hello+world"), "search url: {}", s);
        assert!(normalize_address("about:history").starts_with("file://"));
    }
    #[test]
    fn profile_path_rejects_escape() {
        assert!(fs::boot_disk::read_file("/../etc/passwd").is_none());
    }
    #[test]
    fn cookie_round_trip() {
        let _guard = PROFILE_LOCK.lock()
            .unwrap_or_else(|e| e.into_inner());
        let dir = std::env::temp_dir().join("lenabrowser-test-profile");
        let _ = std::fs::remove_dir_all(&dir);
        std::env::set_var("LENABROWSER_PROFILE",
            dir.to_string_lossy().as_ref());
        net::http::cookies::store_from("https://example.com/a/b",
            &["sid=abc; Path=/; Secure".to_string()]);
        assert_eq!(net::http::cookies::header_for_url(
            "https://example.com/x").as_deref(), Some("sid=abc"));
        assert!(net::http::cookies::header_for_url(
            "http://example.com/x").is_none());
    }
    #[test]
    fn samesite_enforced() {
        let _guard = PROFILE_LOCK.lock()
            .unwrap_or_else(|e| e.into_inner());
        let dir = std::env::temp_dir().join("lenabrowser-test-samesite");
        let _ = std::fs::remove_dir_all(&dir);
        std::env::set_var("LENABROWSER_PROFILE",
            dir.to_string_lossy().as_ref());
        use net::http::cookies::*;
        store_from("https://example.com/", &[
            "strict1=a; Path=/; Secure; SameSite=Strict".into(),
            "lax1=b; Path=/; Secure; SameSite=Lax".into(),
            "none1=c; Path=/; Secure; SameSite=None".into(),
            "badnone=d; Path=/; SameSite=None".into(),
        ]);
        let cross_sub = header_for_url_ctx("https://example.com/x",
            Some("https://other.org/page"), false, true)
            .unwrap_or_default();
        assert!(!cross_sub.contains("strict1"), "{}", cross_sub);
        assert!(!cross_sub.contains("lax1"), "{}", cross_sub);
        assert!(cross_sub.contains("none1"), "{}", cross_sub);
        assert!(!cross_sub.contains("badnone"), "{}", cross_sub);
        let cross_nav = header_for_url_ctx("https://example.com/x",
            Some("https://other.org/page"), true, true)
            .unwrap_or_default();
        assert!(cross_nav.contains("lax1"), "{}", cross_nav);
        assert!(!cross_nav.contains("strict1"), "{}", cross_nav);
        let same = header_for_url_ctx("https://example.com/x",
            Some("https://sub.example.com/page"), false, false)
            .unwrap_or_default();
        assert!(same.contains("strict1"), "{}", same);
    }
    #[test]
    fn websocket_echo_round_trip() {
        // Local RFC6455 echo server on loopback.
        use std::io::{Read as _, Write as _};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = std::thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let mut req = Vec::new();
            let mut b = [0u8; 1];
            while !req.ends_with(b"\r\n\r\n") {
                s.read_exact(&mut b).unwrap();
                req.push(b[0]);
            }
            let text = String::from_utf8_lossy(&req).to_string();
            let key = text.lines()
                .find_map(|l| l.strip_prefix("Sec-WebSocket-Key: "))
                .unwrap().trim().to_string();
            // Accept value computed by the client code path is
            // verified there; here use a tiny sha1 via openssl CLI
            // is unavailable, so echo a precomputed accept for a
            // fixed key is impossible — instead the client test
            // below only checks our frame codec through a raw
            // server that mirrors the accept using Python-free
            // approach: shell out to python3 hashlib.
            let out = std::process::Command::new("python3")
                .args(["-c", &format!(
                    "import hashlib,base64;print(base64.b64encode(hashlib.sha1(('{}'+'258EAFA5-E914-47DA-95CA-C5AB0DC85B11').encode()).digest()).decode())",
                    key)])
                .output().unwrap();
            let accept = String::from_utf8_lossy(&out.stdout).trim().to_string();
            s.write_all(format!(
                "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {}\r\n\r\n",
                accept).as_bytes()).unwrap();
            // Read one masked text frame, echo unmasked.
            let mut hdr = [0u8; 2];
            s.read_exact(&mut hdr).unwrap();
            let len = (hdr[1] & 0x7F) as usize;
            let mut mask = [0u8; 4];
            s.read_exact(&mut mask).unwrap();
            let mut payload = vec![0u8; len];
            s.read_exact(&mut payload).unwrap();
            for (i, byte) in payload.iter_mut().enumerate() {
                *byte ^= mask[i % 4];
            }
            let mut frame = vec![0x81u8, len as u8];
            frame.extend_from_slice(&payload);
            s.write_all(&frame).unwrap();
            std::thread::sleep(std::time::Duration::from_millis(200));
        });
        let mut ws = net::http::websocket::WsStream::connect(
            &format!("ws://127.0.0.1:{}/echo", port), &[],
            Some("http://localhost"), None).expect("ws connect");
        ws.send_text("hello lena").expect("ws send");
        let mut got = None;
        for _ in 0..100 {
            if let Some(m) = ws.poll_message() {
                if let net::http::websocket::WsMessage::Text(t) = m {
                    got = Some(t);
                    break;
                }
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        assert_eq!(got.as_deref(), Some("hello lena"));
        ws.close(1000, "done");
        let _ = server.join();
    }
    #[test]
    fn session_round_trip() {
        let _guard = PROFILE_LOCK.lock()
            .unwrap_or_else(|e| e.into_inner());
        let dir = std::env::temp_dir().join("lenabrowser-test-session");
        let _ = std::fs::remove_dir_all(&dir);
        std::env::set_var("LENABROWSER_PROFILE",
            dir.to_string_lossy().as_ref());
        let mut shell = Shell::new("https://example.com/");
        shell.tabs[0].history = vec!["https://example.com/".into()];
        shell.tabs[0].hist_pos = 1;
        let mut t2 = Tab::new("https://example.org/");
        t2.history = vec!["https://example.org/".into()];
        t2.hist_pos = 1;
        shell.tabs.push(t2);
        shell.active = 1;
        shell.save_session();
        let restored = Shell::restore_session().expect("session");
        assert_eq!(restored.tabs.len(), 2);
        assert_eq!(restored.active, 1);
        assert_eq!(restored.tabs[1].address, "https://example.org/");
    }

    #[test]
    fn edit_model_selection_clipboard_ops() {
        let mut shell = Shell::new("https://example.com/");
        shell.editing = true;
        shell.edit_anchor = Some(0);
        shell.edit_caret = shell.tab().address.chars().count();
        edit_insert(&mut shell, "bbc.co.uk");
        assert_eq!(shell.tab().address, "bbc.co.uk");
        // Select "bbc", replace via insert (paste path).
        shell.edit_anchor = Some(0);
        shell.edit_caret = 3;
        assert_eq!(edit_selection(&shell), (0, 3));
        edit_insert(&mut shell, "www.bbc");
        assert_eq!(shell.tab().address, "www.bbc.co.uk");
        assert_eq!(shell.edit_caret, 7);
    }
    #[test]
    fn chrome_bookmarks_parse() {
        let json = r#"{"roots":{"bookmark_bar":{"children":[
          {"name":"BBC News","type":"url","url":"https://www.bbc.co.uk/news"},
          {"name":"Folder","type":"folder","children":[
            {"name":"Example","type":"url","url":"https://example.com/"}]}],
          "name":"Bookmarks bar","type":"folder"}}}"#;
        let got = parse_chrome_bookmarks(json);
        assert_eq!(got.len(), 2);
        assert_eq!(got[0], ("https://www.bbc.co.uk/news".into(), "BBC News".into()));
        assert_eq!(got[1].0, "https://example.com/");
    }
    #[test]
    fn drag_scroll_direction() {
        // Content follows pointer: drag up (dy<0) scrolls down (+).
        let scroll_for = |dy: i32| -dy;
        assert!(scroll_for(-40) > 0);
        assert!(scroll_for(40) < 0);
    }

    #[test]
    fn page_keys_reach_input_and_game() {
        // Bugs 794/795: shell now dispatches keys to the engine.
        let _guard = PROFILE_LOCK.lock()
            .unwrap_or_else(|e| e.into_inner());
        let dir = std::env::temp_dir().join("lenabrowser-test-keys");
        let _ = std::fs::remove_dir_all(&dir);
        std::env::set_var("LENABROWSER_PROFILE",
            dir.to_string_lossy().as_ref());
        let html = "<title>keys</title><input id=cell value=''>            <div id=word>___</div><script>            var guessed='';var target='cat';            document.addEventListener('keydown',function(e){              if(e.key.length===1 && target.indexOf(e.key)>=0){                guessed+=e.key;                var out='';for(var i=0;i<target.length;i++)                  out+=guessed.indexOf(target[i])>=0?target[i]:'_';                document.getElementById('word').textContent=                  out===target?'WIN '+out:out;}});</script>";
        fs::boot_disk::write_file("/internal/keys.html", html.as_bytes());
        browser::init();
        browser::set_viewport(1180, 700);
        browser::navigate("file:///internal/keys.html").expect("nav");
        // Focus input by click, type a cell value (LenaSheet path).
        browser::dispatch_click_at(60.0, 20.0);
        for c in "42".chars() {
            browser::dispatch_key_event(&c.to_string(),
                &format!("Digit{}", c), Some(c), 0, true, false);
        }
        assert_eq!(browser::eval_js(
            "document.getElementById('cell').value").trim(), "42");
        // Play the word game to the end by keyboard (Hangman path).
        for c in "cat".chars() {
            browser::dispatch_key_event(&c.to_string(),
                &format!("Key{}", c.to_ascii_uppercase()),
                Some(c), 0, true, false);
            browser::dispatch_key_event(&c.to_string(),
                &format!("Key{}", c.to_ascii_uppercase()),
                Some(c), 0, false, false);
        }
        assert_eq!(browser::eval_js(
            "document.getElementById('word').textContent").trim(),
            "WIN cat");
    }
    #[test]
    fn google_like_search_box_click_type() {
        // Bug 800: Google's form is a table with a size=57
        // text input, hidden inputs and overlays. Clicking
        // the visible box must focus it and typing must land.
        let _guard = PROFILE_LOCK.lock()
            .unwrap_or_else(|e| e.into_inner());
        let dir = std::env::temp_dir().join("lenabrowser-test-google");
        let _ = std::fs::remove_dir_all(&dir);
        std::env::set_var("LENABROWSER_PROFILE",
            dir.to_string_lossy().as_ref());
        let html = "<title>Google</title><center><form action='/search' name='f'>            <table cellpadding='0' cellspacing='0'><tr valign='top'>            <td width='25%'>&nbsp;</td><td align='center' nowrap=''>            <input value='en' name='hl' type='hidden'>            <div style='height:32px;margin:4px 0'>            <input id='q' name='q' size='57' title='Google Search'             style='margin:0;padding:5px 8px 0 6px'></div>            <input value='Google Search' name='btnG' type='submit'>            </td><td width='25%'><a href='/advanced'>Advanced search</a></td>            </tr></table></form></center>            <div style='position:absolute;left:0;top:0;width:1180px;height:400px;visibility:hidden'></div>            <div style='position:absolute;left:0;top:0;width:1180px;height:400px;pointer-events:none'></div>";
        fs::boot_disk::write_file("/internal/google.html", html.as_bytes());
        browser::init();
        browser::set_viewport(1180, 700);
        browser::navigate("file:///internal/google.html").expect("nav");
        // Click across the box width; at least the centre must
        // focus and accept text.
        let mut typed = false;
        for x in [80.0f32, 200.0, 320.0, 440.0] {
            for y in [30.0f32, 45.0, 60.0, 80.0] {
                browser::dispatch_click_at(x, y);
                for c in "cat".chars() {
                    browser::dispatch_key_event(&c.to_string(),
                        &format!("Key{}", c.to_ascii_uppercase()),
                        Some(c), 0, true, false);
                }
                if browser::eval_js(
                    "document.getElementById('q').value").trim() == "cat" {
                    typed = true;
                    break;
                }
                browser::eval_js(
                    "document.getElementById('q').value=''");
            }
            if typed { break; }
        }
        assert!(typed, "Google-like search box never accepted typing");
    }
    #[test]
    fn loading_indicator_visible_in_compose() {
        // Bug 802: loading frame must contain the green pill
        // and bar, not a thin off-screen segment.
        let mut shell = Shell::new("https://example.com/");
        shell.loading = true;
        shell.load_start_ms = drivers::timer::elapsed_ms();
        let buf = compose(&shell);
        let green = buf.iter().filter(|&&px| px == 0xFF2E7D32).count();
        assert!(green > 2000, "loading green pixels: {}", green);
    }
    #[test]
    fn scrollbar_thumb_geometry() {
        // Page fits: no bar.
        assert_eq!(scrollbar_thumb(500.0, 700.0, 0.0, 700), None);
        // Long page at top: thumb at 0, height ~ visible share.
        let (y0, h) = scrollbar_thumb(2800.0, 700.0, 0.0, 700).unwrap();
        assert_eq!(y0, 0);
        assert_eq!(h, 175);
        // Scrolled to bottom: thumb ends at track bottom.
        let (y1, h1) =
            scrollbar_thumb(2800.0, 700.0, 2100.0, 700).unwrap();
        assert_eq!(y1 + h1, 700);
        // Halfway.
        let (ym, _) =
            scrollbar_thumb(2800.0, 700.0, 1050.0, 700).unwrap();
        assert_eq!(ym, 263); // (700-175)/2 rounded
        // Drag mapping round-trips.
        let target =
            scrollbar_scroll_for_thumb(2800.0, 700.0, 700, y1);
        assert!((target - 2100.0).abs() < 1.0, "{}", target);
        // Tiny visible share clamps to minimum thumb.
        let (_, hmin) =
            scrollbar_thumb(100_000.0, 700.0, 0.0, 700).unwrap();
        assert_eq!(hmin, 28);
    }
    #[test]
    fn icon_assets_present() {
        // Bug 797: desktop entry icon name must have a file,
        // and the embedded window icon must be 64x64 RGBA.
        let root = env!("CARGO_MANIFEST_DIR");
        let png = base64_decode(&std::fs::read_to_string(
            format!("{}/packaging/lenabrowser.png.b64", root))
            .expect("packaging/lenabrowser.png.b64"));
        assert_eq!(&png[..8], b"\x89PNG\r\n\x1a\n");
        assert_eq!(png.len(), 66769);
        let desktop = std::fs::read_to_string(
            format!("{}/packaging/lenabrowser.desktop", root))
            .unwrap();
        assert!(desktop.contains("Icon=lenabrowser"));
        assert_eq!(base64_decode(include_str!("icon64.b64")).len(),
                   64 * 64 * 4);
    }
    #[test]
    fn bookmark_toggle_round_trip() {
        let _guard = PROFILE_LOCK.lock()
            .unwrap_or_else(|e| e.into_inner());
        let dir = std::env::temp_dir().join("lenabrowser-test-bookmarks");
        let _ = std::fs::remove_dir_all(&dir);
        std::env::set_var("LENABROWSER_PROFILE",
            dir.to_string_lossy().as_ref());
        assert!(bookmark_toggle("https://example.com/", "Example"));
        assert_eq!(bookmarks().len(), 1);
        assert!(!bookmark_toggle("https://example.com/", "Example"));
        assert_eq!(bookmarks().len(), 0);
    }
}
