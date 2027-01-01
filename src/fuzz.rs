//! Parser fuzz harness (slice 10).
//!
//! `--fuzz SECONDS [SEED]`: mutation-fuzz the HTML, CSS
//! and JS parsers in-process with a deterministic PRNG.
//! Seeds are built-in snippets plus tests/*.html when
//! present. A panic or hang is a bug: the failing input is
//! written to fuzz-crash-<n>.bin in the current directory
//! and the run exits non-zero. Clean runs print counts.
//!
//! This is a smoke fuzzer, not coverage-guided; it catches
//! panics/hangs on mutated real markup, which is the
//! failure class that matters for a parser facing the web.

use std::time::{Duration, Instant};

const SEEDS: &[&str] = &[
    "<html><head><title>t</title><style>p{color:red;\
     margin:1px}</style></head><body><p class=a>hello</p>\
     <script>var x=[1,2,3].map(function(v){return v*2});\
     </script></body></html>",
    "<div><span slot=t>x</span><template \
     shadowrootmode=open><slot></slot></template></div>",
    "a{b:c}@media(min-width:100px){d{e:f}}:host(.x){g:h}",
    "function f(a){return a?.b??[1,...a].length} \
     class C extends Object{#x=1;get x(){return this.#x}}",
    "<table><tr><td colspan=2>x<td>y</table><form>\
     <input type=text value=v></form>",
    "async function g(){await Promise.all([1,2]);\
     for await(const v of [3]){yield* [v]}}",
];

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        // xorshift64*
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545F4914F6CDD1D)
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % (n.max(1) as u64)) as usize
    }
}

fn mutate(rng: &mut Rng, input: &[u8]) -> Vec<u8> {
    let mut out = input.to_vec();
    let rounds = 1 + rng.below(8);
    for _ in 0..rounds {
        if out.is_empty() {
            out.push(b'<');
            continue;
        }
        match rng.below(6) {
            0 => {
                // byte flip
                let i = rng.below(out.len());
                out[i] = rng.next() as u8;
            }
            1 => {
                // truncate
                let n = rng.below(out.len());
                out.truncate(n.max(1));
            }
            2 => {
                // duplicate a slice
                let start = rng.below(out.len());
                let len = 1 + rng.below(64.min(out.len() - start));
                let slice: Vec<u8> =
                    out[start..start + len].to_vec();
                let at = rng.below(out.len());
                for (j, b) in slice.iter().enumerate() {
                    out.insert(at + j, *b);
                }
            }
            3 => {
                // insert interesting token
                const TOKENS: &[&[u8]] = &[
                    b"<script>", b"</", b"{{", b"}}", b"/*",
                    b"*/", b"\"", b"'", b"`${", b"<!--",
                    b"\x00\xff", b"shadowrootmode",
                    b"@media", b"url(", b"\\", b"&#x110000;",
                ];
                let tok = TOKENS[rng.below(TOKENS.len())];
                let at = rng.below(out.len());
                for (j, b) in tok.iter().enumerate() {
                    out.insert(at + j, *b);
                }
            }
            4 => {
                // delete a slice
                let start = rng.below(out.len());
                let len = 1 + rng.below(32.min(out.len() - start));
                out.drain(start..start + len);
            }
            _ => {
                // repeat whole input (nesting depth)
                let copy = out.clone();
                out.extend_from_slice(&copy);
                if out.len() > 256 * 1024 {
                    out.truncate(256 * 1024);
                }
            }
        }
    }
    out
}

pub fn run(seconds: u64, seed: u64) -> i32 {
    // Watchdog: run the fuzz loop in a child so a parser
    // hang is killed and reported, not a stuck harness.
    // The child rewrites fuzz-current.bin before each
    // input; on timeout that file is the hanging input.
    if std::env::var_os("LENABROWSER_FUZZ_WORKER").is_none() {
        let exe = match std::env::current_exe() {
            Ok(e) => e,
            Err(_) => return 1,
        };
        let mut child = match std::process::Command::new(exe)
            .args(["--fuzz", &seconds.to_string(),
                   &seed.to_string()])
            .env("LENABROWSER_FUZZ_WORKER", "1")
            .spawn()
        {
            Ok(c) => c,
            Err(e) => {
                eprintln!("fuzz: spawn failed: {}", e);
                return 1;
            }
        };
        let deadline = Instant::now()
            + Duration::from_secs(seconds + 15);
        loop {
            match child.try_wait() {
                Ok(Some(status)) => {
                    return status.code().unwrap_or(1);
                }
                Ok(None) => {
                    if Instant::now() > deadline {
                        let _ = child.kill();
                        let _ = child.wait();
                        let _ = std::fs::copy(
                            "fuzz-current.bin",
                            "fuzz-hang.bin");
                        eprintln!(
                            "fuzz hang: input in fuzz-hang.bin");
                        return 1;
                    }
                    std::thread::sleep(
                        Duration::from_millis(100));
                }
                Err(_) => return 1,
            }
        }
    }
    crate::browser::init();
    let mut corpus: Vec<Vec<u8>> =
        SEEDS.iter().map(|s| s.as_bytes().to_vec()).collect();
    if let Ok(entries) = std::fs::read_dir("tests") {
        for entry in entries.flatten() {
            if entry.path().extension()
                .map(|e| e == "html").unwrap_or(false)
            {
                if let Ok(data) = std::fs::read(entry.path()) {
                    corpus.push(data);
                }
            }
        }
    }
    let mut rng = Rng(seed | 1);
    let deadline = Instant::now() + Duration::from_secs(seconds);
    let mut counts = [0u64; 3];
    let mut crashes = 0u32;
    while Instant::now() < deadline {
        let base = corpus[rng.below(corpus.len())].clone();
        let input = mutate(&mut rng, &base);
        let which = rng.below(3);
        counts[which] += 1;
        let _ = std::fs::write("fuzz-current.bin", &input);
        let text = String::from_utf8_lossy(&input).to_string();
        let result = std::panic::catch_unwind(move || {
            match which {
                0 => {
                    let _ = crate::browser::html::parse(
                        text.as_bytes());
                }
                1 => {
                    let _ = crate::browser::css::parse(&text);
                }
                _ => {
                    let _ = crate::browser::eval_js(&text);
                }
            }
        });
        if result.is_err() {
            crashes += 1;
            let name = format!("fuzz-crash-{}.bin", crashes);
            let _ = std::fs::write(&name, &input);
            eprintln!(
                "fuzz crash: parser {} input written to {}",
                ["html", "css", "js"][which], name
            );
            if crashes >= 5 {
                break;
            }
        }
    }
    std::println!(
        "fuzz done: html={} css={} js={} crashes={}",
        counts[0], counts[1], counts[2], crashes
    );
    if crashes > 0 { 1 } else { 0 }
}
