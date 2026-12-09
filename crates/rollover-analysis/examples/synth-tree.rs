//! Writes a synthetic root file system for performance measurements (docs/PLAN.md M1:
//! "10,000-file synthetic tree in under 10 s on 4 cores"; ARCHITECTURE NFR-3).
//!
//!     cargo run --release -p rollover-analysis --example synth-tree -- DIR [FILES] [ELF]
//!
//! Defaults: 10,000 files of which 2,000 are distinct ELF objects. ELF objects carry
//! 8-512 KiB of read-only data (pseudo-random text with embedded symbol names, so the
//! string scanner has work) and a mix of glibc time32/time64 imports; the other files are
//! 1-16 KiB of text. Content is deterministic, so runs are comparable.

use std::path::Path;

use rollover_elf::synth::SynthElf;

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}

const IMPORTS: [(&str, &str); 8] = [
    ("time", "GLIBC_2.4"),
    ("__time64", "GLIBC_2.34"),
    ("clock_gettime", "GLIBC_2.4"),
    ("__clock_gettime64", "GLIBC_2.34"),
    ("localtime", "GLIBC_2.4"),
    ("stat", "GLIBC_2.33"),
    ("printf", "GLIBC_2.4"),
    ("malloc", "GLIBC_2.4"),
];

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let dir = Path::new(args.get(1).expect("usage: synth-tree DIR [FILES] [ELF]"));
    let files: usize = args.get(2).map_or(10_000, |s| s.parse().expect("FILES"));
    let elfs: usize = args.get(3).map_or(2_000, |s| s.parse().expect("ELF"));
    assert!(elfs <= files);
    let _ = std::fs::remove_dir_all(dir);
    let mut rng = Rng(0x0123_4567_89AB_CDEF);
    let mut bytes = 0u64;
    for i in 0..files {
        let sub = format!("d{:02}/s{:02}", i % 40, (i / 40) % 25);
        let parent = dir.join(&sub);
        std::fs::create_dir_all(&parent).unwrap();
        let data = if i < elfs {
            let size = 8 * 1024 + rng.below(504 * 1024) as usize;
            let mut rodata = Vec::with_capacity(size);
            while rodata.len() < size {
                if rng.below(50) == 0 {
                    rodata.extend_from_slice(IMPORTS[rng.below(8) as usize].0.as_bytes());
                } else {
                    for _ in 0..(4 + rng.below(40)) {
                        rodata.push(b'a' + rng.below(26) as u8);
                    }
                }
                rodata.push(0);
            }
            let imports = (0..1 + rng.below(6))
                .map(|_| {
                    let (n, v) = IMPORTS[rng.below(8) as usize];
                    (
                        n.as_bytes().to_vec(),
                        Some((v.as_bytes().to_vec(), b"libc.so.6".to_vec())),
                    )
                })
                .collect::<std::collections::BTreeMap<_, _>>()
                .into_iter()
                .collect();
            SynthElf {
                imports,
                rodata,
                gnu_hash: i % 2 == 0,
                sections: i % 3 != 0,
                ..SynthElf::default()
            }
            .build()
        } else {
            let size = 1024 + rng.below(15 * 1024) as usize;
            (0..size).map(|_| b' ' + rng.below(90) as u8).collect()
        };
        bytes += data.len() as u64;
        std::fs::write(parent.join(format!("f{i:05}")), data).unwrap();
    }
    println!(
        "wrote {files} files ({elfs} ELF, {} MiB) to {}",
        bytes >> 20,
        dir.display()
    );
}
