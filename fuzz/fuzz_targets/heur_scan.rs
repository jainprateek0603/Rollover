//! The heuristic stage (rollover-heur: syscall-number scan with Capstone, symbol-level
//! calls, difftime, constants, truncation) on arbitrary bytes: must not panic or hang.
#![no_main]

use std::sync::OnceLock;

use libfuzzer_sys::fuzz_target;
use rollover_heur::{Config, Engine, SyscallDef};
use rollover_model::{HeurRequest, SyscallAbi};

fn engine() -> &'static Engine {
    static E: OnceLock<Engine> = OnceLock::new();
    E.get_or_init(|| {
        let kb = rollover_kb::Kb::embedded().expect("embedded knowledge base");
        let syscalls = kb
            .syscalls
            .iter()
            .map(|t| {
                let defs = t
                    .syscalls
                    .iter()
                    .map(|d| SyscallDef {
                        nr: d.nr,
                        name: d.name.clone(),
                        abi: match d.class.as_str() {
                            "time32" => SyscallAbi::Time32,
                            "time64" => SyscallAbi::Time64,
                            _ => SyscallAbi::Native,
                        },
                    })
                    .collect();
                (t.id.clone(), defs)
            })
            .collect();
        let mut legacy_names = Vec::new();
        let mut time64_names = Vec::new();
        for e in &kb.glibc.entries {
            legacy_names.extend(e.legacy.iter().cloned());
            time64_names.push(e.time64.clone());
        }
        Engine::new(Config {
            syscalls,
            legacy_names,
            time64_names,
            constants: vec![
                ("ntp-unix-offset".into(), 2_208_988_800, 4),
                ("ntp-unix-offset-f64".into(), 2_208_988_800f64.to_bits(), 8),
            ],
        })
    })
}

fuzz_target!(|data: &[u8]| {
    let all = HeurRequest {
        syscalls: true,
        fingerprint: true,
        symbol_calls: true,
        difftime: true,
        constants: true,
        truncation: true,
    };
    let _ = engine().analyse(data, &all);
});
