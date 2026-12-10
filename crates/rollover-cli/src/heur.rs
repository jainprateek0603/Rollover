//! Wires the heuristic stage (`rollover-heur`, Capstone) into the analysis.

use std::sync::Arc;

use rollover_analysis::heuristics::{Heuristics, HeuristicsHandle};
use rollover_heur::{Config, Engine, SyscallDef};
use rollover_kb::Kb;
use rollover_model::{HeurFacts, HeurRequest, SyscallAbi};

struct Adapter(Engine);

impl Heuristics for Adapter {
    fn analyse(&self, data: &[u8], req: &HeurRequest) -> HeurFacts {
        self.0.analyse(data, req)
    }
}

/// The engine configured from the knowledge base.
pub fn engine(kb: &Kb) -> Engine {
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
    let constants = kb
        .constants
        .iter()
        .filter(|c| c.group == "ntp")
        .map(|c| {
            let bits = if c.encoding.as_deref() == Some("f64") {
                (c.value as f64).to_bits()
            } else {
                c.value
            };
            (c.key.clone(), bits, c.width)
        })
        .collect();
    Engine::new(Config {
        syscalls,
        legacy_names,
        time64_names,
        constants,
    })
}

pub fn handle(kb: &Kb) -> HeuristicsHandle {
    HeuristicsHandle(Arc::new(Adapter(engine(kb))))
}
