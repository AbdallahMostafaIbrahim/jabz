//! Cost of one full `/proc` sweep (`Sampler::sample`) on the live system.
//!
//! `cargo bench -p jabz-core --bench sweep`

use criterion::{criterion_group, criterion_main, Criterion};
use jabz_core::snapshot::Sampler;
use std::hint::black_box;

fn sweep(c: &mut Criterion) {
    let mut sampler = Sampler::default();
    let first = sampler.sample().expect("first sweep");
    eprintln!("sweep bench: {} processes visible", first.procs.len());
    c.bench_function("sampler_sweep", |b| {
        b.iter(|| black_box(sampler.sample().expect("sweep")));
    });
    let mut history = jabz_core::history::History::default();
    c.bench_function("sweep_plus_history_and_tree", |b| {
        b.iter(|| {
            let snap = sampler.sample().expect("sweep");
            history.record(&snap);
            let tree = jabz_core::tree::ProcTree::new(&snap.procs);
            black_box(tree.descendants(1).len())
        });
    });
}

criterion_group!(benches, sweep);
criterion_main!(benches);
