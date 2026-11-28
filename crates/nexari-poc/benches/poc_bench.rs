#![forbid(unsafe_code)]
//! `Criterion` benchmarks for `NexPlot v1` nonce generation and scoop verification.

use criterion::{Criterion, criterion_group, criterion_main};
use nexari_poc::{
    PlotId, compute_quality, extract_scoop, generate_nonce, scoop_index, verify_scoop,
};
use nexari_primitives::{Hash256, HashDomain};
use std::hint::black_box;

fn bench_poc(c: &mut Criterion) {
    let plot_id = PlotId(Hash256::domain_hash(HashDomain::PlotId, b"bench-plot"));
    let challenge = Hash256::domain_hash(HashDomain::PocChallenge, b"bench-challenge");
    let s_idx = scoop_index(&challenge);
    let nonce_bytes = generate_nonce(plot_id, 0);
    let scoop = extract_scoop(&nonce_bytes, s_idx).expect("scoop");

    c.bench_function("poc_generate_nonce", |b| {
        b.iter(|| black_box(generate_nonce(black_box(plot_id), black_box(1))));
    });
    c.bench_function("poc_extract_scoop", |b| {
        b.iter(|| black_box(extract_scoop(black_box(&nonce_bytes), black_box(s_idx))));
    });
    c.bench_function("poc_verify_scoop", |b| {
        b.iter(|| {
            black_box(verify_scoop(
                black_box(plot_id),
                0,
                s_idx,
                black_box(&scoop),
            ))
        });
    });
    c.bench_function("poc_compute_quality", |b| {
        b.iter(|| black_box(compute_quality(black_box(&challenge), black_box(&scoop))));
    });
}

criterion_group!(benches, bench_poc);
criterion_main!(benches);
