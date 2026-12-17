//! DudeCT constant-time measurement for Null's own derivation paths.
//!
//! Run locally (release; timing in CI is noise, so this is deliberately not
//! a CI gate):
//!   cargo run --locked --release -p null-crypto --example dudect_derivation
//!
//! Classes differ only in secret content, with every public/length input
//! held fixed: all-zero secret (Left) vs random secret (Right). A large
//! |t| (>5) flags a possible leak in the measured path; a small |t| is one
//! machine's measurement, not a proof.

use dudect_bencher::rand::RngExt;
use dudect_bencher::{ctbench_main, BenchRng, Class, CtRunner};
use null_crypto::{initial_root_key, Session};
use std::cell::RefCell;

fn coin(rng: &mut BenchRng) -> Class {
    if rng.random::<bool>() {
        Class::Left
    } else {
        Class::Right
    }
}

fn bench_initial_root_key(runner: &mut CtRunner, rng: &mut BenchRng) {
    let mut inputs: Vec<([u8; 32], [u8; 32], Class)> = Vec::with_capacity(100_000);
    for _ in 0..100_000 {
        let mut dh3 = [0u8; 32];
        let mut kyber = [0u8; 32];
        let class = coin(rng);
        if matches!(class, Class::Right) {
            rng.fill(&mut dh3);
            rng.fill(&mut kyber);
        }
        inputs.push((dh3, kyber, class));
    }
    for (dh3, kyber, class) in &inputs {
        runner.run_one(*class, || initial_root_key(dh3, kyber));
    }
}

fn bench_encrypt(runner: &mut CtRunner, rng: &mut BenchRng) {
    // Sessions are built outside the timed region (new_from_root runs a
    // Kyber keygen). RefCell gives the Fn() closure interior mutability;
    // this harness is single-threaded.
    let mut right_root = [0u8; 48];
    rng.fill(&mut right_root);
    let left = RefCell::new(Session::new_from_root([0u8; 48]));
    let right = RefCell::new(Session::new_from_root(right_root));
    for _ in 0..20_000 {
        let class = coin(rng);
        let cell = match class {
            Class::Left => &left,
            Class::Right => &right,
        };
        runner.run_one(class, || {
            cell.borrow_mut()
                .encrypt(b"dudect fixed plaintext", b"dudect-fixed-ad")
                .expect("encrypt")
        });
    }
}

ctbench_main!(bench_initial_root_key, bench_encrypt);
