#![no_main]

use libfuzzer_sys::fuzz_target;
use null_group::{TreeCommit, WelcomePkg};

fuzz_target!(|data: &[u8]| {
    let _ = TreeCommit::decode(data);
    let _ = WelcomePkg::decode(data);
});
