#![no_main]

use libfuzzer_sys::fuzz_target;
use null_frame::Frame;

fuzz_target!(|data: &[u8]| {
    let _ = Frame::decode(data);
    let _ = Frame::decode_batch(data);
});
