#![no_main]

use libfuzzer_sys::fuzz_target;
use null_core::ConnectionString;
use null_session::HandshakeReassembler;
use null_update::UpdateManifest;

fuzz_target!(|data: &[u8]| {
    let _ = UpdateManifest::from_bytes(data);
    // Lossy conversion keeps the parser exercised on arbitrary bytes.
    let s = String::from_utf8_lossy(data);
    let _ = ConnectionString::parse(&s);
    let mut re = HandshakeReassembler::new();
    for chunk in data.chunks(2048) {
        let _ = re.add_raw(chunk);
    }
});
