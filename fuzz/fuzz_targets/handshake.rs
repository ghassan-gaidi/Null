#![no_main]

use libfuzzer_sys::fuzz_target;
use null_crypto::{EncryptedMessage, HandshakeInit, HandshakeResponse};

fuzz_target!(|data: &[u8]| {
    let _ = HandshakeInit::decode(data);
    let _ = HandshakeResponse::decode(data);
    let _ = EncryptedMessage::decode(data);
});
