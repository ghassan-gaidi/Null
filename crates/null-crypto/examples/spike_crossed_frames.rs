//! Regression demo: crossed (simultaneous) sends and forged frames.
//!
//! v2 desynced permanently when both peers sent before either decrypted
//! (single shared chain + no local-ephemeral history), and `decrypt`
//! mutated state before the AEAD check so one forged frame killed the next
//! genuine message.
//!
//! v3 fixes both: direction-separated chains, bounded local-ephemeral
//! history selected by `ecdh_hint`, verify-before-mutate, and
//! authenticated Kyber rekey envelopes. See the regression tests in
//! `null-crypto` (`crossed_sends_decrypt_and_heal`,
//! `crossed_bursts_decrypt_in_order`, `forged_frame_does_not_*`).
//!
//! Run: cargo run --locked -p null-crypto --example spike_crossed_frames

use null_crypto::{respond, EncryptedMessage, HandshakeInitiator, KyberKeypair, Session};

const AD: &[u8] = b"alice|bob|2";

fn pair() -> (Session, Session) {
    let kp_b = KyberKeypair::generate();
    let (init, init_msg) = HandshakeInitiator::initiate(&kp_b.ek_bytes()).unwrap();
    let (resp, sess_b, _) = respond(&init_msg, &kp_b).unwrap();
    let sess_a = init.finalize(&resp).unwrap();
    (sess_a, sess_b)
}

fn main() {
    // Control: strict alternation and one-sided bursts work.
    {
        let (mut a, mut b) = pair();
        let m = a.encrypt(b"a1", AD).unwrap();
        assert_eq!(b.decrypt(&m, AD).unwrap(), b"a1");
        let m = b.encrypt(b"b1", AD).unwrap();
        assert_eq!(a.decrypt(&m, AD).unwrap(), b"b1");
    }
    {
        let (mut a, mut b) = pair();
        let sent: Vec<_> = (0..3)
            .map(|i| a.encrypt(format!("a{i}").as_bytes(), AD).unwrap())
            .collect();
        for (i, m) in sent.iter().enumerate() {
            assert_eq!(b.decrypt(m, AD).unwrap(), format!("a{i}").as_bytes());
        }
    }
    println!("control: alternating + one-sided burst OK");

    // Injected garbage frame with the next expected counter: rejected
    // without consuming the counter (verify-before-mutate fix).
    let (mut a, mut b) = pair();
    let genuine = a.encrypt(b"real", AD).unwrap();
    let forged = EncryptedMessage {
        counter: 0,
        kyber_gen: 0,
        ecdh_pub: genuine.ecdh_pub,
        ecdh_hint: genuine.ecdh_hint,
        ciphertext: vec![0u8; 32],
    };
    assert!(b.decrypt(&forged, AD).is_err());
    assert_eq!(b.decrypt(&genuine, AD).unwrap(), b"real");
    println!("injection: forged frame rejected, genuine message still decrypts");

    // Crossed sends: both encrypt before either decrypts (v3 hint/history).
    let (mut a, mut b) = pair();
    let ma = a.encrypt(b"a1", AD).unwrap();
    let mb = b.encrypt(b"b1", AD).unwrap();
    let ra = a.decrypt(&mb, AD);
    let rb = b.decrypt(&ma, AD);
    println!(
        "crossed: A<-b1 {:?}, B<-a1 {:?}",
        ra.as_ref().map(|_| "ok").unwrap_or("ERR"),
        rb.as_ref().map(|_| "ok").unwrap_or("ERR")
    );
    assert!(ra.is_ok() && rb.is_ok(), "crossed sends must decrypt");

    // Does a fresh turn after the crossing heal it?
    let m2 = a.encrypt(b"a2", AD).unwrap();
    let r2 = b.decrypt(&m2, AD);
    println!("after crossing + next turn: {:?}", r2.as_ref().err());
    assert_eq!(r2.unwrap(), b"a2");
}
