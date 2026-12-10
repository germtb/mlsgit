//! AWS Kani symbolic proof for `mlsgit-core`'s Git `pkt-line` codec.
//! Pure cryptographic proofs live in `mlsgit-tcb` (`cargo kani -p mlsgit-tcb`).

use crate::filter::{decode_pkt_line, encode_pkt_line};

#[kani::proof]
#[kani::unwind(12)]
fn verify_pkt_line_roundtrip_and_safety() {
    let payload: [u8; 4] = kani::any();
    let len: usize = kani::any_where(|&n| n <= 4);
    let wire = encode_pkt_line(&payload[..len]).unwrap();
    let (decoded, rest) = decode_pkt_line(&wire).unwrap();
    assert_eq!(decoded.unwrap(), &payload[..len]);
    assert!(rest.is_empty());

    let fuzz_wire: [u8; 6] = kani::any();
    let flen: usize = kani::any_where(|&n| n <= 6);
    let _ = decode_pkt_line(&fuzz_wire[..flen]);
}
