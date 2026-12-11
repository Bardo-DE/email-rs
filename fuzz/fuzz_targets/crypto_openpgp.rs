#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| email_rs_fuzz::crypto_openpgp(data));
