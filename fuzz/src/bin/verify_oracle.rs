//! Persistent stdin/stdout oracle for cross-language differential fuzzing.
//!
//! Commands (1-byte opcode, repeated until EOF):
//! - `0` (verify):
//!   Req: `msg_len(u32) || sig_len(u32) || ctx_len(u32) || pk_len(u32) || msg || sig || ctx || pk`
//!   Resp: `ok(u8)` (`1` = true, `0` = false)
//! - `1` (keygen):
//!   Req: `seed(48) || structure(2)`
//!   Resp: `status(u8)` (`0` = ok, `1` = err), followed on ok by `secret(82) || public(48)`
//! - `2` (sign):
//!   Req: `sk(82) || has_ctr(u8) || [ctr(u64)] || has_rand(u8) || [rand(16)] || msg_len(u32) || ctx_len(u32) || msg || ctx`
//!   Resp: `status(u8)` (`0` = ok, `1` = err), followed on ok by `sig_len(u32) || sig`

use std::io::{self, BufReader, BufWriter, Read, Write};

use shrincs::{SECRET_KEY_SIZE, SEED_SIZE, TreeStructure, keygen, sign, verify};

fn read_u8_or_eof(reader: &mut impl Read) -> io::Result<Option<u8>> {
    let mut buf = [0u8; 1];
    match reader.read(&mut buf)? {
        0 => Ok(None),
        1 => Ok(Some(buf[0])),
        _ => unreachable!(),
    }
}

fn read_u8(reader: &mut impl Read) -> io::Result<u8> {
    let mut buf = [0u8; 1];
    reader.read_exact(&mut buf)?;
    Ok(buf[0])
}

fn read_u32(reader: &mut impl Read) -> io::Result<u32> {
    let mut buf = [0u8; 4];
    reader.read_exact(&mut buf)?;
    Ok(u32::from_be_bytes(buf))
}

fn read_u64(reader: &mut impl Read) -> io::Result<u64> {
    let mut buf = [0u8; 8];
    reader.read_exact(&mut buf)?;
    Ok(u64::from_be_bytes(buf))
}

fn read_array<const N: usize>(reader: &mut impl Read) -> io::Result<[u8; N]> {
    let mut buf = [0u8; N];
    reader.read_exact(&mut buf)?;
    Ok(buf)
}

fn read_vec(reader: &mut impl Read, len: u32) -> io::Result<Vec<u8>> {
    let mut buf = vec![0u8; len as usize];
    reader.read_exact(&mut buf)?;
    Ok(buf)
}

fn main() -> io::Result<()> {
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut reader = BufReader::new(stdin.lock());
    let mut writer = BufWriter::new(stdout.lock());

    while let Some(op) = read_u8_or_eof(&mut reader)? {
        match op {
            0 => {
                let msg_len = read_u32(&mut reader)?;
                let sig_len = read_u32(&mut reader)?;
                let ctx_len = read_u32(&mut reader)?;
                let pk_len = read_u32(&mut reader)?;

                let message = read_vec(&mut reader, msg_len)?;
                let signature = read_vec(&mut reader, sig_len)?;
                let context = read_vec(&mut reader, ctx_len)?;
                let public_key = read_vec(&mut reader, pk_len)?;

                let ok = verify(&message, &signature, &context, &public_key);
                writer.write_all(&[u8::from(ok)])?;
            }
            1 => {
                let seed = read_array::<SEED_SIZE>(&mut reader)?;
                let structure = read_array::<2>(&mut reader)?;
                match TreeStructure::from_bytes(structure).and_then(|s| keygen(&seed, s)) {
                    Ok(pair) => {
                        writer.write_all(&[0])?;
                        writer.write_all(&pair.secret)?;
                        writer.write_all(&pair.public)?;
                    }
                    Err(_) => {
                        writer.write_all(&[1])?;
                    }
                }
            }
            2 => {
                let sk = read_array::<SECRET_KEY_SIZE>(&mut reader)?;
                let has_ctr = read_u8(&mut reader)? != 0;
                let state_ctr = if has_ctr {
                    Some(read_u64(&mut reader)?)
                } else {
                    None
                };
                let has_rand = read_u8(&mut reader)? != 0;
                let opt_rand = if has_rand {
                    Some(read_array::<16>(&mut reader)?)
                } else {
                    None
                };
                let msg_len = read_u32(&mut reader)?;
                let ctx_len = read_u32(&mut reader)?;
                let message = read_vec(&mut reader, msg_len)?;
                let context = read_vec(&mut reader, ctx_len)?;

                match sign(&message, &context, &sk, state_ctr, opt_rand.as_ref()) {
                    Ok(sig) => {
                        writer.write_all(&[0])?;
                        writer.write_all(&(sig.len() as u32).to_be_bytes())?;
                        writer.write_all(&sig)?;
                    }
                    Err(_) => {
                        writer.write_all(&[1])?;
                    }
                }
            }
            other => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("unknown opcode {other}"),
                ));
            }
        }
        writer.flush()?;
    }

    Ok(())
}
