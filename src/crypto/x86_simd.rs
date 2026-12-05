//! Runtime-dispatched x86/x86_64 AES-NI and PCLMULQDQ GHASH acceleration kernels.

/// Compile-time and runtime ISA feature checks plus SIMD vector intrinsics.
#[cfg(target_arch = "x86")]
use std::arch::x86 as arch;
/// Compile-time and runtime ISA feature checks plus SIMD vector intrinsics.
#[cfg(target_arch = "x86_64")]
use std::arch::x86_64 as arch;

/// AES-NI key-schedule expansion limit (`14` rounds for AES-256 + initial whitening key).
const MAX_ROUND_KEYS: usize = 15;

/// Returns `true` when AES-NI and SSE2 instructions are available on the current CPU.
pub(crate) fn has_hw_aes() -> bool
{
    std::arch::is_x86_feature_detected!("aes") && std::arch::is_x86_feature_detected!("sse2")
}

/// Returns `true` when AES-NI, PCLMULQDQ, SSSE3, and SSE2 are available for accelerated AES-GCM.
pub(crate) fn has_hw_aes_gcm() -> bool
{
    has_hw_aes()
        && std::arch::is_x86_feature_detected!("pclmulqdq")
        && std::arch::is_x86_feature_detected!("ssse3")
}

/// Converts row-major `[[u8; 4]; 60]` schedule words into 16-byte SSE round-key registers.
///
/// # Safety
/// Caller must ensure `sse2` is enabled on the current thread and `rounds <= 14`.
#[target_feature(enable = "sse2")]
unsafe fn load_round_keys(round_keys: &[[u8; 4]; 60], rounds: usize) -> [arch::__m128i; MAX_ROUND_KEYS]
{
    let zero = arch::_mm_setzero_si128();
    let mut keys = [zero; MAX_ROUND_KEYS];
    let count = (rounds + 1).min(MAX_ROUND_KEYS);
    for (i, slot) in keys
        .iter_mut()
        .take(count)
        .enumerate()
    {
        let ptr = round_keys[i * 4]
            .as_ptr()
            .cast::<arch::__m128i>();
        // SAFETY: `i * 4 + 4 <= 60` words (`16` bytes contiguous inside `round_keys`); `loadu` needs no alignment.
        *slot = unsafe { arch::_mm_loadu_si128(ptr) };
    }
    keys
}

/// Encrypts one 16-byte register block using loaded AES-NI encryption keys.
///
/// # Safety
/// Caller must ensure `aes` and `sse2` are enabled and `rounds` matches the expanded schedule (`10|12|14`).
#[target_feature(enable = "aes,sse2")]
#[inline]
unsafe fn aes_encrypt_reg(
    keys: &[arch::__m128i; MAX_ROUND_KEYS],
    rounds: usize,
    mut s: arch::__m128i,
) -> arch::__m128i
{
    s = arch::_mm_xor_si128(s, keys[0]);
    for rk in &keys[1..rounds]
    {
        s = arch::_mm_aesenc_si128(s, *rk);
    }
    arch::_mm_aesenclast_si128(s, keys[rounds])
}

/// Encrypts four independent 16-byte blocks in parallel to fill the AES-NI instruction pipeline.
///
/// # Safety
/// Caller must ensure `aes` and `sse2` are enabled and `rounds` matches the expanded schedule (`10|12|14`).
#[target_feature(enable = "aes,sse2")]
#[inline]
unsafe fn aes_encrypt_4regs(
    keys: &[arch::__m128i; MAX_ROUND_KEYS],
    rounds: usize,
    b0: arch::__m128i,
    b1: arch::__m128i,
    b2: arch::__m128i,
    b3: arch::__m128i,
) -> [arch::__m128i; 4]
{
    let k0 = keys[0];
    let mut s0 = arch::_mm_xor_si128(b0, k0);
    let mut s1 = arch::_mm_xor_si128(b1, k0);
    let mut s2 = arch::_mm_xor_si128(b2, k0);
    let mut s3 = arch::_mm_xor_si128(b3, k0);
    for rk in &keys[1..rounds]
    {
        let k = *rk;
        s0 = arch::_mm_aesenc_si128(s0, k);
        s1 = arch::_mm_aesenc_si128(s1, k);
        s2 = arch::_mm_aesenc_si128(s2, k);
        s3 = arch::_mm_aesenc_si128(s3, k);
    }
    let kf = keys[rounds];
    [
        arch::_mm_aesenclast_si128(s0, kf),
        arch::_mm_aesenclast_si128(s1, kf),
        arch::_mm_aesenclast_si128(s2, kf),
        arch::_mm_aesenclast_si128(s3, kf),
    ]
}

/// Encrypts a single 16-byte block with AES-NI hardware instructions.
///
/// # Safety
/// Caller must guarantee `has_hw_aes()` is `true` and `rounds` is `10`, `12`, or `14`.
#[target_feature(enable = "aes,sse2")]
pub(crate) unsafe fn aes_encrypt_block_hw(
    round_keys: &[[u8; 4]; 60],
    rounds: usize,
    block: &[u8; 16],
) -> [u8; 16]
{
    // SAFETY: `sse2` is active on this function; `rounds <= 14`.
    let keys = unsafe { load_round_keys(round_keys, rounds) };
    // SAFETY: `block` points to 16 valid readable bytes; unaligned load is safe.
    let s = unsafe {
        arch::_mm_loadu_si128(
            block
                .as_ptr()
                .cast::<arch::__m128i>(),
        )
    };
    // SAFETY: `aes` and `sse2` are active on this function.
    let out_reg = unsafe { aes_encrypt_reg(&keys, rounds, s) };
    let mut out = [0u8; 16];
    // SAFETY: `out` holds 16 writable bytes; unaligned store is safe.
    unsafe {
        arch::_mm_storeu_si128(
            out.as_mut_ptr()
                .cast::<arch::__m128i>(),
            out_reg,
        )
    };
    out
}

/// Decrypts a single 16-byte block with AES-NI hardware instructions.
///
/// # Safety
/// Caller must guarantee `has_hw_aes()` is `true` and `rounds` is `10`, `12`, or `14`.
#[target_feature(enable = "aes,sse2")]
pub(crate) unsafe fn aes_decrypt_block_hw(
    round_keys: &[[u8; 4]; 60],
    rounds: usize,
    block: &[u8; 16],
) -> [u8; 16]
{
    // SAFETY: `sse2` is active on this function; `rounds <= 14`.
    let keys = unsafe { load_round_keys(round_keys, rounds) };
    // SAFETY: `block` points to 16 valid readable bytes.
    let mut s = unsafe {
        arch::_mm_loadu_si128(
            block
                .as_ptr()
                .cast::<arch::__m128i>(),
        )
    };
    s = arch::_mm_xor_si128(s, keys[rounds]);
    for round in (1..rounds).rev()
    {
        let inv_k = arch::_mm_aesimc_si128(keys[round]);
        s = arch::_mm_aesdec_si128(s, inv_k);
    }
    s = arch::_mm_aesdeclast_si128(s, keys[0]);
    let mut out = [0u8; 16];
    // SAFETY: `out` holds 16 writable bytes.
    unsafe {
        arch::_mm_storeu_si128(
            out.as_mut_ptr()
                .cast::<arch::__m128i>(),
            s,
        )
    };
    out
}

/// Encrypts or decrypts `input` with pipelined 4-block AES-CTR using AES-NI.
///
/// # Safety
/// Caller must guarantee `has_hw_aes()` + `ssse3`? Only `aes` + `sse2` are needed for BE scalar ctr fallback,
/// or `ssse3` for vector bswap. Caller must verify `has_hw_aes_gcm()` or pass `bswap` availability cleanly.
#[target_feature(enable = "aes,sse2,ssse3")]
pub(crate) unsafe fn aes_ctr_crypt_hw(
    round_keys: &[[u8; 4]; 60],
    rounds: usize,
    iv: &[u8; 16],
    input: &[u8],
) -> Vec<u8>
{
    // SAFETY: `sse2` is enabled.
    let keys = unsafe { load_round_keys(round_keys, rounds) };
    let mut ctr_val = u128::from_be_bytes(*iv);
    let mut out = vec![0u8; input.len()];
    let mut offset = 0usize;

    while offset + 64 <= input.len()
    {
        let c0 = ctr_val.to_be_bytes();
        let c1 = ctr_val
            .wrapping_add(1)
            .to_be_bytes();
        let c2 = ctr_val
            .wrapping_add(2)
            .to_be_bytes();
        let c3 = ctr_val
            .wrapping_add(3)
            .to_be_bytes();
        ctr_val = ctr_val.wrapping_add(4);

        // SAFETY: all slices are 16 valid bytes inside `c*` and `input`/`out` bounds checked above.
        unsafe {
            let ks = aes_encrypt_4regs(
                &keys,
                rounds,
                arch::_mm_loadu_si128(
                    c0.as_ptr()
                        .cast(),
                ),
                arch::_mm_loadu_si128(
                    c1.as_ptr()
                        .cast(),
                ),
                arch::_mm_loadu_si128(
                    c2.as_ptr()
                        .cast(),
                ),
                arch::_mm_loadu_si128(
                    c3.as_ptr()
                        .cast(),
                ),
            );
            for (blk_idx, &kreg) in ks
                .iter()
                .enumerate()
            {
                let off = offset + blk_idx * 16;
                let pin = arch::_mm_loadu_si128(
                    input[off..]
                        .as_ptr()
                        .cast(),
                );
                arch::_mm_storeu_si128(
                    out[off..]
                        .as_mut_ptr()
                        .cast(),
                    arch::_mm_xor_si128(pin, kreg),
                );
            }
        }
        offset += 64;
    }

    while offset < input.len()
    {
        let cb = ctr_val.to_be_bytes();
        ctr_val = ctr_val.wrapping_add(1);
        // SAFETY: `cb` is 16 bytes and `aes,sse2` are active.
        let kreg = unsafe {
            aes_encrypt_reg(
                &keys,
                rounds,
                arch::_mm_loadu_si128(
                    cb.as_ptr()
                        .cast(),
                ),
            )
        };
        let mut ks = [0u8; 16];
        // SAFETY: `ks` holds 16 writable bytes.
        unsafe {
            arch::_mm_storeu_si128(
                ks.as_mut_ptr()
                    .cast(),
                kreg,
            )
        };
        let take = (input.len() - offset).min(16);
        for i in 0..take
        {
            out[offset + i] = input[offset + i] ^ ks[i];
        }
        offset += take;
    }
    out
}

/// Returns the 16-byte SSSE3 byte-reversal shuffle mask mapping big-endian wire blocks to reflected form.
#[target_feature(enable = "sse2")]
#[inline]
unsafe fn ghash_bswap_mask() -> arch::__m128i
{
    arch::_mm_set_epi8(0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15)
}

/// Multiplies two byte-swapped (`reflected`) `GF(2^128)` elements modulo `x^128 + x^7 + x^2 + x + 1`.
///
/// # Safety
/// Caller must ensure `pclmulqdq` and `sse2` are enabled on the executing CPU.
#[target_feature(enable = "pclmulqdq,sse2")]
#[inline]
unsafe fn gf128_mul_reflected(a: arch::__m128i, b: arch::__m128i) -> arch::__m128i
{
    let t00 = arch::_mm_clmulepi64_si128::<0x00>(a, b);
    let t01 = arch::_mm_clmulepi64_si128::<0x01>(a, b);
    let t10 = arch::_mm_clmulepi64_si128::<0x10>(a, b);
    let t11 = arch::_mm_clmulepi64_si128::<0x11>(a, b);

    let mid = arch::_mm_xor_si128(t01, t10);
    let mut lo = arch::_mm_xor_si128(t00, arch::_mm_slli_si128::<8>(mid));
    let mut hi = arch::_mm_xor_si128(t11, arch::_mm_srli_si128::<8>(mid));

    // Shift `(hi, lo)` left 1 bit to align `deg 254 -> 255` for big-endian reflected bit positions.
    let lo_c = arch::_mm_srli_epi64::<63>(lo);
    let hi_c = arch::_mm_srli_epi64::<63>(hi);
    lo = arch::_mm_or_si128(arch::_mm_slli_epi64::<1>(lo), arch::_mm_slli_si128::<8>(lo_c));
    hi = arch::_mm_or_si128(
        arch::_mm_slli_epi64::<1>(hi),
        arch::_mm_or_si128(arch::_mm_slli_si128::<8>(hi_c), arch::_mm_srli_si128::<8>(lo_c)),
    );

    // Step 1 reduction: fold low-7 overflow bits into high qword of `lo`.
    let lo_up = arch::_mm_slli_si128::<8>(lo);
    let v = arch::_mm_xor_si128(
        lo,
        arch::_mm_xor_si128(
            arch::_mm_slli_epi64::<63>(lo_up),
            arch::_mm_xor_si128(arch::_mm_slli_epi64::<62>(lo_up), arch::_mm_slli_epi64::<57>(lo_up)),
        ),
    );

    // Step 2 reduction: fold `v` right-shifted by `0, 1, 2, 7` into `hi`.
    let v_hi = arch::_mm_srli_si128::<8>(v);
    let r1 = arch::_mm_or_si128(arch::_mm_srli_epi64::<1>(v), arch::_mm_slli_epi64::<63>(v_hi));
    let r2 = arch::_mm_or_si128(arch::_mm_srli_epi64::<2>(v), arch::_mm_slli_epi64::<62>(v_hi));
    let r7 = arch::_mm_or_si128(arch::_mm_srli_epi64::<7>(v), arch::_mm_slli_epi64::<57>(v_hi));
    arch::_mm_xor_si128(hi, arch::_mm_xor_si128(v, arch::_mm_xor_si128(r1, arch::_mm_xor_si128(r2, r7))))
}

/// Feeds an arbitrary byte slice (zero-padded on partial final block) into reflected GHASH `state`.
#[target_feature(enable = "pclmulqdq,ssse3,sse2")]
#[inline]
unsafe fn ghash_update_hw(
    mut state: arch::__m128i,
    h_ref: arch::__m128i,
    bswap: arch::__m128i,
    data: &[u8],
) -> arch::__m128i
{
    let mut off = 0usize;
    while off + 16 <= data.len()
    {
        // SAFETY: `off + 16 <= data.len()` verified above.
        let blk = unsafe {
            arch::_mm_loadu_si128(
                data[off..]
                    .as_ptr()
                    .cast(),
            )
        };
        state = arch::_mm_xor_si128(state, arch::_mm_shuffle_epi8(blk, bswap));
        // SAFETY: `pclmulqdq,sse2` are active.
        state = unsafe { gf128_mul_reflected(state, h_ref) };
        off += 16;
    }
    if off < data.len()
    {
        let mut padded = [0u8; 16];
        let rem = data.len() - off;
        padded[..rem].copy_from_slice(&data[off..]);
        // SAFETY: `padded` is 16 stack bytes.
        let blk = unsafe {
            arch::_mm_loadu_si128(
                padded
                    .as_ptr()
                    .cast(),
            )
        };
        state = arch::_mm_xor_si128(state, arch::_mm_shuffle_epi8(blk, bswap));
        // SAFETY: `pclmulqdq,sse2` are active.
        state = unsafe { gf128_mul_reflected(state, h_ref) };
    }
    state
}

/// Computes `J0` counter block in big-endian wire form using HW GHASH for non-12-byte IVs.
#[target_feature(enable = "pclmulqdq,ssse3,sse2")]
unsafe fn compute_j0_hw(h_ref: arch::__m128i, bswap: arch::__m128i, iv: &[u8]) -> [u8; 16]
{
    let mut j0 = [0u8; 16];
    if iv.len() == 12
    {
        j0[..12].copy_from_slice(iv);
        j0[15] = 1;
        return j0;
    }
    // SAFETY: `pclmulqdq,ssse3,sse2` active; `iv` is read via bounded slice.
    let mut st = unsafe { ghash_update_hw(arch::_mm_setzero_si128(), h_ref, bswap, iv) };
    let mut len_blk = [0u8; 16];
    len_blk[8..16].copy_from_slice(
        &(iv.len() as u64)
            .wrapping_mul(8)
            .to_be_bytes(),
    );
    // SAFETY: `len_blk` is 16 bytes on stack.
    st = unsafe { ghash_update_hw(st, h_ref, bswap, &len_blk) };
    let st_be = arch::_mm_shuffle_epi8(st, bswap);
    // SAFETY: `j0` holds 16 writable bytes.
    unsafe {
        arch::_mm_storeu_si128(
            j0.as_mut_ptr()
                .cast(),
            st_be,
        )
    };
    j0
}

/// Executes NIST SP 800-38D AES-GCM encryption or decryption using pipelined AES-NI + PCLMULQDQ GHASH.
///
/// # Safety
/// Caller must guarantee `has_hw_aes_gcm()` is `true` and `rounds` is `10`, `12`, or `14`.
#[target_feature(enable = "aes,pclmulqdq,ssse3,sse2")]
pub(crate) unsafe fn aes_gcm_crypt_hw(
    encrypt: bool,
    round_keys: &[[u8; 4]; 60],
    rounds: usize,
    iv: &[u8],
    input: &[u8],
    aad: &[u8],
) -> (Vec<u8>, [u8; 16])
{
    // SAFETY: `aes,pclmulqdq,ssse3,sse2` are enabled on this function.
    unsafe {
        let keys = load_round_keys(round_keys, rounds);
        let bswap = ghash_bswap_mask();

        let h_be = aes_encrypt_reg(&keys, rounds, arch::_mm_setzero_si128());
        let h_ref = arch::_mm_shuffle_epi8(h_be, bswap);

        let j0_bytes = compute_j0_hw(h_ref, bswap, iv);
        let j0_reg = arch::_mm_loadu_si128(
            j0_bytes
                .as_ptr()
                .cast(),
        );
        let base_ectr = aes_encrypt_reg(&keys, rounds, j0_reg);

        let mut ghash = ghash_update_hw(arch::_mm_setzero_si128(), h_ref, bswap, aad);
        let ctr_prefix: [u8; 12] = j0_bytes[..12]
            .try_into()
            .unwrap_or([0u8; 12]);
        let mut ctr32 = u32::from_be_bytes([j0_bytes[12], j0_bytes[13], j0_bytes[14], j0_bytes[15]]);

        let make_ctr = |c32: u32| -> arch::__m128i {
            let mut blk = [0u8; 16];
            blk[..12].copy_from_slice(&ctr_prefix);
            blk[12..16].copy_from_slice(&c32.to_be_bytes());
            arch::_mm_loadu_si128(
                blk.as_ptr()
                    .cast(),
            )
        };

        let mut out = vec![0u8; input.len()];
        let mut off = 0usize;
        while off + 64 <= input.len()
        {
            let b0 = make_ctr(ctr32.wrapping_add(1));
            let b1 = make_ctr(ctr32.wrapping_add(2));
            let b2 = make_ctr(ctr32.wrapping_add(3));
            let b3 = make_ctr(ctr32.wrapping_add(4));
            ctr32 = ctr32.wrapping_add(4);
            let ectrs = aes_encrypt_4regs(&keys, rounds, b0, b1, b2, b3);
            for (k, &ectr) in ectrs
                .iter()
                .enumerate()
            {
                let pos = off + k * 16;
                let pin = arch::_mm_loadu_si128(
                    input[pos..]
                        .as_ptr()
                        .cast(),
                );
                let pout = arch::_mm_xor_si128(pin, ectr);
                arch::_mm_storeu_si128(
                    out[pos..]
                        .as_mut_ptr()
                        .cast(),
                    pout,
                );
                let ct_be = if encrypt { pout } else { pin };
                ghash = arch::_mm_xor_si128(ghash, arch::_mm_shuffle_epi8(ct_be, bswap));
                ghash = gf128_mul_reflected(ghash, h_ref);
            }
            off += 64;
        }

        while off + 16 <= input.len()
        {
            ctr32 = ctr32.wrapping_add(1);
            let ectr = aes_encrypt_reg(&keys, rounds, make_ctr(ctr32));
            let pin = arch::_mm_loadu_si128(
                input[off..]
                    .as_ptr()
                    .cast(),
            );
            let pout = arch::_mm_xor_si128(pin, ectr);
            arch::_mm_storeu_si128(
                out[off..]
                    .as_mut_ptr()
                    .cast(),
                pout,
            );
            let ct_be = if encrypt { pout } else { pin };
            ghash = arch::_mm_xor_si128(ghash, arch::_mm_shuffle_epi8(ct_be, bswap));
            ghash = gf128_mul_reflected(ghash, h_ref);
            off += 16;
        }

        if off < input.len()
        {
            ctr32 = ctr32.wrapping_add(1);
            let ectr = aes_encrypt_reg(&keys, rounds, make_ctr(ctr32));
            let mut ks = [0u8; 16];
            arch::_mm_storeu_si128(
                ks.as_mut_ptr()
                    .cast(),
                ectr,
            );
            let mut ct_pad = [0u8; 16];
            let rem = input.len() - off;
            for i in 0..rem
            {
                let in_b = input[off + i];
                let out_b = in_b ^ ks[i];
                out[off + i] = out_b;
                ct_pad[i] = if encrypt { out_b } else { in_b };
            }
            let ct_be = arch::_mm_loadu_si128(
                ct_pad
                    .as_ptr()
                    .cast(),
            );
            ghash = arch::_mm_xor_si128(ghash, arch::_mm_shuffle_epi8(ct_be, bswap));
            ghash = gf128_mul_reflected(ghash, h_ref);
        }

        let mut len_blk = [0u8; 16];
        len_blk[..8].copy_from_slice(
            &(aad.len() as u64)
                .wrapping_mul(8)
                .to_be_bytes(),
        );
        len_blk[8..16].copy_from_slice(
            &(input.len() as u64)
                .wrapping_mul(8)
                .to_be_bytes(),
        );
        ghash = ghash_update_hw(ghash, h_ref, bswap, &len_blk);

        let gh_be = arch::_mm_shuffle_epi8(ghash, bswap);
        let tag_reg = arch::_mm_xor_si128(base_ectr, gh_be);
        let mut tag = [0u8; 16];
        arch::_mm_storeu_si128(
            tag.as_mut_ptr()
                .cast(),
            tag_reg,
        );
        (out, tag)
    }
}
