use thiserror::{self, Error};

use crate::{
    errors::HasherError,
    zero_bytes::{poseidon::ZERO_BYTES, ZeroBytes},
    Hash, Hasher,
};

#[derive(Debug, Error, PartialEq)]
pub enum PoseidonSyscallError {
    #[error("Invalid parameters.")]
    InvalidParameters,
    #[error("Invalid endianness.")]
    InvalidEndianness,
    #[error("Invalid number of inputs. Maximum allowed is 12.")]
    InvalidNumberOfInputs,
    #[error("Input is an empty slice.")]
    EmptyInput,
    #[error(
        "Invalid length of the input. The length matching the modulus of the prime field is 32."
    )]
    InvalidInputLength,
    #[error("Failed to convert bytest into a prime field element.")]
    BytesToPrimeFieldElement,
    #[error("Input is larger than the modulus of the prime field.")]
    InputLargerThanModulus,
    #[error("Failed to convert a vector of bytes into an array.")]
    VecToArray,
    #[error("Failed to convert the number of inputs from u64 to u8.")]
    U64Tou8,
    #[error("Failed to convert bytes to BigInt")]
    BytesToBigInt,
    #[error("Invalid width. Choose a width between 2 and 16 for 1 to 15 inputs.")]
    InvalidWidthCircom,
    #[error("Unexpected error")]
    Unexpected,
}

impl From<u64> for PoseidonSyscallError {
    fn from(error: u64) -> Self {
        match error {
            1 => PoseidonSyscallError::InvalidParameters,
            2 => PoseidonSyscallError::InvalidEndianness,
            3 => PoseidonSyscallError::InvalidNumberOfInputs,
            4 => PoseidonSyscallError::EmptyInput,
            5 => PoseidonSyscallError::InvalidInputLength,
            6 => PoseidonSyscallError::BytesToPrimeFieldElement,
            7 => PoseidonSyscallError::InputLargerThanModulus,
            8 => PoseidonSyscallError::VecToArray,
            9 => PoseidonSyscallError::U64Tou8,
            10 => PoseidonSyscallError::BytesToBigInt,
            11 => PoseidonSyscallError::InvalidWidthCircom,
            _ => PoseidonSyscallError::Unexpected,
        }
    }
}

impl From<PoseidonSyscallError> for u64 {
    fn from(error: PoseidonSyscallError) -> Self {
        match error {
            PoseidonSyscallError::InvalidParameters => 1,
            PoseidonSyscallError::InvalidEndianness => 2,
            PoseidonSyscallError::InvalidNumberOfInputs => 3,
            PoseidonSyscallError::EmptyInput => 4,
            PoseidonSyscallError::InvalidInputLength => 5,
            PoseidonSyscallError::BytesToPrimeFieldElement => 6,
            PoseidonSyscallError::InputLargerThanModulus => 7,
            PoseidonSyscallError::VecToArray => 8,
            PoseidonSyscallError::U64Tou8 => 9,
            PoseidonSyscallError::BytesToBigInt => 10,
            PoseidonSyscallError::InvalidWidthCircom => 11,
            PoseidonSyscallError::Unexpected => 12,
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct Poseidon;

impl Hasher for Poseidon {
    const ID: u8 = 0;

    fn hash(val: &[u8]) -> Result<Hash, HasherError> {
        Self::hashv(&[val])
    }

    fn hashv(_vals: &[&[u8]]) -> Result<Hash, HasherError> {
        // Perform the calculation inline, calling this from within a program is
        // not supported.
        #[cfg(all(not(target_os = "solana"), feature = "std"))]
        {
            fast_poseidon::hashv_be(_vals)
        }
        #[cfg(all(not(target_os = "solana"), not(feature = "std")))]
        {
            use ark_bn254::Fr;
            use light_poseidon::{Poseidon, PoseidonBytesHasher};

            let mut hasher = Poseidon::<Fr>::new_circom(_vals.len())?;
            let res = hasher.hash_bytes_be(_vals)?;

            Ok(res)
        }
        // Call via a system call to perform the calculation.
        #[cfg(target_os = "solana")]
        {
            use crate::HASH_BYTES;
            for val in _vals {
                if val.len() != 32 {
                    return Err(HasherError::InvalidInputLength(val.len(), 32));
                }
            }
            let mut hash_result = [0; HASH_BYTES];
            let result = unsafe {
                crate::syscalls::sol_poseidon(
                    0, // bn254
                    0, // big-endian
                    _vals as *const _ as *const u8,
                    _vals.len() as u64,
                    &mut hash_result as *mut _ as *mut u8,
                )
            };

            match result {
                0 => Ok(hash_result),
                e => Err(HasherError::from(PoseidonSyscallError::from(e))),
            }
        }
    }

    fn zero_bytes() -> &'static ZeroBytes {
        &ZERO_BYTES
    }
}

#[cfg(all(not(target_os = "solana"), feature = "std"))]
mod fast_poseidon {
    use std::sync::OnceLock;

    use ark_bn254::Fr;
    use ark_ff::{AdditiveGroup, BigInt, Field, PrimeField};
    use light_poseidon::{parameters::bn254_x5, PoseidonError, MAX_X5_LEN};

    use crate::{HasherError, Hash, HASH_BYTES};

    struct SparsePoseidonParams<const T: usize> {
        first_full_ark: Vec<[Fr; T]>,
        second_full_ark: Vec<[Fr; T]>,
        partial_ark: Vec<Fr>,
        mds: [[Fr; T]; T],
        m_init: [[Fr; T]; T],
        sparse_row0: Vec<[Fr; T]>,
        sparse_col0: Vec<[Fr; T]>,
    }

    impl<const T: usize> SparsePoseidonParams<T> {
        fn build() -> Self {
            let params = bn254_x5::get_poseidon_parameters::<Fr>(T as u8)
                .expect("valid BN254 Poseidon width");
            assert_eq!(params.width, T);
            assert_eq!(params.alpha, 5);
            assert_eq!(params.full_rounds % 2, 0);

            let half_rounds = params.full_rounds / 2;
            let partial_rounds = params.partial_rounds;

            let mut mds = [[Fr::ZERO; T]; T];
            for (dst_row, src_row) in mds.iter_mut().zip(params.mds.iter()) {
                dst_row.copy_from_slice(&src_row[..T]);
            }

            let ark_vec = |round: usize| -> [Fr; T] {
                let mut out = [Fr::ZERO; T];
                out.copy_from_slice(&params.ark[round * T..(round + 1) * T]);
                out
            };

            let first_full_ark: Vec<[Fr; T]> = (0..half_rounds).map(&ark_vec).collect();

            // Push partial-round tail constants forward through M so every
            // partial round adds only a single scalar constant to state[0].
            let mut partial_ark = Vec::with_capacity(partial_rounds);
            let mut k = ark_vec(half_rounds);
            for i in 0..partial_rounds {
                partial_ark.push(k[0]);
                let mut tail = k;
                tail[0] = Fr::ZERO;
                let next_c = ark_vec(half_rounds + i + 1);
                for r in 0..T {
                    let mut acc = next_c[r];
                    for c in 1..T {
                        acc += mds[r][c] * tail[c];
                    }
                    k[r] = acc;
                }
            }

            let mut second_full_ark = Vec::with_capacity(half_rounds);
            second_full_ark.push(k);
            for r in 1..half_rounds {
                second_full_ark.push(ark_vec(half_rounds + partial_rounds + r));
            }

            // Factor M backward across partial rounds into M''_i * M'_i where
            // M'_i = diag(1, M_hat) commutes with the partial S-box and folds
            // into the preceding matrix, leaving sparse M''_i (2T - 1 muls).
            let mut sparse_row0 = vec![[Fr::ZERO; T]; partial_rounds];
            let mut sparse_col0 = vec![[Fr::ZERO; T]; partial_rounds];
            let mut m_cur = mds;
            for i in (0..partial_rounds).rev() {
                let mut m_hat = [[Fr::ZERO; T]; T];
                for r in 1..T {
                    for c in 1..T {
                        m_hat[r - 1][c - 1] = m_cur[r][c];
                    }
                }
                let m_hat_inv = invert_submatrix::<T>(&m_hat, T - 1);

                let mut row0 = [Fr::ZERO; T];
                row0[0] = m_cur[0][0];
                for c in 0..(T - 1) {
                    let mut acc = Fr::ZERO;
                    for r in 0..(T - 1) {
                        acc += m_cur[0][r + 1] * m_hat_inv[r][c];
                    }
                    row0[c + 1] = acc;
                }
                sparse_row0[i] = row0;

                let mut col0 = [Fr::ZERO; T];
                for r in 1..T {
                    col0[r] = m_cur[r][0];
                }
                sparse_col0[i] = col0;

                // m_next = diag(1, m_hat) * mds
                let mut m_next = [[Fr::ZERO; T]; T];
                m_next[0] = mds[0];
                for r in 1..T {
                    for c in 0..T {
                        let mut acc = Fr::ZERO;
                        for j in 1..T {
                            acc += m_hat[r - 1][j - 1] * mds[j][c];
                        }
                        m_next[r][c] = acc;
                    }
                }
                m_cur = m_next;
            }

            Self {
                first_full_ark,
                second_full_ark,
                partial_ark,
                mds,
                m_init: m_cur,
                sparse_row0,
                sparse_col0,
            }
        }
    }

    fn invert_submatrix<const T: usize>(mat: &[[Fr; T]; T], n: usize) -> [[Fr; T]; T] {
        let mut a = *mat;
        let mut inv = [[Fr::ZERO; T]; T];
        for (i, row) in inv.iter_mut().enumerate().take(n) {
            row[i] = Fr::ONE;
        }
        for col in 0..n {
            let pivot_row = (col..n)
                .find(|&r| a[r][col] != Fr::ZERO)
                .expect("MDS submatrix is invertible");
            if pivot_row != col {
                a.swap(col, pivot_row);
                inv.swap(col, pivot_row);
            }
            let pivot_inv = a[col][col].inverse().expect("non-zero pivot");
            for c in 0..n {
                a[col][c] *= pivot_inv;
                inv[col][c] *= pivot_inv;
            }
            for r in 0..n {
                if r == col {
                    continue;
                }
                let factor = a[r][col];
                if factor == Fr::ZERO {
                    continue;
                }
                for c in 0..n {
                    let av = a[col][c];
                    let iv = inv[col][c];
                    a[r][c] -= factor * av;
                    inv[r][c] -= factor * iv;
                }
            }
        }
        inv
    }

    #[inline(always)]
    fn sbox5(x: Fr) -> Fr {
        let x2 = x.square();
        let x4 = x2.square();
        x4 * x
    }

    #[inline(always)]
    fn apply_mds<const T: usize>(state: &mut [Fr; T], m: &[[Fr; T]; T]) {
        let prev = *state;
        for i in 0..T {
            state[i] = Fr::sum_of_products(&prev, &m[i]);
        }
    }

    #[inline(always)]
    fn parse_be_field(bytes: &[u8]) -> Result<Fr, PoseidonError> {
        let arr: &[u8; 32] = bytes.try_into().expect("validated 32-byte slice");
        let limbs = [
            u64::from_be_bytes([
                arr[24], arr[25], arr[26], arr[27], arr[28], arr[29], arr[30], arr[31],
            ]),
            u64::from_be_bytes([
                arr[16], arr[17], arr[18], arr[19], arr[20], arr[21], arr[22], arr[23],
            ]),
            u64::from_be_bytes([
                arr[8], arr[9], arr[10], arr[11], arr[12], arr[13], arr[14], arr[15],
            ]),
            u64::from_be_bytes([
                arr[0], arr[1], arr[2], arr[3], arr[4], arr[5], arr[6], arr[7],
            ]),
        ];
        let bigint = BigInt(limbs);
        if bigint >= Fr::MODULUS {
            return Err(PoseidonError::InputLargerThanModulus);
        }
        Fr::from_bigint(bigint).ok_or(PoseidonError::InputLargerThanModulus)
    }

    #[inline(always)]
    fn field_to_be_bytes(f: Fr) -> Hash {
        let limbs = f.into_bigint().0;
        let mut out = [0u8; HASH_BYTES];
        out[0..8].copy_from_slice(&limbs[3].to_be_bytes());
        out[8..16].copy_from_slice(&limbs[2].to_be_bytes());
        out[16..24].copy_from_slice(&limbs[1].to_be_bytes());
        out[24..32].copy_from_slice(&limbs[0].to_be_bytes());
        out
    }

    #[inline(never)]
    fn hash_width<const T: usize>(
        params: &SparsePoseidonParams<T>,
        vals: &[&[u8]],
    ) -> Result<Hash, PoseidonError> {
        // Validate every slice length before field conversion to match
        // light-poseidon error precedence.
        for val in vals {
            if val.is_empty() {
                return Err(PoseidonError::EmptyInput);
            }
            if val.len() != HASH_BYTES {
                return Err(PoseidonError::InvalidInputLength {
                    len: val.len(),
                    modulus_bytes_len: HASH_BYTES,
                });
            }
        }
        let mut state = [Fr::ZERO; T];
        for (i, val) in vals.iter().enumerate() {
            state[i + 1] = parse_be_field(val)?;
        }

        let half_rounds = params.first_full_ark.len();
        for r in 0..(half_rounds - 1) {
            let ark = &params.first_full_ark[r];
            for j in 0..T {
                state[j] = sbox5(state[j] + ark[j]);
            }
            apply_mds(&mut state, &params.mds);
        }
        {
            let ark = &params.first_full_ark[half_rounds - 1];
            for j in 0..T {
                state[j] = sbox5(state[j] + ark[j]);
            }
            apply_mds(&mut state, &params.m_init);
        }

        for i in 0..params.partial_ark.len() {
            let s0 = sbox5(state[0] + params.partial_ark[i]);
            state[0] = s0;
            let new_s0 = Fr::sum_of_products(&state, &params.sparse_row0[i]);
            let col0 = &params.sparse_col0[i];
            for j in 1..T {
                state[j] += col0[j] * s0;
            }
            state[0] = new_s0;
        }

        for r in 0..(half_rounds - 1) {
            let ark = &params.second_full_ark[r];
            for j in 0..T {
                state[j] = sbox5(state[j] + ark[j]);
            }
            apply_mds(&mut state, &params.mds);
        }
        {
            let ark = &params.second_full_ark[half_rounds - 1];
            for j in 0..T {
                state[j] = sbox5(state[j] + ark[j]);
            }
            let out = Fr::sum_of_products(&state, &params.mds[0]);
            Ok(field_to_be_bytes(out))
        }
    }

    pub(super) fn hashv_be(vals: &[&[u8]]) -> Result<Hash, HasherError> {
        let width = vals.len() + 1;
        if vals.is_empty() || width > MAX_X5_LEN {
            return Err(PoseidonError::InvalidWidthCircom {
                width,
                max_limit: MAX_X5_LEN,
            }
            .into());
        }

        macro_rules! dispatch {
            ($($t:literal),*) => {
                match width {
                    $(
                        $t => {
                            static PARAMS: OnceLock<SparsePoseidonParams<$t>> = OnceLock::new();
                            let params = PARAMS.get_or_init(SparsePoseidonParams::<$t>::build);
                            Ok(hash_width(params, vals)?)
                        }
                    )*
                    _ => unreachable!("width checked above"),
                }
            };
        }

        dispatch!(2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13)
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use crate::{Hasher, Poseidon};
        use light_poseidon::PoseidonBytesHasher;

        #[test]
        fn sparse_poseidon_matches_light_poseidon_for_all_arities() {
            for arity in 1..=12 {
                let mut reference = light_poseidon::Poseidon::<Fr>::new_circom(arity).unwrap();
                for seed in 0u8..16 {
                    let inputs: Vec<[u8; 32]> = (0..arity)
                        .map(|idx| {
                            let mut buf = [0u8; 32];
                            if seed == 0 {
                                // All-zero edge case
                            } else if seed == 1 {
                                // High non-zero bytes below BN254 modulus (0x3064...)
                                buf[0] = 0x2f;
                                buf[1] = (idx as u8).wrapping_mul(17);
                                buf[31] = (idx as u8).wrapping_add(1);
                            } else {
                                for (k, b) in buf.iter_mut().enumerate().skip(1) {
                                    *b = seed
                                        .wrapping_mul(31)
                                        .wrapping_add((idx as u8).wrapping_mul(13))
                                        .wrapping_add((k as u8).wrapping_mul(7));
                                }
                            }
                            buf
                        })
                        .collect();
                    let slices: Vec<&[u8]> = inputs.iter().map(|v| v.as_slice()).collect();
                    let expected = reference.hash_bytes_be(&slices).unwrap();
                    let actual = Poseidon::hashv(&slices).unwrap();
                    assert_eq!(
                        actual, expected,
                        "mismatch for arity={arity}, seed={seed}"
                    );
                }
            }
        }

        #[test]
        fn sparse_poseidon_matches_light_poseidon_errors() {
            assert_eq!(
                Poseidon::hashv(&[]),
                Err(HasherError::Poseidon(PoseidonError::InvalidWidthCircom {
                    width: 1,
                    max_limit: MAX_X5_LEN,
                }))
            );
            let thirteen = [[0u8; 32]; 13];
            let slices: Vec<&[u8]> = thirteen.iter().map(|v| v.as_slice()).collect();
            assert_eq!(
                Poseidon::hashv(&slices),
                Err(HasherError::Poseidon(PoseidonError::InvalidWidthCircom {
                    width: 14,
                    max_limit: MAX_X5_LEN,
                }))
            );
            assert_eq!(
                Poseidon::hashv(&[&[]]),
                Err(HasherError::Poseidon(PoseidonError::EmptyInput))
            );
            assert_eq!(
                Poseidon::hashv(&[&[1u8; 31]]),
                Err(HasherError::Poseidon(PoseidonError::InvalidInputLength {
                    len: 31,
                    modulus_bytes_len: 32,
                }))
            );
            // Input equal to BN254 modulus must be rejected.
            let modulus_be = field_to_be_bytes(Fr::ZERO);
            let _ = modulus_be;
            let mut over_mod = [0xffu8; 32];
            assert_eq!(
                Poseidon::hashv(&[&over_mod]),
                Err(HasherError::Poseidon(PoseidonError::InputLargerThanModulus))
            );
            // Exact modulus
            let m = Fr::MODULUS.0;
            over_mod[0..8].copy_from_slice(&m[3].to_be_bytes());
            over_mod[8..16].copy_from_slice(&m[2].to_be_bytes());
            over_mod[16..24].copy_from_slice(&m[1].to_be_bytes());
            over_mod[24..32].copy_from_slice(&m[0].to_be_bytes());
            assert_eq!(
                Poseidon::hashv(&[&over_mod]),
                Err(HasherError::Poseidon(PoseidonError::InputLargerThanModulus))
            );
            // Length error takes precedence over modulus error, matching light-poseidon.
            assert_eq!(
                Poseidon::hashv(&[&[0xffu8; 32], &[0u8; 31]]),
                Err(HasherError::Poseidon(PoseidonError::InvalidInputLength {
                    len: 31,
                    modulus_bytes_len: 32,
                }))
            );
        }
    }
}
