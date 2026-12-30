//
//  DPrimeGen.h
//
//  Cryptographic probable-prime testing & generation (FIPS 186-5 / Baillie-PSW).
//
//  Features:
//    - FIPS 186-5 Baillie-PSW primality test: Miller-Rabin with unbiased random
//      witnesses (n_bytes + 8 bytes reduced mod (n - 3)) + Strong Lucas Probable
//      Prime test (Selfridge parameters).
//    - 1024-odd-prime incremental remainder sieve (rem[i] = (rem[i] + 2) % p[i]),
//      eliminating ~92% of random odd composites in L1 cache without syscalls/allocs.
//    - Constant-time Montgomery modular arithmetic + DBigNumHD::ModPowFixed_CT.
//    - GenerateRSAPrime: sets top TWO bits (bit_len - 1 and bit_len - 2) so
//      p * q >= 2.25 * 2^(2k - 2) > 2^(2k - 1), guaranteeing full 2k-bit RSA moduli.
//    - Scaled attempt budget (32 * bit_len for large bit_len) eliminating false
//      exhaustion failures on 4096/8192-bit primes.
//

#pragma once

#include "DConfig.h"
#include "DTypes.h"
#include "Base/DBuffer.h"
#include "Math/BigNum/DBigNumHD.h"

class DAPI DPrimeGen
{
public:
    // FIPS 186-5 Baillie-PSW probable-prime test (Trial division + Miller-Rabin + Strong Lucas).
    //   n:      candidate integer
    //   rounds: number of random MR witness rounds (must be >= 1; capped at 1000)
    // Returns false for n <= 1, composites, or invalid inputs; true for primes.
    static DBool IsProbablePrime(DBigNumHD& n, DInt32 rounds);
    static DBool IsProbablePrime(const DBigNumHD& n, DInt32 rounds);

    // Standalone Strong Lucas Probable Prime test (Selfridge Method A, FIPS 186-5 §B.3.3).
    static DBool IsStrongLucasProbablePrime(const DBigNumHD& n);

    // Baillie-PSW test with FIPS 186-5 recommended MR round count for n's bit length + Strong Lucas.
    static DBool IsBailliePSWPrime(const DBigNumHD& n);

    // Generate an N-bit probable prime (top bit bit_len-1 set, low bit 0 set -> odd).
    //   bit_len: target bit length in [8, 8192]
    //   rounds:  MR rounds (>= 1; internally enforced at minimum safe rounds + Strong Lucas)
    static DBool GenerateProbablePrime(DInt32 bit_len, DInt32 rounds, DBigNumHD& out);
    static DBool GenerateProbablePrime(DInt32 bit_len, DInt32 rounds, DBuffer& outBuf);
    static DBuffer GenerateProbablePrimeBuffer(DInt32 bit_len, DInt32 rounds);

    // Convenience prime generators (top 1 bit set, big-endian (bit_len + 7)/8 bytes).
    static DBool GeneratePrime(DInt32 bit_len, DByte* out);
    static DBuffer GeneratePrime(DInt32 bit_len);

    // RSA prime generators (FIPS 186-5 §A.1.3):
    //   Sets top TWO bits (bit_len - 1 and bit_len - 2, i.e. 0xC0 when byte-aligned) and
    //   verifies gcd(p - 1, 65537) == 1, guaranteeing p * q >= 2^(2*bit_len - 1) (exact 2k-bit modulus).
    //   out receives (bit_len + 7)/8 big-endian bytes.
    static DBool GenerateRSAPrime(DInt32 bit_len, DByte* out);
    static DBuffer GenerateRSAPrime(DInt32 bit_len);
    static DBool GenerateRSAPrime(DInt32 bit_len, DBigNumHD& out, DUInt32 pubExp = 65537u);
};
