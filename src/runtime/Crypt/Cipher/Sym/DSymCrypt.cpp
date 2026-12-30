//
//  DSymCrypt.cpp
//
//  Created by BTCWit Contributors on 20/05/2018 for Dream.
//  Copyright 2018. All rights reserved.
//

#include "DSymCrypt.h"
#include "Base/DMemAlloc.h"
#include "Base/DStdLib.h"
#include "Base/DMisc.h"
#include "Base/DByteOrder.h"
#include "DCPUFeature.h"
#include "DCSPRNG.h"
#include "DSecureCompare.h"
#include "DAESNI.h"
#include "DAESARM.h"

// DES/3DES/RC4/TEA 等弱算法已标 [[deprecated]] 引导外部勿用; 本文件是它们的
// 实现, 内部互调是合法的, 局部静音 -Wdeprecated-declarations (MSVC 走全局 /wd4996).
#if defined(D_CC_CLANG)
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
#elif defined(D_CC_GCC)
#pragma GCC diagnostic ignored "-Wdeprecated-declarations"
#endif

/////////////////////////////////////////////////////////////////////////////////////////////
// DES

#define GET_BIT(array, bit) (array[(int)(bit / 8)] & (0x80 >> (bit % 8)))
#define SET_BIT(array, bit) (array[(int)(bit / 8)] |= (0x80 >> (bit % 8)))
#define CLEAR_BIT(array, bit) (array[(int)(bit / 8)] &= ~(0x80 >> (bit % 8)))

static const DInt32 ip_table[] = { 58, 50, 42, 34, 26, 18, 10, 2, 60, 52, 44, 36, 28, 20, 12, 4,
                                   62, 54, 46, 38, 30, 22, 14, 6, 64, 56, 48, 40, 32, 24, 16, 8,
                                   57, 49, 41, 33, 25, 17, 9,  1, 59, 51, 43, 35, 27, 19, 11, 3,
                                   61, 53, 45, 37, 29, 21, 13, 5, 63, 55, 47, 39, 31, 23, 15, 7 };

static const DInt32 fp_table[] = { 40, 8, 48, 16, 56, 24, 64, 32, 39, 7, 47, 15, 55, 23, 63, 31,
                                   38, 6, 46, 14, 54, 22, 62, 30, 37, 5, 45, 13, 53, 21, 61, 29,
                                   36, 4, 44, 12, 52, 20, 60, 28, 35, 3, 43, 11, 51, 19, 59, 27,
                                   34, 2, 42, 10, 50, 18, 58, 26, 33, 1, 41, 9,  49, 17, 57, 25 };

static const DInt32 pc1_table[] = { 57, 49, 41, 33, 25, 17, 9,  1,  58, 50, 42, 34, 26, 18, 10, 2,  59, 51, 43,
                                    35, 27, 19, 11, 3,  60, 52, 44, 36, 63, 55, 47, 39, 31, 23, 15, 7,  62, 54,
                                    46, 38, 30, 22, 14, 6,  61, 53, 45, 37, 29, 21, 13, 5,  28, 20, 12, 4 };

static const DInt32 pc2_table[] = { 14, 17, 11, 24, 1,  5,  3,  28, 15, 6,  21, 10, 23, 19, 12, 4,
                                    26, 8,  16, 7,  27, 20, 13, 2,  41, 52, 31, 37, 47, 55, 30, 40,
                                    51, 45, 33, 48, 44, 49, 39, 56, 34, 53, 46, 42, 50, 36, 29, 32 };

static const DInt32 expansion_table[] = { 32, 1,  2,  3,  4,  5,  4,  5,  6,  7,  8,  9,  8,  9,  10, 11,
                                          12, 13, 12, 13, 14, 15, 16, 17, 16, 17, 18, 19, 20, 21, 20, 21,
                                          22, 23, 24, 25, 24, 25, 26, 27, 28, 29, 28, 29, 30, 31, 32, 1 };

static const DInt32
    sbox_des[8][64] = { { 14, 0,  4,  15, 13, 7, 1,  4,  2, 14, 15, 2,  11, 13, 8,  1, 3, 10, 10, 6, 6, 12,
                          12, 11, 5,  9,  9,  5, 0,  3,  7, 8,  4,  15, 1,  12, 14, 8, 8, 2,  13, 4, 6, 9,
                          2,  1,  11, 7,  15, 5, 12, 11, 9, 3,  7,  14, 3,  10, 10, 0, 5, 6,  0,  13 },
                        { 15, 3,  1,  13, 8, 4,  14, 7,  6,  15, 11, 2,  3,  8, 4, 14, 9,  12, 7,  0, 2, 1,
                          13, 10, 12, 6,  0, 9,  5,  11, 10, 5,  0,  13, 14, 8, 7, 10, 11, 1,  10, 3, 4, 15,
                          13, 4,  1,  2,  5, 11, 8,  6,  12, 7,  6,  12, 9,  0, 3, 5,  2,  14, 15, 9 },
                        { 10, 13, 0,  7,  9,  0,  14, 9,  6, 3,  3,  4, 15, 6,  5,  10, 1,  2, 13, 8, 12, 5,
                          7,  14, 11, 12, 4,  11, 2,  15, 8, 1,  13, 1, 6,  10, 4,  13, 9,  0, 8,  6, 15, 9,
                          3,  8,  0,  7,  11, 4,  1,  15, 2, 14, 12, 3, 5,  11, 10, 5,  14, 2, 7,  12 },
                        { 7, 13, 13, 8, 14, 11, 3, 5,  0,  6, 6,  15, 9, 0,  10, 3, 1, 4, 2,  7,  8,  2,
                          5, 12, 11, 1, 12, 10, 4, 14, 15, 9, 10, 3,  6, 15, 9,  0, 0, 6, 12, 10, 11, 1,
                          7, 13, 13, 8, 15, 9,  1, 4,  3,  5, 14, 11, 5, 12, 2,  7, 8, 2, 4,  14 },
                        { 2,  14, 12, 11, 4,  2, 1,  12, 7,  4, 10, 7,  11, 13, 6, 1,  8,  5, 5,  0, 3,  15,
                          15, 10, 13, 3,  0,  9, 14, 8,  9,  6, 4,  11, 2,  8,  1, 12, 11, 7, 10, 1, 13, 14,
                          7,  2,  8,  13, 15, 6, 9,  15, 12, 0, 5,  9,  6,  10, 3, 4,  0,  5, 14, 3 },
                        { 12, 10, 1,  15, 10, 4,  15, 2,  9,  7, 2,  12, 6,  9, 8,  5, 0,  6,  13, 1, 3, 13,
                          4,  14, 14, 0,  7,  11, 5,  3,  11, 8, 9,  4,  14, 3, 15, 2, 5,  12, 2,  9, 8, 5,
                          12, 15, 3,  10, 7,  11, 0,  14, 4,  1, 10, 7,  1,  6, 13, 0, 11, 8,  6,  13 },
                        { 4, 13, 11, 0, 2,  11, 14, 7, 15, 4, 0, 9,  8, 1,  13, 10, 3,  14, 12, 3, 9, 5,
                          7, 12, 5,  2, 10, 15, 6,  8, 1,  6, 1, 6,  4, 11, 11, 13, 13, 8,  12, 1, 3, 4,
                          7, 10, 14, 7, 10, 9,  15, 5, 6,  0, 8, 15, 0, 14, 5,  2,  9,  3,  2,  12 },
                        { 13, 1,  2, 15, 8, 13, 4,  8,  6,  10, 15, 3, 11, 7, 1, 4,  10, 12, 9, 5, 3,  6,
                          14, 11, 5, 0,  0, 14, 12, 9,  7,  2,  7,  2, 11, 1, 4, 14, 1,  7,  9, 4, 12, 10,
                          14, 8,  2, 13, 0, 15, 6,  12, 10, 9,  13, 0, 15, 3, 3, 5,  5,  6,  8, 11 } };

static const DInt32 p_table[] = { 16, 7, 20, 21, 29, 12, 28, 17, 1,  15, 23, 26, 5,  18, 31, 10,
                                  2,  8, 24, 14, 32, 27, 3,  9,  19, 13, 30, 6,  22, 11, 4,  25 };

static DVoid d_xor(DByte* target, const DByte* src, DInt32 len)
{
    while (len--)
    {
        *target++ ^= *src++;
    }
}

static DVoid permute(DByte target[], const DByte src[], const DInt32 permute_table[], DInt32 len)
{
    for (DInt32 i = 0; i < len * 8; i++)
    {
        if (GET_BIT(src, (permute_table[i] - 1)))
        {
            SET_BIT(target, i);
        }
        else
        {
            CLEAR_BIT(target, i);
        }
    }
}

static DVoid rol(DByte* target)
{
    DInt32 carry_left, carry_right;

    carry_left = (target[0] & 0x80) >> 3;

    target[0] = (target[0] << 1) | ((target[1] & 0x80) >> 7);
    target[1] = (target[1] << 1) | ((target[2] & 0x80) >> 7);
    target[2] = (target[2] << 1) | ((target[3] & 0x80) >> 7);

    carry_right = (target[3] & 0x08) >> 3;
    target[3] = (DByte)((((target[3] << 1) | ((target[4] & 0x80) >> 7)) & ~0x10) | carry_left);

    target[4] = (target[4] << 1) | ((target[5] & 0x80) >> 7);
    target[5] = (target[5] << 1) | ((target[6] & 0x80) >> 7);
    target[6] = (DByte)((target[6] << 1) | carry_right);
}

static DVoid ror(DByte* target)
{
    DInt32 carry_left, carry_right;

    carry_right = (target[6] & 0x01) << 3;

    target[6] = (target[6] >> 1) | ((target[5] & 0x01) << 7);
    target[5] = (target[5] >> 1) | ((target[4] & 0x01) << 7);
    target[4] = (target[4] >> 1) | ((target[3] & 0x01) << 7);

    carry_left = (target[3] & 0x10) << 3;
    target[3] = (DByte)((((target[3] >> 1) | ((target[2] & 0x01) << 7)) & ~0x08) | carry_right);

    target[2] = (target[2] >> 1) | ((target[1] & 0x01) << 7);
    target[1] = (target[1] >> 1) | ((target[0] & 0x01) << 7);
    target[0] = (DByte)((target[0] >> 1) | carry_left);
}

#define EXPANSION_BLOCK_SIZE 6
#define PC1_KEY_SIZE 7
#define SUBKEY_SIZE 6

static DVoid des_block_operate(const DByte plaintext[DES_BLOCK_SIZE], DByte ciphertext[DES_BLOCK_SIZE],
                               const DByte key[DES_KEY_SIZE], op_type operation)
{
    DByte ip_block[DES_BLOCK_SIZE] = {};
    DByte expansion_block[EXPANSION_BLOCK_SIZE] = {};
    DByte substitution_block[DES_BLOCK_SIZE / 2] = {};
    DByte pbox_target[DES_BLOCK_SIZE / 2] = {};
    DByte recomb_box[DES_BLOCK_SIZE / 2] = {};

    DByte pc1key[PC1_KEY_SIZE] = {};
    DByte subkey[SUBKEY_SIZE] = {};
    DInt32 round;

    permute(ip_block, plaintext, ip_table, DES_BLOCK_SIZE);
    permute(pc1key, key, pc1_table, PC1_KEY_SIZE);
    for (round = 0; round < 16; round++)
    {
        permute(expansion_block, ip_block + 4, expansion_table, 6);

        if (operation == OP_ENCRYPT)
        {
            rol(pc1key);
            if (!(round <= 1 || round == 8 || round == 15))
            {
                rol(pc1key);
            }
        }

        permute(subkey, pc1key, pc2_table, SUBKEY_SIZE);

        if (operation == OP_DECRYPT)
        {
            ror(pc1key);
            if (!(round >= 14 || round == 7 || round == 0))
            {
                ror(pc1key);
            }
        }

        d_xor(expansion_block, subkey, 6);

        DMemZero((DVoid*)substitution_block, DES_BLOCK_SIZE / 2);
        substitution_block[0] = (DByte)(sbox_des[0][(expansion_block[0] & 0xFC) >> 2] << 4);
        substitution_block[0] |= sbox_des[1][(expansion_block[0] & 0x03) << 4 | (expansion_block[1] & 0xF0) >> 4];
        substitution_block[1] =
            (DByte)(sbox_des[2][(expansion_block[1] & 0x0F) << 2 | (expansion_block[2] & 0xC0) >> 6] << 4);
        substitution_block[1] |= sbox_des[3][(expansion_block[2] & 0x3F)];
        substitution_block[2] = (DByte)(sbox_des[4][(expansion_block[3] & 0xFC) >> 2] << 4);
        substitution_block[2] |= sbox_des[5][(expansion_block[3] & 0x03) << 4 | (expansion_block[4] & 0xF0) >> 4];
        substitution_block[3] =
            (DByte)(sbox_des[6][(expansion_block[4] & 0x0F) << 2 | (expansion_block[5] & 0xC0) >> 6] << 4);
        substitution_block[3] |= sbox_des[7][(expansion_block[5] & 0x3F)];

        permute(pbox_target, substitution_block, p_table, DES_BLOCK_SIZE / 2);

        DMemCopy((DVoid*)recomb_box, DES_BLOCK_SIZE / 2, (DVoid*)ip_block, DES_BLOCK_SIZE / 2);
        DMemCopy((DVoid*)ip_block, DES_BLOCK_SIZE / 2, (DVoid*)(ip_block + 4), DES_BLOCK_SIZE / 2);
        d_xor(recomb_box, pbox_target, DES_BLOCK_SIZE / 2);
        DMemCopy((DVoid*)(ip_block + 4), DES_BLOCK_SIZE / 2, (DVoid*)recomb_box, DES_BLOCK_SIZE / 2);
    }

    DMemCopy((DVoid*)recomb_box, DES_BLOCK_SIZE / 2, (DVoid*)ip_block, DES_BLOCK_SIZE / 2);
    DMemCopy((DVoid*)ip_block, DES_BLOCK_SIZE / 2, (DVoid*)(ip_block + 4), DES_BLOCK_SIZE / 2);
    DMemCopy((DVoid*)(ip_block + 4), DES_BLOCK_SIZE / 2, (DVoid*)recomb_box, DES_BLOCK_SIZE / 2);

    permute(ciphertext, ip_block, fp_table, DES_BLOCK_SIZE);

    DSecureZero(ip_block, sizeof(ip_block));
    DSecureZero(expansion_block, sizeof(expansion_block));
    DSecureZero(substitution_block, sizeof(substitution_block));
    DSecureZero(pbox_target, sizeof(pbox_target));
    DSecureZero(recomb_box, sizeof(recomb_box));
    DSecureZero(pc1key, sizeof(pc1key));
    DSecureZero(subkey, sizeof(subkey));
}

static DVoid des_operate(const DByte* input, DInt32 input_len, DByte* output, DByte* iv, const DByte* key,
                         op_type operation, DInt32 triplicate)
{
    if (input_len <= 0 || (input_len % DES_BLOCK_SIZE) != 0 || input == NULL || output == NULL || iv == NULL ||
        key == NULL)
        return;
    if (DSecureCompare::BuffersPartialOverlap(output, input, (DSizeT)input_len)) return;
    DByte input_block[DES_BLOCK_SIZE];

    while (input_len)
    {
        DByte next_iv[DES_BLOCK_SIZE];
        if (operation == OP_DECRYPT)
        {
            DMemCopy(next_iv, DES_BLOCK_SIZE, input, DES_BLOCK_SIZE);
        }
        DMemCopy((DVoid*)input_block, DES_BLOCK_SIZE, (DVoid*)input, DES_BLOCK_SIZE);
        if (operation == OP_ENCRYPT)
        {
            d_xor(input_block, iv, DES_BLOCK_SIZE);
            des_block_operate(input_block, output, key, operation);
            if (triplicate)
            {
                DMemCopy(input_block, DES_BLOCK_SIZE, output, DES_BLOCK_SIZE);
                des_block_operate(input_block, output, key + DES_KEY_SIZE, OP_DECRYPT);
                DMemCopy(input_block, DES_BLOCK_SIZE, output, DES_BLOCK_SIZE);
                des_block_operate(input_block, output, key + (DES_KEY_SIZE * 2), operation);
            }
            DMemCopy(iv, DES_BLOCK_SIZE, output, DES_BLOCK_SIZE);
        }

        if (operation == OP_DECRYPT)
        {
            if (triplicate)
            {
                des_block_operate(input_block, output, key + (DES_KEY_SIZE * 2), operation);
                DMemCopy(input_block, DES_BLOCK_SIZE, output, DES_BLOCK_SIZE);
                des_block_operate(input_block, output, key + DES_KEY_SIZE, OP_ENCRYPT);
                DMemCopy(input_block, DES_BLOCK_SIZE, output, DES_BLOCK_SIZE);
                des_block_operate(input_block, output, key, operation);
            }
            else
            {
                des_block_operate(input_block, output, key, operation);
            }
            d_xor(output, iv, DES_BLOCK_SIZE);
            DMemCopy(iv, DES_BLOCK_SIZE, next_iv, DES_BLOCK_SIZE);
            DSecureZero(next_iv, sizeof(next_iv));
        }

        input += DES_BLOCK_SIZE;
        output += DES_BLOCK_SIZE;
        input_len -= DES_BLOCK_SIZE;
    }
    DSecureZero(input_block, sizeof(input_block));
}

DVoid DSymCrypt::DES_Encrypt(const DByte* plaintext, const DInt32 plaintext_len, DByte* ciphertext, DVoid* iv,
                             const DByte* key)
{
    des_operate(plaintext, plaintext_len, ciphertext, (DByte*)iv, key, OP_ENCRYPT, 0);
}

DVoid DSymCrypt::DES_Decrypt(const DByte* ciphertext, const DInt32 ciphertext_len, DByte* plaintext, DVoid* iv,
                             const DByte* key)
{
    des_operate(ciphertext, ciphertext_len, plaintext, (DByte*)iv, key, OP_DECRYPT, 0);
}

DVoid DSymCrypt::DES3_Encrypt(const DByte* plaintext, const DInt32 plaintext_len, DByte* ciphertext, DVoid* iv,
                              const DByte* key)
{
    des_operate(plaintext, plaintext_len, ciphertext, (DByte*)iv, key, OP_ENCRYPT, 1);
}

DVoid DSymCrypt::DES3_Decrypt(const DByte* ciphertext, const DInt32 ciphertext_len, DByte* plaintext, DVoid* iv,
                              const DByte* key)
{
    des_operate(ciphertext, ciphertext_len, plaintext, (DByte*)iv, key, OP_DECRYPT, 1);
}

//////////////////////////////////////////////////////////////////////////////
// RC2 (RFC 2268) — legacy PKCS#12 interop

static const DByte RC2_PITABLE[256] = {
    0xD9, 0x78, 0xF9, 0xC4, 0x19, 0xDD, 0xB5, 0xED, 0x28, 0xE9, 0xFD, 0x79, 0x4A, 0xA0, 0xD8, 0x9D, 0xC6, 0x7E, 0x37,
    0x83, 0x2B, 0x76, 0x53, 0x8E, 0x62, 0x4C, 0x64, 0x88, 0x44, 0x8B, 0xFB, 0xA2, 0x17, 0x9A, 0x59, 0xF5, 0x87, 0xB3,
    0x4F, 0x13, 0x61, 0x45, 0x6D, 0x8D, 0x09, 0x81, 0x7D, 0x32, 0xBD, 0x8F, 0x40, 0xEB, 0x86, 0xB7, 0x7B, 0x0B, 0xF0,
    0x95, 0x21, 0x22, 0x5C, 0x6B, 0x4E, 0x82, 0x54, 0xD6, 0x65, 0x93, 0xCE, 0x60, 0xB2, 0x1C, 0x73, 0x56, 0xC0, 0x14,
    0xA7, 0x8C, 0xF1, 0xDC, 0x12, 0x75, 0xCA, 0x1F, 0x3B, 0xBE, 0xE4, 0xD1, 0x42, 0x3D, 0xD4, 0x30, 0xA3, 0x3C, 0xB6,
    0x26, 0x6F, 0xBF, 0x0E, 0xDA, 0x46, 0x69, 0x07, 0x57, 0x27, 0xF2, 0x1D, 0x9B, 0xBC, 0x94, 0x43, 0x03, 0xF8, 0x11,
    0xC7, 0xF6, 0x90, 0xEF, 0x3E, 0xE7, 0x06, 0xC3, 0xD5, 0x2F, 0xC8, 0x66, 0x1E, 0xD7, 0x08, 0xE8, 0xEA, 0xDE, 0x80,
    0x52, 0xEE, 0xF7, 0x84, 0xAA, 0x72, 0xAC, 0x35, 0x4D, 0x6A, 0x2A, 0x96, 0x1A, 0xD2, 0x71, 0x5A, 0x15, 0x49, 0x74,
    0x4B, 0x9F, 0xD0, 0x5E, 0x04, 0x18, 0xA4, 0xEC, 0xC2, 0xE0, 0x41, 0x6E, 0x0F, 0x51, 0xCB, 0xCC, 0x24, 0x91, 0xAF,
    0x50, 0xA1, 0xF4, 0x70, 0x39, 0x99, 0x7C, 0x3A, 0x85, 0x23, 0xB8, 0xB4, 0x7A, 0xFC, 0x02, 0x36, 0x5B, 0x25, 0x55,
    0x97, 0x31, 0x2D, 0x5D, 0xFA, 0x98, 0xE3, 0x8A, 0x92, 0xAE, 0x05, 0xDF, 0x29, 0x10, 0x67, 0x6C, 0xBA, 0xC9, 0xD3,
    0x00, 0xE6, 0xCF, 0xE1, 0x9E, 0xA8, 0x2C, 0x63, 0x16, 0x01, 0x3F, 0x58, 0xE2, 0x89, 0xA9, 0x0D, 0x38, 0x34, 0x1B,
    0xAB, 0x33, 0xFF, 0xB0, 0xBB, 0x48, 0x0C, 0x5F, 0xB9, 0xB1, 0xCD, 0x2E, 0xC5, 0xF3, 0xDB, 0x47, 0xE5, 0xA5, 0x9C,
    0x77, 0x0A, 0xA6, 0x20, 0x68, 0xFE, 0x7F, 0xC1, 0xAD,
};

static DBool rc2_expand_key(DByte ks[128], const DByte* key, DInt32 keyLen, DInt32 effectiveBits)
{
    if (ks == NULL || key == NULL || keyLen < 1 || keyLen > 128) return false;
    if (effectiveBits < 1 || effectiveBits > 1024) return false;

    DByte L[128];
    DStdLib::memcpy(L, key, keyLen);
    for (DInt32 i = keyLen; i < 128; i++)
        L[i] = RC2_PITABLE[(L[i - 1] + L[i - keyLen]) & 0xFF];

    DInt32 T8 = (effectiveBits + 7) / 8;
    DByte TM = (DByte)(255 % (1u << (8 + effectiveBits - 8 * T8)));
    L[128 - T8] = RC2_PITABLE[L[128 - T8] & TM];
    for (DInt32 i = 127 - T8; i >= 0; i--)
        L[i] = RC2_PITABLE[L[i + 1] ^ L[i + T8]];

    DStdLib::memcpy(ks, L, 128);
    DSecureZero(L, sizeof(L));
    return true;
}

static DVoid rc2_operate(const DByte* input, DInt32 input_len, DByte* output, const DByte* iv, const DByte ks[128],
                         DBool decrypt)
{
    if (input_len < 8 || (input_len % 8) != 0 || input == NULL || output == NULL || iv == NULL || ks == NULL) return;
    if (DSecureCompare::BuffersPartialOverlap(output, input, (DSizeT)input_len)) return;

    DUInt16 key[64];
    for (DInt32 i = 0; i < 64; i++)
        key[i] = (DUInt16)(ks[2 * i] | (ks[2 * i + 1] << 8));

    static const DUInt32 kRot[4] = { 1, 2, 3, 5 };
    DByte prev[8];
    DMemCopy(prev, 8, iv, 8);
    DByte block[8] = { 0 };
    DUInt32 R[4] = { 0 };

    while (input_len >= 8)
    {
        if (decrypt)
        {
            DByte next_prev[8];
            DMemCopy(next_prev, 8, input, 8);
            DMemCopy(block, 8, input, 8);
            for (DInt32 i = 0; i < 4; i++)
                R[i] = (DUInt32)(block[2 * i] | (block[2 * i + 1] << 8));
            DInt32 j = 63;
            for (DInt32 round = 0; round < 5; round++)
                for (DInt32 i = 3; i >= 0; i--)
                {
                    R[i] = ((R[i] >> kRot[i]) | (R[i] << (16 - kRot[i]))) & 0xFFFF;
                    R[i] =
                        (R[i] - key[j] - (((R[(i + 3) % 4]) & R[(i + 2) % 4]) | ((~R[(i + 3) % 4]) & R[(i + 1) % 4]))) &
                        0xFFFF;
                    j--;
                }
            for (DInt32 i = 3; i >= 0; i--)
                R[i] = (R[i] - key[(R[(i + 3) % 4]) & 63]) & 0xFFFF;
            for (DInt32 round = 0; round < 6; round++)
                for (DInt32 i = 3; i >= 0; i--)
                {
                    R[i] = ((R[i] >> kRot[i]) | (R[i] << (16 - kRot[i]))) & 0xFFFF;
                    R[i] =
                        (R[i] - key[j] - (((R[(i + 3) % 4]) & R[(i + 2) % 4]) | ((~R[(i + 3) % 4]) & R[(i + 1) % 4]))) &
                        0xFFFF;
                    j--;
                }
            for (DInt32 i = 3; i >= 0; i--)
                R[i] = (R[i] - key[(R[(i + 3) % 4]) & 63]) & 0xFFFF;
            for (DInt32 round = 0; round < 5; round++)
                for (DInt32 i = 3; i >= 0; i--)
                {
                    R[i] = ((R[i] >> kRot[i]) | (R[i] << (16 - kRot[i]))) & 0xFFFF;
                    R[i] =
                        (R[i] - key[j] - (((R[(i + 3) % 4]) & R[(i + 2) % 4]) | ((~R[(i + 3) % 4]) & R[(i + 1) % 4]))) &
                        0xFFFF;
                    j--;
                }
            for (DInt32 i = 0; i < 4; i++)
            {
                block[2 * i] = (DByte)R[i];
                block[2 * i + 1] = (DByte)(R[i] >> 8);
            }
            for (DInt32 i = 0; i < 8; i++)
                block[i] ^= prev[i];
            DMemCopy(output, 8, block, 8);
            DMemCopy(prev, 8, next_prev, 8);
            DSecureZero(next_prev, sizeof(next_prev));
        }
        else
        {
            for (DInt32 i = 0; i < 8; i++)
                block[i] = input[i] ^ prev[i];
            for (DInt32 i = 0; i < 4; i++)
                R[i] = (DUInt32)(block[2 * i] | (block[2 * i + 1] << 8));
            DInt32 j = 0;
            for (DInt32 round = 0; round < 5; round++)
                for (DInt32 i = 0; i < 4; i++)
                {
                    R[i] =
                        (R[i] + key[j] + ((R[(i + 3) % 4]) & R[(i + 2) % 4]) + ((~R[(i + 3) % 4]) & R[(i + 1) % 4])) &
                        0xFFFF;
                    R[i] = ((R[i] << kRot[i]) | (R[i] >> (16 - kRot[i]))) & 0xFFFF;
                    j++;
                }
            for (DInt32 i = 0; i < 4; i++)
                R[i] = (R[i] + key[R[(i + 3) % 4] & 63]) & 0xFFFF;
            for (DInt32 round = 0; round < 6; round++)
                for (DInt32 i = 0; i < 4; i++)
                {
                    R[i] =
                        (R[i] + key[j] + ((R[(i + 3) % 4]) & R[(i + 2) % 4]) + ((~R[(i + 3) % 4]) & R[(i + 1) % 4])) &
                        0xFFFF;
                    R[i] = ((R[i] << kRot[i]) | (R[i] >> (16 - kRot[i]))) & 0xFFFF;
                    j++;
                }
            for (DInt32 i = 0; i < 4; i++)
                R[i] = (R[i] + key[R[(i + 3) % 4] & 63]) & 0xFFFF;
            for (DInt32 round = 0; round < 5; round++)
                for (DInt32 i = 0; i < 4; i++)
                {
                    R[i] =
                        (R[i] + key[j] + ((R[(i + 3) % 4]) & R[(i + 2) % 4]) + ((~R[(i + 3) % 4]) & R[(i + 1) % 4])) &
                        0xFFFF;
                    R[i] = ((R[i] << kRot[i]) | (R[i] >> (16 - kRot[i]))) & 0xFFFF;
                    j++;
                }
            for (DInt32 i = 0; i < 4; i++)
            {
                block[2 * i] = (DByte)R[i];
                block[2 * i + 1] = (DByte)(R[i] >> 8);
            }
            DMemCopy(output, 8, block, 8);
            DMemCopy(prev, 8, block, 8);
        }

        input += 8;
        output += 8;
        input_len -= 8;
    }
    DSecureZero(block, sizeof(block));
    DSecureZero(R, sizeof(R));
    DSecureZero(key, sizeof(key));
    DSecureZero(prev, sizeof(prev));
}

DBool DSymCrypt::RC2_SetKey(DByte keySchedule[128], const DByte* key, DInt32 keyLen, DInt32 effectiveBits)
{
    return rc2_expand_key(keySchedule, key, keyLen, effectiveBits);
}

DVoid DSymCrypt::RC2_Encrypt(const DByte* plaintext, const DInt32 plaintext_len, DByte* ciphertext, DVoid* iv,
                             const DByte keySchedule[128])
{
    rc2_operate(plaintext, plaintext_len, ciphertext, (const DByte*)iv, keySchedule, false);
}

DVoid DSymCrypt::RC2_Decrypt(const DByte* ciphertext, const DInt32 ciphertext_len, DByte* plaintext, DVoid* iv,
                             const DByte keySchedule[128])
{
    rc2_operate(ciphertext, ciphertext_len, plaintext, (const DByte*)iv, keySchedule, true);
}

//////////////////////////////////////////////////////////////////////////////
// AES — Constant-Time 2-Block Bitsliced GF(((2^2)^2)^2) Tower-Field Implementation
//
// Zero lookup tables, zero secret-indexed memory accesses, zero data-dependent
// branches. Each DUInt32 bit-slice q[0..7] holds bit b across 32 bytes (two
// independent 16-byte AES blocks in parallel: bits 0..15 = block 0, bits 16..31 = block 1).

namespace
{

static D_FORCE_INLINE DVoid gf4_mul_bs(DUInt32 a0, DUInt32 a1, DUInt32 b0, DUInt32 b1, DUInt32& r0, DUInt32& r1)
{
    DUInt32 p0 = a0 & b0;
    DUInt32 p1 = a1 & b1;
    DUInt32 p2 = (a0 ^ a1) & (b0 ^ b1);
    r0 = p0 ^ p1;
    r1 = p2 ^ p0;
}

static D_FORCE_INLINE DVoid gf16_mul_bs(DUInt32 a0, DUInt32 a1, DUInt32 a2, DUInt32 a3, DUInt32 b0, DUInt32 b1,
                                        DUInt32 b2, DUInt32 b3, DUInt32& r0, DUInt32& r1, DUInt32& r2, DUInt32& r3)
{
    DUInt32 ll0, ll1, hh0, hh1, mm0, mm1;
    gf4_mul_bs(a0, a1, b0, b1, ll0, ll1);
    gf4_mul_bs(a2, a3, b2, b3, hh0, hh1);
    gf4_mul_bs(a0 ^ a2, a1 ^ a3, b0 ^ b2, b1 ^ b3, mm0, mm1);
    r0 = ll0 ^ hh1;
    r1 = ll1 ^ hh0 ^ hh1;
    r2 = mm0 ^ ll0;
    r3 = mm1 ^ ll1;
}

static D_FORCE_INLINE DVoid gf16_inv_bs(DUInt32 a0, DUInt32 a1, DUInt32 a2, DUInt32 a3, DUInt32& r0, DUInt32& r1,
                                        DUInt32& r2, DUInt32& r3)
{
    DUInt32 lh0 = a0 ^ a2;
    DUInt32 lh1 = a1 ^ a3;
    DUInt32 p0, p1;
    gf4_mul_bs(a0, a1, lh0, lh1, p0, p1);
    DUInt32 d0 = p0 ^ a3;
    DUInt32 d1 = p1 ^ a2;
    DUInt32 di0 = d0 ^ d1;
    DUInt32 di1 = d1;
    gf4_mul_bs(di0, di1, lh0, lh1, r0, r1);
    gf4_mul_bs(di0, di1, a2, a3, r2, r3);
}

static D_FORCE_INLINE DVoid gf256_tower_inv_bs(DUInt32 b[8])
{
    DUInt32 l0 = b[0], l1 = b[1], l2 = b[2], l3 = b[3];
    DUInt32 h0 = b[4], h1 = b[5], h2 = b[6], h3 = b[7];
    DUInt32 lh0 = l0 ^ h0, lh1 = l1 ^ h1, lh2 = l2 ^ h2, lh3 = l3 ^ h3;
    DUInt32 p0, p1, p2, p3;
    gf16_mul_bs(l0, l1, l2, l3, lh0, lh1, lh2, lh3, p0, p1, p2, p3);
    // H^2 * NU (NU = 0x8): cols = {0x8, 0x4, 0x7, 0xe}
    DUInt32 d0 = p0 ^ h2;
    DUInt32 d1 = p1 ^ h2 ^ h3;
    DUInt32 d2 = p2 ^ h1 ^ h2 ^ h3;
    DUInt32 d3 = p3 ^ h0 ^ h3;
    DUInt32 di0, di1, di2, di3;
    gf16_inv_bs(d0, d1, d2, d3, di0, di1, di2, di3);
    gf16_mul_bs(di0, di1, di2, di3, lh0, lh1, lh2, lh3, b[0], b[1], b[2], b[3]);
    gf16_mul_bs(di0, di1, di2, di3, h0, h1, h2, h3, b[4], b[5], b[6], b[7]);
}

template <DByte C0, DByte C1, DByte C2, DByte C3, DByte C4, DByte C5, DByte C6, DByte C7, DByte K>
static D_FORCE_INLINE DVoid bs_linear8(DUInt32 q[8])
{
    const DByte cols[8] = { C0, C1, C2, C3, C4, C5, C6, C7 };
    DUInt32 out[8];
    for (DInt32 o = 0; o < 8; o++)
    {
        DUInt32 acc = ((K >> o) & 1) ? 0xFFFFFFFFu : 0u;
        for (DInt32 i = 0; i < 8; i++)
        {
            if ((cols[i] >> o) & 1) acc ^= q[i];
        }
        out[o] = acc;
    }
    for (DInt32 o = 0; o < 8; o++)
        q[o] = out[o];
}

// Constant-time bitsliced AES SubBytes across 32 bytes (2 AES blocks)
static inline DVoid aes_bs_sbox(DUInt32 q[8])
{
    bs_linear8<0x01, 0x41, 0x66, 0x6c, 0x56, 0x9a, 0x58, 0xc4, 0x00>(q);
    gf256_tower_inv_bs(q);
    bs_linear8<0x1f, 0x19, 0xb2, 0x9d, 0x7b, 0xf6, 0x21, 0x1c, 0x63>(q);
}

// Constant-time bitsliced AES InvSubBytes across 32 bytes (2 AES blocks)
static inline DVoid aes_bs_inv_sbox(DUInt32 q[8])
{
    bs_linear8<0x75, 0xf4, 0xf7, 0x4f, 0x38, 0x35, 0xd3, 0xfd, 0x67>(q);
    gf256_tower_inv_bs(q);
    bs_linear8<0x01, 0xbc, 0x5c, 0xb0, 0xf3, 0xe7, 0x03, 0xdf, 0x00>(q);
}

static D_FORCE_INLINE DVoid aes_bs_pack2(const DByte b0[16], const DByte b1[16], DUInt32 q[8])
{
    for (DInt32 bit = 0; bit < 8; bit++)
        q[bit] = 0;
    for (DInt32 idx = 0; idx < 16; idx++)
    {
        DUInt32 v0 = b0[idx];
        DUInt32 v1 = b1[idx];
        for (DInt32 bit = 0; bit < 8; bit++)
            q[bit] |= (((v0 >> bit) & 1u) << idx) | (((v1 >> bit) & 1u) << (16 + idx));
    }
}

static D_FORCE_INLINE DVoid aes_bs_pack1(const DByte b0[16], DUInt32 q[8])
{
    for (DInt32 bit = 0; bit < 8; bit++)
        q[bit] = 0;
    for (DInt32 idx = 0; idx < 16; idx++)
    {
        DUInt32 v0 = b0[idx];
        for (DInt32 bit = 0; bit < 8; bit++)
            q[bit] |= (((v0 >> bit) & 1u) << idx);
    }
}

static D_FORCE_INLINE DVoid aes_bs_unpack2(const DUInt32 q[8], DByte b0[16], DByte b1[16])
{
    for (DInt32 idx = 0; idx < 16; idx++)
    {
        DUInt32 v0 = 0, v1 = 0;
        for (DInt32 bit = 0; bit < 8; bit++)
        {
            v0 |= ((q[bit] >> idx) & 1u) << bit;
            v1 |= ((q[bit] >> (16 + idx)) & 1u) << bit;
        }
        b0[idx] = (DByte)v0;
        b1[idx] = (DByte)v1;
    }
}

static D_FORCE_INLINE DVoid aes_bs_unpack1(const DUInt32 q[8], DByte b0[16])
{
    for (DInt32 idx = 0; idx < 16; idx++)
    {
        DUInt32 v0 = 0;
        for (DInt32 bit = 0; bit < 8; bit++)
            v0 |= ((q[bit] >> idx) & 1u) << bit;
        b0[idx] = (DByte)v0;
    }
}

static D_FORCE_INLINE DVoid aes_bs_shift_rows(DUInt32 q[8])
{
    for (DInt32 b = 0; b < 8; b++)
    {
        DUInt32 v = q[b];
        DUInt32 r0 = v & 0x11111111u;
        DUInt32 r1 = ((v & 0x22202220u) >> 4) | ((v & 0x00020002u) << 12);
        DUInt32 r2 = ((v & 0x44004400u) >> 8) | ((v & 0x00440044u) << 8);
        DUInt32 r3 = ((v & 0x80008000u) >> 12) | ((v & 0x08880888u) << 4);
        q[b] = r0 | r1 | r2 | r3;
    }
}

static D_FORCE_INLINE DVoid aes_bs_inv_shift_rows(DUInt32 q[8])
{
    for (DInt32 b = 0; b < 8; b++)
    {
        DUInt32 v = q[b];
        DUInt32 r0 = v & 0x11111111u;
        DUInt32 r1 = ((v & 0x20002000u) >> 12) | ((v & 0x02220222u) << 4);
        DUInt32 r2 = ((v & 0x44004400u) >> 8) | ((v & 0x00440044u) << 8);
        DUInt32 r3 = ((v & 0x88808880u) >> 4) | ((v & 0x00080008u) << 12);
        q[b] = r0 | r1 | r2 | r3;
    }
}

static D_FORCE_INLINE DUInt32 rot_col1(DUInt32 v)
{
    return ((v >> 1) & 0x77777777u) | ((v & 0x11111111u) << 3);
}
static D_FORCE_INLINE DUInt32 rot_col2(DUInt32 v)
{
    return ((v >> 2) & 0x33333333u) | ((v & 0x33333333u) << 2);
}
static D_FORCE_INLINE DUInt32 rot_col3(DUInt32 v)
{
    return ((v >> 3) & 0x11111111u) | ((v & 0x77777777u) << 1);
}

static D_FORCE_INLINE DVoid aes_bs_xtime(const DUInt32 q[8], DUInt32 xt[8])
{
    xt[0] = q[7];
    xt[1] = q[0] ^ q[7];
    xt[2] = q[1];
    xt[3] = q[2] ^ q[7];
    xt[4] = q[3] ^ q[7];
    xt[5] = q[4];
    xt[6] = q[5];
    xt[7] = q[6];
}

static D_FORCE_INLINE DVoid aes_bs_mix_columns(DUInt32 q[8])
{
    DUInt32 xt[8];
    aes_bs_xtime(q, xt);
    for (DInt32 b = 0; b < 8; b++)
        q[b] = xt[b] ^ rot_col1(xt[b]) ^ rot_col1(q[b]) ^ rot_col2(q[b]) ^ rot_col3(q[b]);
}

static D_FORCE_INLINE DVoid aes_bs_inv_mix_columns(DUInt32 q[8])
{
    DUInt32 q2[8], q4[8], q8[8];
    aes_bs_xtime(q, q2);
    aes_bs_xtime(q2, q4);
    aes_bs_xtime(q4, q8);
    for (DInt32 b = 0; b < 8; b++)
    {
        DUInt32 s0 = q8[b] ^ q4[b] ^ q2[b];
        DUInt32 s1 = rot_col1(q8[b] ^ q2[b] ^ q[b]);
        DUInt32 s2 = rot_col2(q8[b] ^ q4[b] ^ q[b]);
        DUInt32 s3 = rot_col3(q8[b] ^ q[b]);
        q[b] = s0 ^ s1 ^ s2 ^ s3;
    }
}

static DVoid aes_ct_subword(DByte w[4])
{
    DUInt32 q[8] = { 0 };
    for (DInt32 idx = 0; idx < 4; idx++)
    {
        DUInt32 v = w[idx];
        for (DInt32 bit = 0; bit < 8; bit++)
            q[bit] |= (((v >> bit) & 1u) << idx);
    }
    aes_bs_sbox(q);
    for (DInt32 idx = 0; idx < 4; idx++)
    {
        DUInt32 v = 0;
        for (DInt32 bit = 0; bit < 8; bit++)
            v |= ((q[bit] >> idx) & 1u) << bit;
        w[idx] = (DByte)v;
    }
    DSecureZero(q, sizeof(q));
}

static DVoid aes_ct_expand_schedule(const DByte* key, DInt32 keyLen, DInt32& outRounds, DUInt32 swRk[15][8])
{
    DInt32 nk = keyLen >> 2;
    DInt32 nr = nk + 6;
    outRounds = nr;

    DByte W[240];
    DStdLib::memcpy(W, key, (DSizeT)keyLen);
    DByte rcon = 0x01;
    for (DInt32 i = nk; i < 4 * (nr + 1); i++)
    {
        DByte t[4] = { W[(i - 1) * 4 + 0], W[(i - 1) * 4 + 1], W[(i - 1) * 4 + 2], W[(i - 1) * 4 + 3] };
        if ((i % nk) == 0)
        {
            DByte tmp = t[0];
            t[0] = t[1];
            t[1] = t[2];
            t[2] = t[3];
            t[3] = tmp;
            aes_ct_subword(t);
            t[0] ^= rcon;
            rcon = (DByte)((rcon << 1) ^ (0x1Bu & (0u - (DUInt32)(rcon >> 7))));
        }
        else if (nk > 6 && (i % nk) == 4)
        {
            aes_ct_subword(t);
        }
        for (DInt32 j = 0; j < 4; j++)
            W[i * 4 + j] = (DByte)(W[(i - nk) * 4 + j] ^ t[j]);
        DSecureZero(t, sizeof(t));
    }

    for (DInt32 r = 0; r <= nr; r++)
        aes_bs_pack2(W + r * 16, W + r * 16, swRk[r]);

    DSecureZero(W, sizeof(W));
}

static DVoid aes_bs_encrypt_q(DUInt32 q[8], DInt32 rounds, const DUInt32 swRk[15][8])
{
    for (DInt32 b = 0; b < 8; b++)
        q[b] ^= swRk[0][b];
    for (DInt32 r = 1; r < rounds; r++)
    {
        aes_bs_sbox(q);
        aes_bs_shift_rows(q);
        aes_bs_mix_columns(q);
        for (DInt32 b = 0; b < 8; b++)
            q[b] ^= swRk[r][b];
    }
    aes_bs_sbox(q);
    aes_bs_shift_rows(q);
    for (DInt32 b = 0; b < 8; b++)
        q[b] ^= swRk[rounds][b];
}

static DVoid aes_bs_decrypt_q(DUInt32 q[8], DInt32 rounds, const DUInt32 swRk[15][8])
{
    for (DInt32 b = 0; b < 8; b++)
        q[b] ^= swRk[rounds][b];
    for (DInt32 r = rounds - 1; r >= 1; r--)
    {
        aes_bs_inv_shift_rows(q);
        aes_bs_inv_sbox(q);
        for (DInt32 b = 0; b < 8; b++)
            q[b] ^= swRk[r][b];
        aes_bs_inv_mix_columns(q);
    }
    aes_bs_inv_shift_rows(q);
    aes_bs_inv_sbox(q);
    for (DInt32 b = 0; b < 8; b++)
        q[b] ^= swRk[0][b];
}

static inline DVoid inc_ctr32_be(DByte c[16])
{
    DByteOrder::StoreBE32(c + 12, DByteOrder::LoadBE32(c + 12) + 1u);
}

static inline DVoid inc_ctr128_be(DByte c[16])
{
    for (DInt32 i = 15; i >= 0; i--)
    {
        c[i]++;
        if (c[i] != 0) break;
    }
}

static inline DVoid inc_ctr_le32(DByte c[16])
{
    DByteOrder::StoreLE32(c, DByteOrder::LoadLE32(c) + 1u);
}

}  // namespace

// ------ DSymCrypt::AESKey Implementation ------

DSymCrypt::AESKey::AESKey() noexcept : rounds(0), keyBytes(0), backend(0), hasDec(0)
{
    DStdLib::memset(rkEnc, 0, sizeof(rkEnc));
    DStdLib::memset(rkDec, 0, sizeof(rkDec));
    DStdLib::memset(swRk, 0, sizeof(swRk));
}

DSymCrypt::AESKey::~AESKey() noexcept
{
    Cleanup();
}

DVoid DSymCrypt::AESKey::Cleanup() noexcept
{
    DSecureZero(rkEnc, sizeof(rkEnc));
    DSecureZero(rkDec, sizeof(rkDec));
    DSecureZero(swRk, sizeof(swRk));
    rounds = 0;
    keyBytes = 0;
    backend = 0;
    hasDec = 0;
}

DBool DSymCrypt::AESKey::InitSoftware(const DByte* key, DInt32 keyLen) noexcept
{
    Cleanup();
    if (key == NULL || (keyLen != 16 && keyLen != 24 && keyLen != 32)) return false;
    keyBytes = keyLen;
    aes_ct_expand_schedule(key, keyLen, rounds, swRk);
    backend = 3;
    hasDec = 1;  // Bitsliced decryption uses swRk directly
    return true;
}

DBool DSymCrypt::AESKey::InitEncrypt(const DByte* key, DInt32 keyLen) noexcept
{
    Cleanup();
    if (key == NULL || (keyLen != 16 && keyLen != 24 && keyLen != 32)) return false;
    keyBytes = keyLen;
    rounds = (keyLen >> 2) + 6;
    if (DCPUFeature::HasAESNI())
    {
        DAESNI::ExpandEncryptKey(key, keyLen, rkEnc);
        backend = 1;
        return true;
    }
    if (DCPUFeature::HasARMAES())
    {
        DAESARM::ExpandEncryptKey(key, keyLen, rkEnc);
        backend = 2;
        return true;
    }
    return InitSoftware(key, keyLen);
}

DBool DSymCrypt::AESKey::InitDecrypt(const DByte* key, DInt32 keyLen) noexcept
{
    if (!InitEncrypt(key, keyLen)) return false;
    if (backend == 1)
    {
        DAESNI::ExpandDecryptKey(rkEnc, rounds, rkDec);
        hasDec = 1;
    }
    else if (backend == 2)
    {
        DAESARM::ExpandDecryptKey(rkEnc, rounds, rkDec);
        hasDec = 1;
    }
    return true;
}

DVoid DSymCrypt::AESKey::EncryptBlock(const DByte in[16], DByte out[16]) const noexcept
{
    if (out == NULL) return;
    if (in == NULL || backend == 0)
    {
        DStdLib::memset(out, 0, 16);
        return;
    }
    if (backend == 1)
    {
        DAESNI::BlockEncryptRK(rkEnc, rounds, in, out);
        return;
    }
    if (backend == 2)
    {
        DAESARM::BlockEncryptRK(rkEnc, rounds, in, out);
        return;
    }
    DUInt32 q[8];
    aes_bs_pack1(in, q);
    aes_bs_encrypt_q(q, rounds, swRk);
    aes_bs_unpack1(q, out);
    DSecureZero(q, sizeof(q));
}

DVoid DSymCrypt::AESKey::DecryptBlock(const DByte in[16], DByte out[16]) const noexcept
{
    if (out == NULL) return;
    if (in == NULL || backend == 0 || hasDec == 0)
    {
        DStdLib::memset(out, 0, 16);
        return;
    }
    if (backend == 1)
    {
        DAESNI::BlockDecryptRK(rkDec, rounds, in, out);
        return;
    }
    if (backend == 2)
    {
        DAESARM::BlockDecryptRK(rkDec, rounds, in, out);
        return;
    }
    DUInt32 q[8];
    aes_bs_pack1(in, q);
    aes_bs_decrypt_q(q, rounds, swRk);
    aes_bs_unpack1(q, out);
    DSecureZero(q, sizeof(q));
}

DVoid DSymCrypt::AESKey::EncryptECB(const DByte* in, DInt32 len, DByte* out) const noexcept
{
    if (len <= 0 || (len % 16) != 0 || in == NULL || out == NULL || backend == 0) return;
    if (DSecureCompare::BuffersPartialOverlap(out, in, (DSizeT)len)) return;
    if (backend == 1)
    {
        DAESNI::ECB_EncryptRK(rkEnc, rounds, in, len, out);
        return;
    }
    if (backend == 2)
    {
        DAESARM::ECB_EncryptRK(rkEnc, rounds, in, len, out);
        return;
    }
    DInt32 pos = 0;
    DUInt32 q[8];
    while (pos + 32 <= len)
    {
        aes_bs_pack2(in + pos, in + pos + 16, q);
        aes_bs_encrypt_q(q, rounds, swRk);
        aes_bs_unpack2(q, out + pos, out + pos + 16);
        pos += 32;
    }
    if (pos + 16 <= len)
    {
        aes_bs_pack1(in + pos, q);
        aes_bs_encrypt_q(q, rounds, swRk);
        aes_bs_unpack1(q, out + pos);
    }
    DSecureZero(q, sizeof(q));
}

DVoid DSymCrypt::AESKey::DecryptECB(const DByte* in, DInt32 len, DByte* out) const noexcept
{
    if (len <= 0 || (len % 16) != 0 || in == NULL || out == NULL || backend == 0 || hasDec == 0) return;
    if (DSecureCompare::BuffersPartialOverlap(out, in, (DSizeT)len)) return;
    if (backend == 1)
    {
        DAESNI::ECB_DecryptRK(rkDec, rounds, in, len, out);
        return;
    }
    if (backend == 2)
    {
        DAESARM::ECB_DecryptRK(rkDec, rounds, in, len, out);
        return;
    }
    DInt32 pos = 0;
    DUInt32 q[8];
    while (pos + 32 <= len)
    {
        aes_bs_pack2(in + pos, in + pos + 16, q);
        aes_bs_decrypt_q(q, rounds, swRk);
        aes_bs_unpack2(q, out + pos, out + pos + 16);
        pos += 32;
    }
    if (pos + 16 <= len)
    {
        aes_bs_pack1(in + pos, q);
        aes_bs_decrypt_q(q, rounds, swRk);
        aes_bs_unpack1(q, out + pos);
    }
    DSecureZero(q, sizeof(q));
}

static DVoid sw_ctr_common(const DUInt32 swRk[15][8], DInt32 rounds, DByte counter[16], const DByte* in, DInt32 len,
                           DByte* out, DInt32 ctrMode)
{
    auto step = [&](DByte c[16])
    {
        if (ctrMode == 0)
            inc_ctr32_be(c);
        else if (ctrMode == 1)
            inc_ctr128_be(c);
        else
            inc_ctr_le32(c);
    };

    DInt32 pos = 0;
    DUInt32 q[8];
    DByte c0[16], c1[16], ks0[16], ks1[16];
    while (len - pos >= 32)
    {
        DStdLib::memcpy(c0, counter, 16);
        step(counter);
        DStdLib::memcpy(c1, counter, 16);
        step(counter);

        aes_bs_pack2(c0, c1, q);
        aes_bs_encrypt_q(q, rounds, swRk);
        aes_bs_unpack2(q, ks0, ks1);

        for (DInt32 i = 0; i < 16; i++)
            out[pos + i] = (DByte)(in[pos + i] ^ ks0[i]);
        for (DInt32 i = 0; i < 16; i++)
            out[pos + 16 + i] = (DByte)(in[pos + 16 + i] ^ ks1[i]);
        pos += 32;
    }
    while (pos < len)
    {
        aes_bs_pack1(counter, q);
        aes_bs_encrypt_q(q, rounds, swRk);
        aes_bs_unpack1(q, ks0);

        DInt32 take = (len - pos < 16) ? (len - pos) : 16;
        for (DInt32 i = 0; i < take; i++)
            out[pos + i] = (DByte)(in[pos + i] ^ ks0[i]);
        step(counter);
        pos += take;
    }
    DSecureZero(q, sizeof(q));
    DSecureZero(c0, sizeof(c0));
    DSecureZero(c1, sizeof(c1));
    DSecureZero(ks0, sizeof(ks0));
    DSecureZero(ks1, sizeof(ks1));
}

DVoid DSymCrypt::AESKey::EncryptCTR32(DByte counter[16], const DByte* in, DInt32 len, DByte* out) const noexcept
{
    if (len <= 0 || counter == NULL || in == NULL || out == NULL || backend == 0) return;
    if (DSecureCompare::BuffersPartialOverlap(out, in, (DSizeT)len)) return;
    if (backend == 1)
    {
        DAESNI::CTR32_RK(rkEnc, rounds, counter, in, len, out);
        return;
    }
    if (backend == 2)
    {
        DAESARM::CTR32_RK(rkEnc, rounds, counter, in, len, out);
        return;
    }
    sw_ctr_common(swRk, rounds, counter, in, len, out, 0);
}

DVoid DSymCrypt::AESKey::EncryptCTR128(DByte counter[16], const DByte* in, DInt32 len, DByte* out) const noexcept
{
    if (len <= 0 || counter == NULL || in == NULL || out == NULL || backend == 0) return;
    if (DSecureCompare::BuffersPartialOverlap(out, in, (DSizeT)len)) return;
    if (backend == 1)
    {
        DAESNI::CTR128_RK(rkEnc, rounds, counter, in, len, out);
        return;
    }
    if (backend == 2)
    {
        DAESARM::CTR128_RK(rkEnc, rounds, counter, in, len, out);
        return;
    }
    sw_ctr_common(swRk, rounds, counter, in, len, out, 1);
}

DVoid DSymCrypt::AESKey::EncryptCTR_LE32(DByte counter[16], const DByte* in, DInt32 len, DByte* out) const noexcept
{
    if (len <= 0 || counter == NULL || in == NULL || out == NULL || backend == 0) return;
    if (DSecureCompare::BuffersPartialOverlap(out, in, (DSizeT)len)) return;
    if (backend == 1)
    {
        DAESNI::CTR_LE32_RK(rkEnc, rounds, counter, in, len, out);
        return;
    }
    if (backend == 2)
    {
        DAESARM::CTR_LE32_RK(rkEnc, rounds, counter, in, len, out);
        return;
    }
    sw_ctr_common(swRk, rounds, counter, in, len, out, 2);
}

// ------ Direct Software Block Entry Points & Public Dispatchers ------

DVoid DSymCrypt::AES_SoftwareBlockEncrypt(const DByte in[16], DByte out[16], const DByte* key, DInt32 keyLen)
{
    if (out == NULL) return;
    AESKey ks;
    if (in == NULL || !ks.InitSoftware(key, keyLen))
    {
        DStdLib::memset(out, 0, 16);
        return;
    }
    ks.EncryptBlock(in, out);
}

DVoid DSymCrypt::AES_SoftwareBlockDecrypt(const DByte in[16], DByte out[16], const DByte* key, DInt32 keyLen)
{
    if (out == NULL) return;
    AESKey ks;
    if (in == NULL || !ks.InitSoftware(key, keyLen))
    {
        DStdLib::memset(out, 0, 16);
        return;
    }
    ks.DecryptBlock(in, out);
}

DVoid DSymCrypt::AES_BlockEncrypt(const DByte in[16], DByte out[16], const DByte* key, DInt32 keyLen)
{
    if (out == NULL) return;
    if (in == NULL || key == NULL || (keyLen != 16 && keyLen != 24 && keyLen != 32))
    {
        DStdLib::memset(out, 0, 16);
        return;
    }
    if (DCPUFeature::HasAESNI())
    {
        if (keyLen == 16)
            DAESNI::AES128_BlockEncrypt(in, out, key);
        else if (keyLen == 24)
            DAESNI::AES192_BlockEncrypt(in, out, key);
        else
            DAESNI::AES256_BlockEncrypt(in, out, key);
        return;
    }
    if (DCPUFeature::HasARMAES())
    {
        if (keyLen == 16)
            DAESARM::AES128_BlockEncrypt(in, out, key);
        else if (keyLen == 24)
            DAESARM::AES192_BlockEncrypt(in, out, key);
        else
            DAESARM::AES256_BlockEncrypt(in, out, key);
        return;
    }
    AES_SoftwareBlockEncrypt(in, out, key, keyLen);
}

DVoid DSymCrypt::AES_BlockDecrypt(const DByte in[16], DByte out[16], const DByte* key, DInt32 keyLen)
{
    if (out == NULL) return;
    if (in == NULL || key == NULL || (keyLen != 16 && keyLen != 24 && keyLen != 32))
    {
        DStdLib::memset(out, 0, 16);
        return;
    }
    if (DCPUFeature::HasAESNI())
    {
        if (keyLen == 16)
            DAESNI::AES128_BlockDecrypt(in, out, key);
        else if (keyLen == 24)
            DAESNI::AES192_BlockDecrypt(in, out, key);
        else
            DAESNI::AES256_BlockDecrypt(in, out, key);
        return;
    }
    if (DCPUFeature::HasARMAES())
    {
        if (keyLen == 16)
            DAESARM::AES128_BlockDecrypt(in, out, key);
        else if (keyLen == 24)
            DAESARM::AES192_BlockDecrypt(in, out, key);
        else
            DAESARM::AES256_BlockDecrypt(in, out, key);
        return;
    }
    AES_SoftwareBlockDecrypt(in, out, key, keyLen);
}

static DVoid aes_cbc_encrypt_sw(const DByte* input, DInt32 input_len, DByte* output, DByte* iv, const DByte* key,
                                DInt32 key_length)
{
    if (input == NULL || output == NULL || iv == NULL || key == NULL || input_len < AES_BLOCK_SIZE ||
        (input_len % AES_BLOCK_SIZE) != 0)
        return;
    if (DSecureCompare::BuffersPartialOverlap(output, input, (DSizeT)input_len)) return;

    DSymCrypt::AESKey ks;
    if (!ks.InitSoftware(key, key_length)) return;

    DByte block[16];
    for (DInt32 pos = 0; pos < input_len; pos += 16)
    {
        for (DInt32 i = 0; i < 16; i++)
            block[i] = (DByte)(input[pos + i] ^ iv[i]);
        ks.EncryptBlock(block, output + pos);
        DMemCopy(iv, 16, output + pos, 16);
    }
    DSecureZero(block, sizeof(block));
}

static DVoid aes_cbc_decrypt_sw(const DByte* input, DInt32 input_len, DByte* output, DByte* iv, const DByte* key,
                                DInt32 key_length)
{
    if (input == NULL || output == NULL || iv == NULL || key == NULL || input_len < AES_BLOCK_SIZE ||
        (input_len % AES_BLOCK_SIZE) != 0)
        return;
    if (DSecureCompare::BuffersPartialOverlap(output, input, (DSizeT)input_len)) return;

    DSymCrypt::AESKey ks;
    if (!ks.InitSoftware(key, key_length)) return;

    DInt32 pos = 0;
    DByte c0[16], c1[16], p0[16], p1[16];
    DUInt32 q[8];
    while (pos + 32 <= input_len)
    {
        DMemCopy(c0, 16, input + pos, 16);
        DMemCopy(c1, 16, input + pos + 16, 16);
        aes_bs_pack2(c0, c1, q);
        aes_bs_decrypt_q(q, ks.rounds, ks.swRk);
        aes_bs_unpack2(q, p0, p1);
        for (DInt32 i = 0; i < 16; i++)
            output[pos + i] = (DByte)(p0[i] ^ iv[i]);
        for (DInt32 i = 0; i < 16; i++)
            output[pos + 16 + i] = (DByte)(p1[i] ^ c0[i]);
        DMemCopy(iv, 16, c1, 16);
        pos += 32;
    }
    if (pos + 16 <= input_len)
    {
        DMemCopy(c0, 16, input + pos, 16);
        ks.DecryptBlock(c0, p0);
        for (DInt32 i = 0; i < 16; i++)
            output[pos + i] = (DByte)(p0[i] ^ iv[i]);
        DMemCopy(iv, 16, c0, 16);
    }
    DSecureZero(q, sizeof(q));
    DSecureZero(c0, sizeof(c0));
    DSecureZero(c1, sizeof(c1));
    DSecureZero(p0, sizeof(p0));
    DSecureZero(p1, sizeof(p1));
}

DVoid DSymCrypt::AES128_Encrypt(const DByte* plaintext, const DInt32 plaintext_len, DByte ciphertext[], DVoid* iv,
                                const DByte* key)
{
    if (plaintext_len <= 0 || (plaintext_len % AES_BLOCK_SIZE) != 0 || plaintext == NULL || ciphertext == NULL ||
        iv == NULL || key == NULL)
        return;
    if (DSecureCompare::BuffersPartialOverlap(ciphertext, plaintext, (DSizeT)plaintext_len)) return;
    if (DCPUFeature::HasAESNI())
    {
        DAESNI::AES128_CBC_Encrypt(key, (DByte*)iv, plaintext, plaintext_len, ciphertext);
        return;
    }
    if (DCPUFeature::HasARMAES())
    {
        DAESARM::AES128_CBC_Encrypt(key, (DByte*)iv, plaintext, plaintext_len, ciphertext);
        return;
    }
    aes_cbc_encrypt_sw(plaintext, plaintext_len, ciphertext, (DByte*)iv, key, 16);
}

DVoid DSymCrypt::AES128_Decrypt(const DByte* ciphertext, DInt32 ciphertext_len, DByte plaintext[], DVoid* iv,
                                const DByte* key)
{
    if (ciphertext_len <= 0 || (ciphertext_len % AES_BLOCK_SIZE) != 0 || ciphertext == NULL || plaintext == NULL ||
        iv == NULL || key == NULL)
        return;
    if (DSecureCompare::BuffersPartialOverlap(plaintext, ciphertext, (DSizeT)ciphertext_len)) return;
    if (DCPUFeature::HasAESNI())
    {
        DAESNI::AES128_CBC_Decrypt(key, (DByte*)iv, ciphertext, ciphertext_len, plaintext);
        return;
    }
    if (DCPUFeature::HasARMAES())
    {
        DAESARM::AES128_CBC_Decrypt(key, (DByte*)iv, ciphertext, ciphertext_len, plaintext);
        return;
    }
    aes_cbc_decrypt_sw(ciphertext, ciphertext_len, plaintext, (DByte*)iv, key, 16);
}

DVoid DSymCrypt::AES128_Decrypt(DByte* ciphertext, DInt32 ciphertext_len, DByte plaintext[], DVoid* iv,
                                const DByte* key)
{
    AES128_Decrypt((const DByte*)ciphertext, ciphertext_len, plaintext, iv, key);
}

DVoid DSymCrypt::AES192_Encrypt(const DByte* plaintext, const DInt32 plaintext_len, DByte ciphertext[], DVoid* iv,
                                const DByte* key)
{
    if (plaintext_len <= 0 || (plaintext_len % AES_BLOCK_SIZE) != 0 || plaintext == NULL || ciphertext == NULL ||
        iv == NULL || key == NULL)
        return;
    if (DSecureCompare::BuffersPartialOverlap(ciphertext, plaintext, (DSizeT)plaintext_len)) return;
    if (DCPUFeature::HasAESNI())
    {
        DAESNI::AES192_CBC_Encrypt(key, (DByte*)iv, plaintext, plaintext_len, ciphertext);
        return;
    }
    if (DCPUFeature::HasARMAES())
    {
        DAESARM::AES192_CBC_Encrypt(key, (DByte*)iv, plaintext, plaintext_len, ciphertext);
        return;
    }
    aes_cbc_encrypt_sw(plaintext, plaintext_len, ciphertext, (DByte*)iv, key, 24);
}

DVoid DSymCrypt::AES192_Decrypt(const DByte* ciphertext, const DInt32 ciphertext_len, DByte plaintext[], DVoid* iv,
                                const DByte* key)
{
    if (ciphertext_len <= 0 || (ciphertext_len % AES_BLOCK_SIZE) != 0 || ciphertext == NULL || plaintext == NULL ||
        iv == NULL || key == NULL)
        return;
    if (DSecureCompare::BuffersPartialOverlap(plaintext, ciphertext, (DSizeT)ciphertext_len)) return;
    if (DCPUFeature::HasAESNI())
    {
        DAESNI::AES192_CBC_Decrypt(key, (DByte*)iv, ciphertext, ciphertext_len, plaintext);
        return;
    }
    if (DCPUFeature::HasARMAES())
    {
        DAESARM::AES192_CBC_Decrypt(key, (DByte*)iv, ciphertext, ciphertext_len, plaintext);
        return;
    }
    aes_cbc_decrypt_sw(ciphertext, ciphertext_len, plaintext, (DByte*)iv, key, 24);
}

DVoid DSymCrypt::AES256_Encrypt(const DByte* plaintext, const DInt32 plaintext_len, DByte ciphertext[], DVoid* iv,
                                const DByte* key)
{
    if (plaintext_len <= 0 || (plaintext_len % AES_BLOCK_SIZE) != 0 || plaintext == NULL || ciphertext == NULL ||
        iv == NULL || key == NULL)
        return;
    if (DSecureCompare::BuffersPartialOverlap(ciphertext, plaintext, (DSizeT)plaintext_len)) return;
    if (DCPUFeature::HasAESNI())
    {
        DAESNI::AES256_CBC_Encrypt(key, (DByte*)iv, plaintext, plaintext_len, ciphertext);
        return;
    }
    if (DCPUFeature::HasARMAES())
    {
        DAESARM::AES256_CBC_Encrypt(key, (DByte*)iv, plaintext, plaintext_len, ciphertext);
        return;
    }
    aes_cbc_encrypt_sw(plaintext, plaintext_len, ciphertext, (DByte*)iv, key, 32);
}

DVoid DSymCrypt::AES256_Decrypt(const DByte* ciphertext, const DInt32 ciphertext_len, DByte plaintext[], DVoid* iv,
                                const DByte* key)
{
    if (ciphertext_len <= 0 || (ciphertext_len % AES_BLOCK_SIZE) != 0 || ciphertext == NULL || plaintext == NULL ||
        iv == NULL || key == NULL)
        return;
    if (DSecureCompare::BuffersPartialOverlap(plaintext, ciphertext, (DSizeT)ciphertext_len)) return;
    if (DCPUFeature::HasAESNI())
    {
        DAESNI::AES256_CBC_Decrypt(key, (DByte*)iv, ciphertext, ciphertext_len, plaintext);
        return;
    }
    if (DCPUFeature::HasARMAES())
    {
        DAESARM::AES256_CBC_Decrypt(key, (DByte*)iv, ciphertext, ciphertext_len, plaintext);
        return;
    }
    aes_cbc_decrypt_sw(ciphertext, ciphertext_len, plaintext, (DByte*)iv, key, 32);
}

//////////////////////////////////////////////////////////////////////////////
// RC4

typedef struct
{
    DInt32 i;
    DInt32 j;
    DByte S[256];
} rc4_state;

static DVoid rc4_operate(const DByte* plaintext, DInt32 plaintext_len, DByte* ciphertext, const DByte* key,
                         DInt32 key_len, rc4_state* state)
{
    if (state == NULL || key == NULL || key_len <= 0) return;
    if (plaintext_len <= 0 || plaintext == NULL || ciphertext == NULL) return;
    if (DSecureCompare::BuffersPartialOverlap(ciphertext, plaintext, (DSizeT)plaintext_len)) return;
    DByte tmp = 0;
    DInt32 i = state->i;
    DInt32 j = state->j;
    DByte* S = state->S;

    if (S[0] == 0 && S[1] == 0)
    {
        for (i = 0; i < 256; i++)
            S[i] = (DByte)i;
        j = 0;
        for (i = 0; i < 256; i++)
        {
            j = (j + S[i] + key[i % key_len]) & 0xFF;
            tmp = S[i];
            S[i] = S[j];
            S[j] = tmp;
        }
        i = 0;
        j = 0;
    }

    while (plaintext_len--)
    {
        i = (i + 1) & 0xFF;
        j = (j + S[i]) & 0xFF;
        tmp = S[i];
        S[i] = S[j];
        S[j] = tmp;
        *(ciphertext++) = S[(S[i] + S[j]) & 0xFF] ^ *(plaintext++);
    }

    state->i = i;
    state->j = j;
    DSecureZero(&tmp, sizeof(tmp));
}

DVoid DSymCrypt::RC4_40_Encrypt(const DByte* plaintext, const DInt32 plaintext_len, DByte ciphertext[], DVoid* state,
                                const DByte* key)
{
    rc4_operate(plaintext, plaintext_len, ciphertext, key, 5, (rc4_state*)state);
}

DVoid DSymCrypt::RC4_40_Decrypt(const DByte* ciphertext, const DInt32 ciphertext_len, DByte plaintext[], DVoid* state,
                                const DByte* key)
{
    rc4_operate(ciphertext, ciphertext_len, plaintext, key, 5, (rc4_state*)state);
}

DVoid DSymCrypt::RC4_128_Encrypt(const DByte* plaintext, const DInt32 plaintext_len, DByte ciphertext[], DVoid* state,
                                 const DByte* key)
{
    rc4_operate(plaintext, plaintext_len, ciphertext, key, 16, (rc4_state*)state);
}

DVoid DSymCrypt::RC4_128_Decrypt(const DByte* ciphertext, const DInt32 ciphertext_len, DByte plaintext[], DVoid* state,
                                 const DByte* key)
{
    rc4_operate(ciphertext, ciphertext_len, plaintext, key, 16, (rc4_state*)state);
}

///////////////////////////////////////////////////////////////////////////////////////////
// TEA

static const DUInt32 DELTA = 0x9e3779b9u;
#define ROUNDS 16
#define LOG_ROUNDS 4

DVoid DSymCrypt::TEA_Block_Encrypt(const DByte* pInBuf, const DByte* pKey, DByte* pOutBuf)
{
    if (pOutBuf == NULL) return;
    if (pInBuf == NULL || pKey == NULL)
    {
        DStdLib::memset(pOutBuf, 0, 8);
        return;
    }
    DUInt32 sum = 0;
    DUInt32 k[4];

    DUInt32 y = DByteOrder::LoadBE32(pInBuf);
    DUInt32 z = DByteOrder::LoadBE32(pInBuf + 4);

    for (DInt32 i = 0; i < 4; i++)
        k[i] = DByteOrder::LoadBE32(pKey + i * 4);

    for (DInt32 i = 0; i < ROUNDS; i++)
    {
        sum += DELTA;
        y += ((z << 4) + k[0]) ^ (z + sum) ^ ((z >> 5) + k[1]);
        z += ((y << 4) + k[2]) ^ (y + sum) ^ ((y >> 5) + k[3]);
    }

    DByteOrder::StoreBE32(pOutBuf, y);
    DByteOrder::StoreBE32(pOutBuf + 4, z);
    DSecureZero(k, sizeof(k));
    DSecureZero(&y, sizeof(y));
    DSecureZero(&z, sizeof(z));
}

DVoid DSymCrypt::TEA_Block_Decrypt(const DByte* pInBuf, const DByte* pKey, DByte* pOutBuf)
{
    if (pOutBuf == NULL) return;
    if (pInBuf == NULL || pKey == NULL)
    {
        DStdLib::memset(pOutBuf, 0, 8);
        return;
    }
    DUInt32 sum = DELTA << LOG_ROUNDS;
    DUInt32 k[4];

    DUInt32 y = DByteOrder::LoadBE32(pInBuf);
    DUInt32 z = DByteOrder::LoadBE32(pInBuf + 4);

    for (DInt32 i = 0; i < 4; i++)
        k[i] = DByteOrder::LoadBE32(pKey + i * 4);

    for (DInt32 i = 0; i < ROUNDS; i++)
    {
        z -= ((y << 4) + k[2]) ^ (y + sum) ^ ((y >> 5) + k[3]);
        y -= ((z << 4) + k[0]) ^ (z + sum) ^ ((z >> 5) + k[1]);
        sum -= DELTA;
    }

    DByteOrder::StoreBE32(pOutBuf, y);
    DByteOrder::StoreBE32(pOutBuf + 4, z);
    DSecureZero(k, sizeof(k));
    DSecureZero(&y, sizeof(y));
    DSecureZero(&z, sizeof(z));
}

#define SALT_LEN 2
#define ZERO_LEN 7

DInt32 DSymCrypt::TEA_Encrypt_len(DInt32 nInBufLen)
{
    if (nInBufLen < 0) nInBufLen = 0;
    if (nInBufLen > 0x7FFFFFFF - 17) return 0;
    DInt32 nPadSaltBodyZeroLen = nInBufLen + 1 + SALT_LEN + ZERO_LEN;
    DInt32 nPadlen = nPadSaltBodyZeroLen % 8;
    if (nPadlen) nPadlen = 8 - nPadlen;
    return nPadSaltBodyZeroLen + nPadlen;
}

DVoid DSymCrypt::TEA_Encrypt(const DByte* pInBuf, DInt32 nInBufLen, const DByte* pKey, DByte* pOutBuf,
                             DInt32* pOutBufLen)
{
    if (pOutBufLen == NULL) return;
    if (pOutBuf == NULL || pKey == NULL || nInBufLen < 0 || nInBufLen > 0x7FFFFFFF - 17 ||
        (nInBufLen > 0 && pInBuf == NULL))
    {
        *pOutBufLen = 0;
        return;
    }

    DInt32 nPadSaltBodyZeroLen = nInBufLen + 1 + SALT_LEN + ZERO_LEN;
    DInt32 nPadlen = nPadSaltBodyZeroLen % TEA_BLOCK_SIZE;
    if (nPadlen) nPadlen = 8 - nPadlen;
    DInt32 nNeedLen = nPadSaltBodyZeroLen + nPadlen;

    // Enforce caller-supplied output capacity (*pOutBufLen is in/out, matching TEA_Decrypt).
    if (*pOutBufLen < nNeedLen)
    {
        *pOutBufLen = 0;
        return;
    }

    DByte* inCopy = NULL;
    const DInt32 origInLen = nInBufLen;
    if (nInBufLen > 0)
    {
        inCopy = (DByte*)DALLOC((DSizeT)nInBufLen);
        if (inCopy == NULL)
        {
            *pOutBufLen = 0;
            return;
        }
        DMemCopy(inCopy, (DSizeT)nInBufLen, pInBuf, (DSizeT)nInBufLen);
        pInBuf = inCopy;
    }

    DByte src_buf[8];
    DByte rndPad[16];
    if (!DCSPRNG::GetBytes(rndPad, sizeof(rndPad)))
    {
        DSecureZero(rndPad, sizeof(rndPad));
        if (inCopy != NULL)
        {
            DSecureZero(inCopy, (DSizeT)origInLen);
            DFREE(inCopy);
        }
        *pOutBufLen = 0;
        return;
    }
    DInt32 rndIdx = 0;

    src_buf[0] = (DByte)((rndPad[rndIdx++] & 0xF8u) | (DByte)nPadlen);

    DInt32 src_i = 1;
    while (nPadlen--)
        src_buf[src_i++] = rndPad[rndIdx++ & 15];

    DByte iv_plain[8] = { 0 };
    DByte* iv_crypt = iv_plain;

    *pOutBufLen = 0;
    for (DInt32 i = 1; i <= SALT_LEN;)
    {
        if (src_i < 8)
        {
            src_buf[src_i++] = rndPad[rndIdx++ & 15];
            i++;
        }
        if (src_i == 8)
        {
            for (DInt32 j = 0; j < 8; j++)
                src_buf[j] ^= iv_crypt[j];
            TEA_Block_Encrypt(src_buf, pKey, pOutBuf);
            for (DInt32 j = 0; j < 8; j++)
                pOutBuf[j] ^= iv_plain[j];
            for (DInt32 j = 0; j < 8; j++)
                iv_plain[j] = src_buf[j];
            src_i = 0;
            iv_crypt = pOutBuf;
            *pOutBufLen += 8;
            pOutBuf += 8;
        }
    }

    while (nInBufLen)
    {
        if (src_i < 8)
        {
            src_buf[src_i++] = *(pInBuf++);
            nInBufLen--;
        }
        if (src_i == 8)
        {
            for (DInt32 j = 0; j < 8; j++)
                src_buf[j] ^= iv_crypt[j];
            TEA_Block_Encrypt(src_buf, pKey, pOutBuf);
            for (DInt32 j = 0; j < 8; j++)
                pOutBuf[j] ^= iv_plain[j];
            for (DInt32 j = 0; j < 8; j++)
                iv_plain[j] = src_buf[j];
            src_i = 0;
            iv_crypt = pOutBuf;
            *pOutBufLen += 8;
            pOutBuf += 8;
        }
    }

    for (DInt32 i = 1; i <= ZERO_LEN;)
    {
        if (src_i < 8)
        {
            src_buf[src_i++] = 0;
            i++;
        }
        if (src_i == 8)
        {
            for (DInt32 j = 0; j < 8; j++)
                src_buf[j] ^= iv_crypt[j];
            TEA_Block_Encrypt(src_buf, pKey, pOutBuf);
            for (DInt32 j = 0; j < 8; j++)
                pOutBuf[j] ^= iv_plain[j];
            for (DInt32 j = 0; j < 8; j++)
                iv_plain[j] = src_buf[j];
            src_i = 0;
            iv_crypt = pOutBuf;
            *pOutBufLen += 8;
            pOutBuf += 8;
        }
    }

    if (inCopy != NULL)
    {
        DSecureZero(inCopy, (DSizeT)origInLen);
        DFREE(inCopy);
    }
    DSecureZero(rndPad, sizeof(rndPad));
    DSecureZero(src_buf, sizeof(src_buf));
    DSecureZero(iv_plain, sizeof(iv_plain));
}

DInt32 DSymCrypt::TEA_Decrypt_len(const DByte* pInBuf, DInt32 nInBufLen, const DByte* pKey)
{
    if (pInBuf == NULL || pKey == NULL || nInBufLen < 16 || (nInBufLen % 8) != 0) return -1;
    DByte dest_buf[TEA_BLOCK_SIZE];
    TEA_Block_Decrypt(pInBuf, pKey, dest_buf);
    DInt32 nPadLen = dest_buf[0] & 0x7;
    DInt32 nPlainLen = nInBufLen - 1 - nPadLen - SALT_LEN - ZERO_LEN;
    DSecureZero(dest_buf, sizeof(dest_buf));
    return nPlainLen;
}

DBool DSymCrypt::TEA_Decrypt(const DByte* pInBuf, DInt32 nInBufLen, const DByte* pKey, DByte* pOutBuf,
                             DInt32* pOutBufLen)
{
    if (pInBuf == NULL || pKey == NULL || pOutBuf == NULL || pOutBufLen == NULL) return false;
    if ((nInBufLen % 8) != 0 || nInBufLen < 16)
    {
        *pOutBufLen = 0;
        return false;
    }

    // Decrypt entire block chain into temporary buffer first so:
    // 1) All blocks are processed uniformly regardless of nPadLen (eliminates early-exit timing oracle on padLen!),
    // 2) In-place or overlapping pInBuf/pOutBuf works safely,
    // 3) Unauthenticated bytes are NEVER written to pOutBuf on padding/zero check failure!
    DByte* plainAll = (DByte*)DALLOC((DSizeT)nInBufLen);
    if (plainAll == NULL)
    {
        *pOutBufLen = 0;
        return false;
    }

    DByte dest_buf[8];
    DByte iv_pre[8] = { 0 };
    DByte iv_cur[8];
    TEA_Block_Decrypt(pInBuf, pKey, dest_buf);
    for (DInt32 j = 0; j < 8; j++)
        plainAll[j] = dest_buf[j];
    DStdLib::memcpy(iv_cur, pInBuf, 8);

    for (DInt32 pos = 8; pos < nInBufLen; pos += 8)
    {
        DStdLib::memcpy(iv_pre, iv_cur, 8);
        for (DInt32 j = 0; j < 8; j++)
            dest_buf[j] ^= pInBuf[pos + j];
        DStdLib::memcpy(iv_cur, pInBuf + pos, 8);
        TEA_Block_Decrypt(dest_buf, pKey, dest_buf);
        for (DInt32 j = 0; j < 8; j++)
            plainAll[pos + j] = (DByte)(dest_buf[j] ^ iv_pre[j]);
    }

    // Constant-time validation of trailing 7 zero bytes and length bounds
    DByte bad = 0;
    for (DInt32 z = 0; z < ZERO_LEN; z++)
        bad |= plainAll[nInBufLen - ZERO_LEN + z];

    DInt32 nPadLen = plainAll[0] & 0x7;
    DInt32 nPlainLen = nInBufLen - 1 - nPadLen - SALT_LEN - ZERO_LEN;
    DByte lenBad = DSecureCompare::Mask((DByte)((nPlainLen < 0) || (*pOutBufLen < nPlainLen)));
    DByte totalBad = DSecureCompare::Mask((DByte)(bad | lenBad));

    DSecureZero(dest_buf, sizeof(dest_buf));
    DSecureZero(iv_pre, sizeof(iv_pre));
    DSecureZero(iv_cur, sizeof(iv_cur));

    if (totalBad != 0)
    {
        DSecureZero(plainAll, (DSizeT)nInBufLen);
        DFREE(plainAll);
        *pOutBufLen = 0;
        return false;
    }

    if (nPlainLen > 0)
    {
        DMemCopy(pOutBuf, (DSizeT)nPlainLen, plainAll + 1 + nPadLen + SALT_LEN, (DSizeT)nPlainLen);
    }
    *pOutBufLen = nPlainLen;

    DSecureZero(plainAll, (DSizeT)nInBufLen);
    DFREE(plainAll);
    return true;
}
