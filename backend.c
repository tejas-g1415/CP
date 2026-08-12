/* backend.c  — SimuLock / HashEasy backend with RFC-2104 HMAC
   Supports:
     - SHA-256
     - SHA-512
     - BLAKE2b (64-byte output)
     - HMAC-SHA256
     - HMAC-SHA512
     - HMAC-BLAKE2b
   CLI:
     backend <ALG> <message>
     backend <ALG> -f <file_path>
     backend HMAC-<ALG> <message> <key>
     backend HMAC-<ALG> -f <file_path> <key>

   Output (parsable by GUI):
     <ALG>: <hex-digest>
     Time: <seconds-per-hash>               <-- included for parser
     Benchmark: <seconds-per-hash> sec/hash <-- human-friendly
     Memory usage: <bytes>
*/

#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <time.h>

#ifdef _MSC_VER
#define _CRT_SECURE_NO_WARNINGS
#endif

/* ==================== SHA-256 ==================== */
#define SHA256_BLOCK_SIZE 32
typedef struct {
    uint8_t data[64];
    uint32_t datalen;
    unsigned long long bitlen;
    uint32_t state[8];
} SHA256_CTX;

#define ROTRIGHT32(a,b) (((a) >> (b)) | ((a) << (32-(b))))
#define CH32(x,y,z) (((x) & (y)) ^ (~(x) & (z)))
#define MAJ32(x,y,z) (((x) & (y)) ^ ((x) & (z)) ^ ((y) & (z)))
#define EP0_32(x) (ROTRIGHT32(x,2) ^ ROTRIGHT32(x,13) ^ ROTRIGHT32(x,22))
#define EP1_32(x) (ROTRIGHT32(x,6) ^ ROTRIGHT32(x,11) ^ ROTRIGHT32(x,25))
#define SIG0_32(x) (ROTRIGHT32(x,7) ^ ROTRIGHT32(x,18) ^ ((x) >> 3))
#define SIG1_32(x) (ROTRIGHT32(x,17) ^ ROTRIGHT32(x,19) ^ ((x) >> 10))

static const uint32_t k256[64] = {
   0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
   0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
   0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
   0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
   0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
   0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
   0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
   0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2
};

static void sha256_transform(SHA256_CTX *ctx, const uint8_t data[]);
static void sha256_init(SHA256_CTX *ctx);
static void sha256_update(SHA256_CTX *ctx, const uint8_t data[], size_t len);
static void sha256_final(SHA256_CTX *ctx, uint8_t hash[]);

static void sha256_transform(SHA256_CTX *ctx, const uint8_t data[]) {
    uint32_t a,b,c,d,e,f,g,h,i,j,t1,t2,m[64];

    for (i=0,j=0; i < 16; ++i, j+=4)
        m[i] = ( (uint32_t)data[j] << 24) | ((uint32_t)data[j+1] << 16)
             | ( (uint32_t)data[j+2] << 8) | ((uint32_t)data[j+3]);
    for ( ; i < 64; ++i)
        m[i] = SIG1_32(m[i-2]) + m[i-7] + SIG0_32(m[i-15]) + m[i-16];

    a=ctx->state[0]; b=ctx->state[1]; c=ctx->state[2]; d=ctx->state[3];
    e=ctx->state[4]; f=ctx->state[5]; g=ctx->state[6]; h=ctx->state[7];

    for (i=0; i<64; ++i) {
        t1 = h + EP1_32(e) + CH32(e,f,g) + k256[i] + m[i];
        t2 = EP0_32(a) + MAJ32(a,b,c);
        h = g; g = f; f = e; e = d + t1;
        d = c; c = b; b = a; a = t1 + t2;
    }

    ctx->state[0] += a; ctx->state[1] += b; ctx->state[2] += c; ctx->state[3] += d;
    ctx->state[4] += e; ctx->state[5] += f; ctx->state[6] += g; ctx->state[7] += h;
}

static void sha256_init(SHA256_CTX *ctx) {
    ctx->datalen = 0;
    ctx->bitlen = 0;
    ctx->state[0] = 0x6a09e667;
    ctx->state[1] = 0xbb67ae85;
    ctx->state[2] = 0x3c6ef372;
    ctx->state[3] = 0xa54ff53a;
    ctx->state[4] = 0x510e527f;
    ctx->state[5] = 0x9b05688c;
    ctx->state[6] = 0x1f83d9ab;
    ctx->state[7] = 0x5be0cd19;
}

static void sha256_update(SHA256_CTX *ctx, const uint8_t data[], size_t len) {
    for (size_t i=0; i < len; ++i) {
        ctx->data[ctx->datalen] = data[i];
        ctx->datalen++;
        if (ctx->datalen == 64) {
            sha256_transform(ctx, ctx->data);
            ctx->bitlen += 512;
            ctx->datalen = 0;
        }
    }
}

static void sha256_final(SHA256_CTX *ctx, uint8_t hash[]) {
    uint32_t i = ctx->datalen;

    if (ctx->datalen < 56) {
        ctx->data[i++] = 0x80;
        while (i < 56) ctx->data[i++] = 0x00;
    } else {
        ctx->data[i++] = 0x80;
        while (i < 64) ctx->data[i++] = 0x00;
        sha256_transform(ctx, ctx->data);
        memset(ctx->data, 0, 56);
    }

    ctx->bitlen += ctx->datalen * 8ULL;
    ctx->data[63] = (uint8_t)(ctx->bitlen);
    ctx->data[62] = (uint8_t)(ctx->bitlen >> 8);
    ctx->data[61] = (uint8_t)(ctx->bitlen >> 16);
    ctx->data[60] = (uint8_t)(ctx->bitlen >> 24);
    ctx->data[59] = (uint8_t)(ctx->bitlen >> 32);
    ctx->data[58] = (uint8_t)(ctx->bitlen >> 40);
    ctx->data[57] = (uint8_t)(ctx->bitlen >> 48);
    ctx->data[56] = (uint8_t)(ctx->bitlen >> 56);
    sha256_transform(ctx, ctx->data);

    for (i = 0; i < 4; ++i) {
        hash[i     ] = (uint8_t)((ctx->state[0] >> (24 - i * 8)) & 0xff);
        hash[i + 4 ] = (uint8_t)((ctx->state[1] >> (24 - i * 8)) & 0xff);
        hash[i + 8 ] = (uint8_t)((ctx->state[2] >> (24 - i * 8)) & 0xff);
        hash[i + 12] = (uint8_t)((ctx->state[3] >> (24 - i * 8)) & 0xff);
        hash[i + 16] = (uint8_t)((ctx->state[4] >> (24 - i * 8)) & 0xff);
        hash[i + 20] = (uint8_t)((ctx->state[5] >> (24 - i * 8)) & 0xff);
        hash[i + 24] = (uint8_t)((ctx->state[6] >> (24 - i * 8)) & 0xff);
        hash[i + 28] = (uint8_t)((ctx->state[7] >> (24 - i * 8)) & 0xff);
    }
}

/* ==================== SHA-512 ==================== */
#define SHA512_BLOCK_SIZE 64
typedef struct {
    uint8_t data[128];
    uint32_t datalen;
    unsigned long long bitlen[2];
    uint64_t state[8];
} SHA512_CTX;

#define ROTR64(a,b) (((a) >> (b)) | ((a) << (64-(b))))
#define CH64(x,y,z) (((x) & (y)) ^ (~(x) & (z)))
#define MAJ64(x,y,z) (((x) & (y)) ^ ((x) & (z)) ^ ((y) & (z)))
#define EP0_64(x) (ROTR64(x,28) ^ ROTR64(x,34) ^ ROTR64(x,39))
#define EP1_64(x) (ROTR64(x,14) ^ ROTR64(x,18) ^ ROTR64(x,41))
#define SIG0_64(x) (ROTR64(x,1) ^ ROTR64(x,8) ^ ((x) >> 7))
#define SIG1_64(x) (ROTR64(x,19) ^ ROTR64(x,61) ^ ((x) >> 6))

static const uint64_t k512[80] = {
0x428a2f98d728ae22ULL,0x7137449123ef65cdULL,0xb5c0fbcfec4d3b2fULL,0xe9b5dba58189dbbcULL,
0x3956c25bf348b538ULL,0x59f111f1b605d019ULL,0x923f82a4af194f9bULL,0xab1c5ed5da6d8118ULL,
0xd807aa98a3030242ULL,0x12835b0145706fbeULL,0x243185be4ee4b28cULL,0x550c7dc3d5ffb4e2ULL,
0x72be5d74f27b896fULL,0x80deb1fe3b1696b1ULL,0x9bdc06a725c71235ULL,0xc19bf174cf692694ULL,
0xe49b69c19ef14ad2ULL,0xefbe4786384f25e3ULL,0x0fc19dc68b8cd5b5ULL,0x240ca1cc77ac9c65ULL,
0x2de92c6f592b0275ULL,0x4a7484aa6ea6e483ULL,0x5cb0a9dcbd41fbd4ULL,0x76f988da831153b5ULL,
0x983e5152ee66dfabULL,0xa831c66d2db43210ULL,0xb00327c898fb213fULL,0xbf597fc7beef0ee4ULL,
0xc6e00bf33da88fc2ULL,0xd5a79147930aa725ULL,0x06ca6351e003826fULL,0x142929670a0e6e70ULL,
0x27b70a8546d22ffcULL,0x2e1b21385c26c926ULL,0x4d2c6dfc5ac42aedULL,0x53380d139d95b3dfULL,
0x650a73548baf63deULL,0x766a0abb3c77b2a8ULL,0x81c2c92e47edaee6ULL,0x92722c851482353bULL,
0xa2bfe8a14cf10364ULL,0xa81a664bbc423001ULL,0xc24b8b70d0f89791ULL,0xc76c51a30654be30ULL,
0xd192e819d6ef5218ULL,0xd69906245565a910ULL,0xf40e35855771202ULL,0x106aa07032bbd1b8ULL,
0x19a4c116b8d2d0c8ULL,0x1e376c085141ab53ULL,0x2748774cdf8eeb99ULL,0x34b0bcb5e19b48a8ULL,
0x391c0cb3c5c95a63ULL,0x4ed8aa4ae3418acbULL,0x5b9cca4f7763e373ULL,0x682e6ff3d6b2b8a3ULL,
0x748f82ee5defb2fcULL,0x78a5636f43172f60ULL,0x84c87814a1f0ab72ULL,0x8cc702081a6439ecULL,
0x90befffa23631e28ULL,0xa4506cebde82bde9ULL,0xbef9a3f7b2c67915ULL,0xc67178f2e372532bULL,
0xca273eceea26619cULL,0xd186b8c721c0c207ULL,0xeada7dd6cde0eb1eULL,0xf57d4f7fee6ed178ULL,
0x06f067aa72176fbaULL,0x0a637dc5a2c898a6ULL,0x113f9804bef90daeULL,0x1b710b35131c471ULL,
0x28db77f523047d84ULL,0x32caab7b40c72493ULL,0x3c9ebe0a15c9bebcULL,0x431d67c49c100d4cULL,
0x4cc5d4becb3e42b6ULL,0x597f299cfc657e2aULL,0x5fcb6fab3ad6faecULL,0x6c44198c4a475817ULL
};

static void sha512_transform(SHA512_CTX *ctx, const uint8_t data[]);
static void sha512_init(SHA512_CTX *ctx);
static void sha512_update(SHA512_CTX *ctx, const uint8_t data[], size_t len);
static void sha512_final(SHA512_CTX *ctx, uint8_t hash[]);

static void sha512_transform(SHA512_CTX *ctx, const uint8_t data[]) {
    uint64_t a,b,c,d,e,f,g,h,i,j,t1,t2,m[80];

    for (i=0,j=0; i < 16; ++i, j+=8)
        m[i] = ((uint64_t)data[j] << 56) | ((uint64_t)data[j+1] << 48) |
               ((uint64_t)data[j+2] << 40) | ((uint64_t)data[j+3] << 32) |
               ((uint64_t)data[j+4] << 24) | ((uint64_t)data[j+5] << 16) |
               ((uint64_t)data[j+6] << 8)  | ((uint64_t)data[j+7]);
    for ( ; i < 80; ++i)
        m[i] = SIG1_64(m[i-2]) + m[i-7] + SIG0_64(m[i-15]) + m[i-16];

    a=ctx->state[0]; b=ctx->state[1]; c=ctx->state[2]; d=ctx->state[3];
    e=ctx->state[4]; f=ctx->state[5]; g=ctx->state[6]; h=ctx->state[7];

    for (i=0; i<80; ++i) {
        t1 = h + EP1_64(e) + CH64(e,f,g) + k512[i] + m[i];
        t2 = EP0_64(a) + MAJ64(a,b,c);
        h = g; g = f; f = e; e = d + t1;
        d = c; c = b; b = a; a = t1 + t2;
    }

    ctx->state[0] += a; ctx->state[1] += b; ctx->state[2] += c; ctx->state[3] += d;
    ctx->state[4] += e; ctx->state[5] += f; ctx->state[6] += g; ctx->state[7] += h;
}

static void sha512_init(SHA512_CTX *ctx) {
    ctx->datalen = 0;
    ctx->bitlen[0] = 0;
    ctx->bitlen[1] = 0;
    ctx->state[0] = 0x6a09e667f3bcc908ULL;
    ctx->state[1] = 0xbb67ae8584caa73bULL;
    ctx->state[2] = 0x3c6ef372fe94f82bULL;
    ctx->state[3] = 0xa54ff53a5f1d36f1ULL;
    ctx->state[4] = 0x510e527fade682d1ULL;
    ctx->state[5] = 0x9b05688c2b3e6c1fULL;
    ctx->state[6] = 0x1f83d9abfb41bd6bULL;
    ctx->state[7] = 0x5be0cd19137e2179ULL;
}

static void sha512_update(SHA512_CTX *ctx, const uint8_t data[], size_t len) {
    for (size_t i=0; i < len; ++i) {
        ctx->data[ctx->datalen] = data[i];
        ctx->datalen++;
        if (ctx->datalen == 128) {
            sha512_transform(ctx, ctx->data);
            if ((ctx->bitlen[0] += 1024ULL) < 1024ULL)
                ctx->bitlen[1]++;
            ctx->datalen = 0;
        }
    }
}

static void sha512_final(SHA512_CTX *ctx, uint8_t hash[]) {
    uint32_t i = ctx->datalen;

    if (ctx->datalen < 112) {
        ctx->data[i++] = 0x80;
        while (i < 112) ctx->data[i++] = 0x00;
    } else {
        ctx->data[i++] = 0x80;
        while (i < 128) ctx->data[i++] = 0x00;
        sha512_transform(ctx, ctx->data);
        memset(ctx->data, 0, 112);
    }

    ctx->bitlen[0] += (unsigned long long)ctx->datalen * 8ULL;
    if (ctx->bitlen[0] < (unsigned long long)ctx->datalen * 8ULL)
        ctx->bitlen[1]++;

    ctx->data[127] = (uint8_t)(ctx->bitlen[0]);
    ctx->data[126] = (uint8_t)(ctx->bitlen[0] >> 8);
    ctx->data[125] = (uint8_t)(ctx->bitlen[0] >> 16);
    ctx->data[124] = (uint8_t)(ctx->bitlen[0] >> 24);
    ctx->data[123] = (uint8_t)(ctx->bitlen[0] >> 32);
    ctx->data[122] = (uint8_t)(ctx->bitlen[0] >> 40);
    ctx->data[121] = (uint8_t)(ctx->bitlen[0] >> 48);
    ctx->data[120] = (uint8_t)(ctx->bitlen[0] >> 56);
    ctx->data[119] = (uint8_t)(ctx->bitlen[1]);
    ctx->data[118] = (uint8_t)(ctx->bitlen[1] >> 8);
    ctx->data[117] = (uint8_t)(ctx->bitlen[1] >> 16);
    ctx->data[116] = (uint8_t)(ctx->bitlen[1] >> 24);
    ctx->data[115] = (uint8_t)(ctx->bitlen[1] >> 32);
    ctx->data[114] = (uint8_t)(ctx->bitlen[1] >> 40);
    ctx->data[113] = (uint8_t)(ctx->bitlen[1] >> 48);
    ctx->data[112] = (uint8_t)(ctx->bitlen[1] >> 56);
    sha512_transform(ctx, ctx->data);

    for (i = 0; i < 8; ++i) {
        hash[i*8    ] = (uint8_t)((ctx->state[i] >> 56) & 0xff);
        hash[i*8 + 1] = (uint8_t)((ctx->state[i] >> 48) & 0xff);
        hash[i*8 + 2] = (uint8_t)((ctx->state[i] >> 40) & 0xff);
        hash[i*8 + 3] = (uint8_t)((ctx->state[i] >> 32) & 0xff);
        hash[i*8 + 4] = (uint8_t)((ctx->state[i] >> 24) & 0xff);
        hash[i*8 + 5] = (uint8_t)((ctx->state[i] >> 16) & 0xff);
        hash[i*8 + 6] = (uint8_t)((ctx->state[i] >> 8)  & 0xff);
        hash[i*8 + 7] = (uint8_t)((ctx->state[i]) & 0xff);
    }
}

/* ==================== BLAKE2b ==================== */
#define BLAKE2B_OUTBYTES 64
#define BLAKE2B_BLOCKBYTES 128

typedef struct {
    uint64_t h[8];
    uint64_t t[2];
    uint64_t f[2];
    uint8_t  buf[BLAKE2B_BLOCKBYTES];
    size_t   buflen;
    size_t   outlen;
    uint8_t  last_node;
} BLAKE2B_CTX;

static const uint64_t blake2b_iv[8] =
{
  0x6a09e667f3bcc908ULL, 0xbb67ae8584caa73bULL,
  0x3c6ef372fe94f82bULL, 0xa54ff53a5f1d36f1ULL,
  0x510e527fade682d1ULL, 0x9b05688c2b3e6c1fULL,
  0x1f83d9abfb41bd6bULL, 0x5be0cd19137e2179ULL
};

static const uint8_t blake2b_sigma[12][16] =
{
  { 0, 1, 2, 3, 4, 5, 6, 7, 8, 9,10,11,12,13,14,15 },
  {14,10, 4, 8, 9,15,13, 6, 1,12, 0, 2,11, 7, 5, 3 },
  {11, 8,12, 0, 5, 2,15,13,10,14, 3, 6, 7, 1, 9, 4 },
  { 7, 9, 3, 1,13,12,11,14, 2, 6, 5,10, 4, 0,15, 8 },
  { 9, 0, 5, 7, 2, 4,10,15,14, 1,11,12, 6, 8, 3,13 },
  { 2,12, 6,10, 0,11, 8, 3, 4,13, 7, 5,15,14, 1, 9 },
  {12, 5, 1,15,14,13, 4,10, 0, 7, 6, 3, 9, 2, 8,11 },
  {13,11, 7,14,12, 1, 3, 9, 5, 0,15, 4, 8, 6, 2,10 },
  { 6,15,14, 9,11, 3, 0, 8,12, 2,13, 7,10, 4, 5, 1 },
  {10, 2, 8, 4, 7, 6, 1, 5,15,11, 9,14, 3,12,13, 0 },
  { 0, 1, 2, 3, 4, 5, 6, 7, 8, 9,10,11,12,13,14,15 },
  {14,10, 4, 8, 9,15,13, 6, 1,12, 0, 2,11, 7, 5, 3 }
};

#define ROTR64_B(x,n) (((x) >> (n)) | ((x) << (64-(n))))

#define G(r,i,a,b,c,d,m)                      \
  do {                                        \
    a = a + b + m[ blake2b_sigma[r][2*i+0] ]; \
    d = ROTR64_B(d ^ a, 32);                  \
    c = c + d;                                \
    b = ROTR64_B(b ^ c, 24);                  \
    a = a + b + m[ blake2b_sigma[r][2*i+1] ]; \
    d = ROTR64_B(d ^ a, 16);                  \
    c = c + d;                                \
    b = ROTR64_B(b ^ c, 63);                  \
  } while(0)

#define ROUND(r,v,m)                          \
  do {                                        \
    G(r,0,v[ 0],v[ 4],v[ 8],v[12],m);        \
    G(r,1,v[ 1],v[ 5],v[ 9],v[13],m);        \
    G(r,2,v[ 2],v[ 6],v[10],v[14],m);        \
    G(r,3,v[ 3],v[ 7],v[11],v[15],m);        \
    G(r,4,v[ 0],v[ 5],v[10],v[15],m);        \
    G(r,5,v[ 1],v[ 6],v[11],v[12],m);        \
    G(r,6,v[ 2],v[ 7],v[ 8],v[13],m);        \
    G(r,7,v[ 3],v[ 4],v[ 9],v[14],m);        \
  } while(0)

static void blake2b_compress(BLAKE2B_CTX *ctx, const uint8_t block[BLAKE2B_BLOCKBYTES]) {
    uint64_t m[16], v[16];
    for (size_t i = 0; i < 16; ++i) {
        m[i] = ((uint64_t)block[i*8+0]      ) |
               ((uint64_t)block[i*8+1] <<  8) |
               ((uint64_t)block[i*8+2] << 16) |
               ((uint64_t)block[i*8+3] << 24) |
               ((uint64_t)block[i*8+4] << 32) |
               ((uint64_t)block[i*8+5] << 40) |
               ((uint64_t)block[i*8+6] << 48) |
               ((uint64_t)block[i*8+7] << 56);
    }
    for (size_t i = 0; i < 8; ++i) v[i] = ctx->h[i];
    for (size_t i = 0; i < 8; ++i) v[i+8] = blake2b_iv[i];

    v[12] ^= ctx->t[0];
    v[13] ^= ctx->t[1];
    v[14] ^= ctx->f[0];
    v[15] ^= ctx->f[1];

    for (size_t i = 0; i < 12; ++i) ROUND(i, v, m);

    for (size_t i = 0; i < 8; ++i) ctx->h[i] ^= v[i] ^ v[i+8];
}

static void blake2b_init(BLAKE2B_CTX *ctx, size_t outlen) {
    for (size_t i = 0; i < 8; ++i) ctx->h[i] = blake2b_iv[i];
    ctx->h[0] ^= 0x01010000 ^ (uint64_t)outlen;
    ctx->t[0] = ctx->t[1] = 0;
    ctx->f[0] = ctx->f[1] = 0;
    ctx->buflen = 0;
    ctx->outlen = outlen;
    ctx->last_node = 0;
}

static void blake2b_update(BLAKE2B_CTX *ctx, const void *pin, size_t inlen) {
    const uint8_t *in = (const uint8_t *)pin;
    size_t left = ctx->buflen;
    size_t fill = BLAKE2B_BLOCKBYTES - left;

    if (inlen > fill) {
        memcpy(ctx->buf + left, in, fill);
        ctx->t[0] += BLAKE2B_BLOCKBYTES;
        if (ctx->t[0] < BLAKE2B_BLOCKBYTES) ctx->t[1]++;
        blake2b_compress(ctx, ctx->buf);
        in += fill;
        inlen -= fill;
        while (inlen > BLAKE2B_BLOCKBYTES) {
            ctx->t[0] += BLAKE2B_BLOCKBYTES;
            if (ctx->t[0] < BLAKE2B_BLOCKBYTES) ctx->t[1]++;
            blake2b_compress(ctx, in);
            in += BLAKE2B_BLOCKBYTES;
            inlen -= BLAKE2B_BLOCKBYTES;
        }
        left = 0;
    }
    memcpy(ctx->buf + left, in, inlen);
    ctx->buflen = left + inlen;
}

static void blake2b_final(BLAKE2B_CTX *ctx, void *out) {
    uint8_t buffer[BLAKE2B_OUTBYTES];
    ctx->t[0] += ctx->buflen;
    if (ctx->t[0] < ctx->buflen) ctx->t[1]++;
    ctx->f[0] = (uint64_t)-1;

    memset(ctx->buf + ctx->buflen, 0, BLAKE2B_BLOCKBYTES - ctx->buflen);
    blake2b_compress(ctx, ctx->buf);

    for (size_t i = 0; i < 8; ++i) {
        buffer[i*8+0] = (uint8_t)((ctx->h[i]      ) & 0xff);
        buffer[i*8+1] = (uint8_t)((ctx->h[i] >>  8) & 0xff);
        buffer[i*8+2] = (uint8_t)((ctx->h[i] >> 16) & 0xff);
        buffer[i*8+3] = (uint8_t)((ctx->h[i] >> 24) & 0xff);
        buffer[i*8+4] = (uint8_t)((ctx->h[i] >> 32) & 0xff);
        buffer[i*8+5] = (uint8_t)((ctx->h[i] >> 40) & 0xff);
        buffer[i*8+6] = (uint8_t)((ctx->h[i] >> 48) & 0xff);
        buffer[i*8+7] = (uint8_t)((ctx->h[i] >> 56) & 0xff);
    }
    memcpy(out, buffer, ctx->outlen);
}

/* ==================== Utils ==================== */
static void print_hex(const uint8_t *buf, size_t len) {
    for (size_t i=0;i<len;i++) printf("%02x", buf[i]);
    printf("\n");
}

/* read entire file to memory (caller frees) */
static int read_file_all(const char *path, uint8_t **out, size_t *outlen) {
    FILE *f = fopen(path, "rb");
    if (!f) return -1;
    if (fseek(f, 0, SEEK_END) != 0) { fclose(f); return -2; }
    long sz = ftell(f);
    if (sz < 0) { fclose(f); return -3; }
    rewind(f);
    uint8_t *buf = (uint8_t*)malloc((size_t)sz);
    if (!buf) { fclose(f); return -4; }
    size_t n = fread(buf, 1, (size_t)sz, f);
    fclose(f);
    if (n != (size_t)sz) { free(buf); return -5; }
    *out = buf; *outlen = (size_t)sz;
    return 0;
}

/* ==================== Generic hash wrappers ==================== */
static void do_sha256(const uint8_t *msg, size_t len, uint8_t out[32]) {
    SHA256_CTX c; sha256_init(&c); sha256_update(&c, msg, len); sha256_final(&c, out);
}
static void do_sha512(const uint8_t *msg, size_t len, uint8_t out[64]) {
    SHA512_CTX c; sha512_init(&c); sha512_update(&c, msg, len); sha512_final(&c, out);
}
static void do_blake2b(const uint8_t *msg, size_t len, uint8_t out[64]) {
    BLAKE2B_CTX c; blake2b_init(&c, 64); blake2b_update(&c, msg, len); blake2b_final(&c, out);
}

/* ==================== HMAC (RFC 2104) ==================== */
static void hmac_sha256(const uint8_t *key, size_t klen,
                        const uint8_t *msg, size_t mlen,
                        uint8_t out[32]) {
    uint8_t k_ipad[64], k_opad[64];
    uint8_t tk[32];
    if (klen > 64) { do_sha256(key, klen, tk); key = tk; klen = 32; }
    memset(k_ipad, 0, 64); memset(k_opad, 0, 64);
    memcpy(k_ipad, key, klen); memcpy(k_opad, key, klen);
    for (int i=0;i<64;i++){ k_ipad[i]^=0x36; k_opad[i]^=0x5c; }

    SHA256_CTX c;
    uint8_t inner[32];
    sha256_init(&c); sha256_update(&c, k_ipad, 64); sha256_update(&c, msg, mlen); sha256_final(&c, inner);
    sha256_init(&c); sha256_update(&c, k_opad, 64); sha256_update(&c, inner, 32); sha256_final(&c, out);
}

static void hmac_sha512(const uint8_t *key, size_t klen,
                        const uint8_t *msg, size_t mlen,
                        uint8_t out[64]) {
    uint8_t k_ipad[128], k_opad[128];
    uint8_t tk[64];
    if (klen > 128) { do_sha512(key, klen, tk); key = tk; klen = 64; }
    memset(k_ipad, 0, 128); memset(k_opad, 0, 128);
    memcpy(k_ipad, key, klen); memcpy(k_opad, key, klen);
    for (int i=0;i<128;i++){ k_ipad[i]^=0x36; k_opad[i]^=0x5c; }

    SHA512_CTX c;
    uint8_t inner[64];
    sha512_init(&c); sha512_update(&c, k_ipad, 128); sha512_update(&c, msg, mlen); sha512_final(&c, inner);
    sha512_init(&c); sha512_update(&c, k_opad, 128); sha512_update(&c, inner, 64); sha512_final(&c, out);
}

static void hmac_blake2b(const uint8_t *key, size_t klen,
                         const uint8_t *msg, size_t mlen,
                         uint8_t out[64]) {
    /* HMAC over BLAKE2b (not needed in practice since BLAKE2 has keyed mode,
       but implemented here as RFC-2104 generic HMAC) */
    uint8_t k_ipad[128], k_opad[128];
    uint8_t tk[64];
    if (klen > 128) { do_blake2b(key, klen, tk); key = tk; klen = 64; }
    memset(k_ipad, 0, 128); memset(k_opad, 0, 128);
    memcpy(k_ipad, key, klen); memcpy(k_opad, key, klen);
    for (int i=0;i<128;i++){ k_ipad[i]^=0x36; k_opad[i]^=0x5c; }

    BLAKE2B_CTX c;
    uint8_t inner[64];
    blake2b_init(&c, 64); blake2b_update(&c, k_ipad, 128); blake2b_update(&c, msg, mlen); blake2b_final(&c, inner);
    blake2b_init(&c, 64); blake2b_update(&c, k_opad, 128); blake2b_update(&c, inner, 64); blake2b_final(&c, out);
}

/* ==================== Benchmark helpers ==================== */
static double bench_hash(void (*fn)(const uint8_t*, size_t, uint8_t*),
                         size_t outlen,
                         const uint8_t *buf, size_t len, int runs) {
    uint8_t *tmp = (uint8_t*)malloc(outlen);
    if (!tmp) return 0.0;
    clock_t s = clock();
    for (int i=0;i<runs;i++) fn(buf, len, tmp);
    clock_t e = clock();
    free(tmp);
    return (double)(e - s) / CLOCKS_PER_SEC / runs;
}
static double bench_hmac(void (*fn)(const uint8_t*, size_t, const uint8_t*, size_t, uint8_t*),
                         size_t outlen,
                         const uint8_t *key, size_t klen,
                         const uint8_t *buf, size_t len, int runs) {
    uint8_t *tmp = (uint8_t*)malloc(outlen);
    if (!tmp) return 0.0;
    clock_t s = clock();
    for (int i=0;i<runs;i++) fn(key, klen, buf, len, tmp);
    clock_t e = clock();
    free(tmp);
    return (double)(e - s) / CLOCKS_PER_SEC / runs;
}

/* ==================== MAIN ==================== */
static void usage(const char *prog) {
    printf("Usage:\n");
    printf("  %s <ALG> <message>\n", prog);
    printf("  %s <ALG> -f <file_path>\n", prog);
    printf("  %s HMAC-<ALG> <message> <key>\n", prog);
    printf("  %s HMAC-<ALG> -f <file_path> <key>\n", prog);
    printf("  ALG: SHA-256 | SHA-512 | BLAKE2b\n");
}

int main(int argc, char *argv[]) {
    if (argc < 3) { usage(argv[0]); return 1; }

    const char *algorithm = argv[1];
    uint8_t *msg = NULL; size_t mlen = 0;
    uint8_t *key = NULL; size_t klen = 0;
    int is_file = 0;

    if (argc >= 4 && strcmp(argv[2], "-f") == 0) {
        is_file = 1;
        if (argc < 4) { usage(argv[0]); return 2; }
        if (read_file_all(argv[3], &msg, &mlen) != 0) {
            fprintf(stderr, "Failed to read file: %s\n", argv[3]);
            return 3;
        }
        /* for HMAC, key would be argv[4] if present */
        if (argc >= 5) { key = (uint8_t*)argv[4]; klen = strlen(argv[4]); }
    } else {
        /* message is argv[2]; for HMAC, key is argv[3] */
        msg  = (uint8_t*)argv[2];
        mlen = strlen(argv[2]);
        if (argc >= 4) { key = (uint8_t*)argv[3]; klen = strlen(argv[3]); }
    }

    int is_hmac = 0;
    const char *base = algorithm;
    if (strncmp(algorithm, "HMAC-", 5) == 0) { is_hmac = 1; base = algorithm + 5; }

    /* buffers */
    uint8_t out256[32]; uint8_t out512[64];
    double t = 0.0;
    int runs = 600; /* balanced for GUI; adjust if needed */

    if (!is_hmac) {
        if (strcmp(base, "SHA-256") == 0) {
            do_sha256(msg, mlen, out256);
            t = bench_hash(do_sha256, 32, msg, mlen, runs);
            printf("SHA-256: "); print_hex(out256, 32);
            printf("Time: %.9f\n", t);
            printf("Benchmark: %.9f sec/hash\n", t);
            printf("Memory usage: %zu bytes\n", sizeof(SHA256_CTX));
        } else if (strcmp(base, "SHA-512") == 0) {
            do_sha512(msg, mlen, out512);
            t = bench_hash(do_sha512, 64, msg, mlen, runs);
            printf("SHA-512: "); print_hex(out512, 64);
            printf("Time: %.9f\n", t);
            printf("Benchmark: %.9f sec/hash\n", t);
            printf("Memory usage: %zu bytes\n", sizeof(SHA512_CTX));
        } else if (strcmp(base, "BLAKE2b") == 0) {
            do_blake2b(msg, mlen, out512);
            t = bench_hash(do_blake2b, 64, msg, mlen, runs);
            printf("BLAKE2b: "); print_hex(out512, 64);
            printf("Time: %.9f\n", t);
            printf("Benchmark: %.9f sec/hash\n", t);
            printf("Memory usage: %zu bytes\n", sizeof(BLAKE2B_CTX));
        } else {
            fprintf(stderr, "Unsupported algorithm. Use: SHA-256, SHA-512, BLAKE2b\n");
            if (is_file && msg) free(msg);
            return 4;
        }
    } else {
        if (!key || klen == 0) {
            fprintf(stderr, "HMAC requires a non-empty key.\n");
            if (is_file && msg) free(msg);
            return 5;
        }
        if (strcmp(base, "SHA-256") == 0) {
            hmac_sha256(key, klen, msg, mlen, out256);
            t = bench_hmac(hmac_sha256, 32, key, klen, msg, mlen, runs);
            printf("HMAC-SHA256: "); print_hex(out256, 32);
            printf("Time: %.9f\n", t);
            printf("Benchmark: %.9f sec/hash\n", t);
            /* rough accounting: two contexts + pads */
            printf("Memory usage: %zu bytes\n", (size_t)(2*sizeof(SHA256_CTX) + 128));
        } else if (strcmp(base, "SHA-512") == 0) {
            hmac_sha512(key, klen, msg, mlen, out512);
            t = bench_hmac(hmac_sha512, 64, key, klen, msg, mlen, runs);
            printf("HMAC-SHA512: "); print_hex(out512, 64);
            printf("Time: %.9f\n", t);
            printf("Benchmark: %.9f sec/hash\n", t);
            printf("Memory usage: %zu bytes\n", (size_t)(2*sizeof(SHA512_CTX) + 256));
        } else if (strcmp(base, "BLAKE2b") == 0) {
            hmac_blake2b(key, klen, msg, mlen, out512);
            t = bench_hmac(hmac_blake2b, 64, key, klen, msg, mlen, runs);
            printf("HMAC-BLAKE2b: "); print_hex(out512, 64);
            printf("Time: %.9f\n", t);
            printf("Benchmark: %.9f sec/hash\n", t);
            printf("Memory usage: %zu bytes\n", (size_t)(2*sizeof(BLAKE2B_CTX) + 256));
        } else {
            fprintf(stderr, "Unsupported HMAC algorithm. Use: HMAC-SHA256, HMAC-SHA512, HMAC-BLAKE2b\n");
            if (is_file && msg) free(msg);
            return 6;
        }
    }

    if (is_file && msg) free(msg);
    return 0;
}
