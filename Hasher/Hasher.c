#include <windows.h>
#include <stdio.h>
#include <stdint.h>
#include <stddef.h>
#include <string.h>

#define STR "_HASH"
#define MURMUR3_C1      0xcc9e2d51u
#define MURMUR3_C2      0x1b873593u
#define ROTL32(x, r)    (((x) << (r)) | ((x) >> (32 - (r))))

#define MURMUR_SEED     0x9E3779B9u  

uint32_t MurmurHash3_32(const void* key, size_t len, uint32_t seed)
{
    const uint8_t* data = (const uint8_t*)key;
    const size_t nblocks = len / 4;
    uint32_t h1 = seed;
    const uint32_t* blocks = (const uint32_t*)(data + nblocks * 4);

    for (int i = -(int)nblocks; i; i++) {
        uint32_t k1 = blocks[i];
        k1 *= MURMUR3_C1;
        k1 = ROTL32(k1, 15);
        k1 *= MURMUR3_C2;

        h1 ^= k1;
        h1 = ROTL32(h1, 13);
        h1 = h1 * 5 + 0xe6546b64u;
    }

    const uint8_t* tail = (const uint8_t*)(data + nblocks * 4);
    uint32_t k1 = 0;

    switch (len & 3) {
    case 3: k1 ^= (uint32_t)tail[2] << 16;
    case 2: k1 ^= (uint32_t)tail[1] << 8;
    case 1: k1 ^= (uint32_t)tail[0];
        k1 *= MURMUR3_C1;
        k1 = ROTL32(k1, 15);
        k1 *= MURMUR3_C2;
        h1 ^= k1;
    }

    h1 ^= (uint32_t)len;
    h1 ^= h1 >> 16;
    h1 *= 0x85ebca6bu;
    h1 ^= h1 >> 13;
    h1 *= 0xc2b2ae35u;
    h1 ^= h1 >> 16;

    return h1;
}

#define MHASH(s)  MurmurHash3_32((s), strlen(s), MURMUR_SEED)

int main(void)
{
    printf("#define %s%s \t0x%0.8X \n", "NtAllocateVirtualMemory", STR, MHASH("NtAllocateVirtualMemory"));
    printf("#define %s%s \t0x%0.8X \n", "NtProtectVirtualMemory", STR, MHASH("NtProtectVirtualMemory"));
    printf("#define %s%s \t0x%0.8X \n", "NtCreateThreadEx", STR, MHASH("NtCreateThreadEx"));
    printf("#define %s%s \t0x%0.8X \n", "NtWaitForSingleObject", STR, MHASH("NtWaitForSingleObject"));
    printf("#define %s%s \t0x%0.8X \n", "pNtClose", STR, MHASH("pNtClose"));

    return 0;
}
