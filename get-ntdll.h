#pragma once

#include <windows.h>
#include <winternl.h>
#include <stdint.h>
#include <string.h>
#include <intrin.h>      // __readgsqword / __readfsdword

#define MURMUR_SEED 0x9E3779B9u

#define MURMUR3_C1   0xcc9e2d51u
#define MURMUR3_C2   0x1b873593u
#define ROTL32(x, r) (((x) << (r)) | ((x) >> (32 - (r))))

uint32_t MurmurHash3_32(const void* key, size_t len, uint32_t seed)
{
    const uint8_t* data = (const uint8_t*)key;
    const size_t nblocks = len / 4;
    uint32_t h1 = seed;
    const uint32_t* blocks = (const uint32_t*)(data + nblocks * 4);
    int i;

    for (i = -(int)nblocks; i; i++) {
        uint32_t k1 = blocks[i];
        k1 *= MURMUR3_C1;
        k1 = ROTL32(k1, 15);
        k1 *= MURMUR3_C2;

        h1 ^= k1;
        h1 = ROTL32(h1, 13);
        h1 = h1 * 5 + 0xe6546b64u;
    }

    {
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
    }

    h1 ^= (uint32_t)len;
    h1 ^= h1 >> 16;
    h1 *= 0x85ebca6bu;
    h1 ^= h1 >> 13;
    h1 *= 0xc2b2ae35u;
    h1 ^= h1 >> 16;

    return h1;
}

static BOOL WideContainsAsciiCI(const WCHAR* hay, const char* needle)
{
    size_t nlen = strlen(needle);
    const WCHAR* p;
    size_t j;

    if (nlen == 0) return TRUE;

    for (p = hay; *p; ++p) {
        if ((WCHAR)(*p | 0x20) == (WCHAR)(needle[0] | 0x20)) {
            j = 1;
            for (; j < nlen; ++j) {
                if (!p[j]) return FALSE;
                if ((WCHAR)(p[j] | 0x20) != (WCHAR)(needle[j] | 0x20)) break;
            }
            if (j == nlen) return TRUE;
        }
    }
    return FALSE;
}

PVOID GetNtdllProcByHash(uint32_t hash)
{
#ifdef _WIN64
    PPEB pPeb = (PPEB)__readgsqword(0x60);
#else
    PPEB pPeb = (PPEB)__readfsdword(0x30);
#endif
    PPEB_LDR_DATA pLdr = pPeb->Ldr;
    PLDR_DATA_TABLE_ENTRY pEntry =
        (PLDR_DATA_TABLE_ENTRY)pLdr->InMemoryOrderModuleList.Flink;

    PVOID ntdllBase = NULL;

    while (pEntry) {
        if (pEntry->FullDllName.Length != 0) {
            WCHAR wname[MAX_PATH];
            DWORD len = pEntry->FullDllName.Length / sizeof(WCHAR);
            DWORD k;

            if (len >= MAX_PATH) len = MAX_PATH - 1;
            for (k = 0; k < len; ++k)
                wname[k] = pEntry->FullDllName.Buffer[k];
            wname[len] = L'\0';

            if (WideContainsAsciiCI(wname, "ntdll.dll")) {
                ntdllBase = pEntry->Reserved2[0];
                break;
            }
        }
        else {
            break;
        }
        pEntry = *(PLDR_DATA_TABLE_ENTRY*)pEntry;
    }

    if (!ntdllBase) return NULL;

    {
        PBYTE pBase = (PBYTE)ntdllBase;
        PIMAGE_DOS_HEADER pDos = (PIMAGE_DOS_HEADER)pBase;
        PIMAGE_NT_HEADERS pNt;
        PIMAGE_EXPORT_DIRECTORY pExp;
        PDWORD names;
        PDWORD funcs;
        PWORD ords;
        DWORD i;

        if (pDos->e_magic != IMAGE_DOS_SIGNATURE) return NULL;
        pNt = (PIMAGE_NT_HEADERS)(pBase + pDos->e_lfanew);
        if (pNt->Signature != IMAGE_NT_SIGNATURE) return NULL;

        pExp = (PIMAGE_EXPORT_DIRECTORY)(
            pBase + pNt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress);
        if (!pExp || pExp->NumberOfNames == 0) return NULL;

        names = (PDWORD)(pBase + pExp->AddressOfNames);
        funcs = (PDWORD)(pBase + pExp->AddressOfFunctions);
        ords = (PWORD)(pBase + pExp->AddressOfNameOrdinals);

        for (i = 0; i < pExp->NumberOfNames; ++i) {
            CHAR* pName = (CHAR*)(pBase + names[i]);
            if (MurmurHash3_32(pName, strlen(pName), MURMUR_SEED) == hash)
                return (PVOID)(pBase + funcs[ords[i]]);
        }
    }

    return NULL;
}