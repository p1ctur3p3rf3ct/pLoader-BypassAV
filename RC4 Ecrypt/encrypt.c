#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef NTSTATUS (WINAPI* _SystemFunction033)(struct ustring*, struct ustring*);

struct ustring {
    DWORD Length;
    DWORD MaximumLength;
    PVOID Buffer;
};

unsigned char key[] = "Sup333RStr0ngK333y";

int main(int argc, char** argv) {

    if (argc != 3) {
        printf("Usage: %s <input.bin> <output.bin>\n", argv[0]);
        printf("  RC4 is symmetric: run twice with same key to decrypt.\n");
        return 1;
    }

    FILE* in = fopen(argv[1], "rb");
    if (!in) {
        printf("[-] fopen('%s') failed\n", argv[1]);
        return 1;
    }

    fseek(in, 0, SEEK_END);
    long fsize = ftell(in);
    fseek(in, 0, SEEK_SET);

    if (fsize <= 0) {
        printf("[-] File is empty or ftell failed\n");
        fclose(in);
        return 1;
    }

    PBYTE buf = (PBYTE)malloc((size_t)fsize);
    if (!buf) {
        printf("[-] malloc failed\n");
        fclose(in);
        return 1;
    }

    if (fread(buf, 1, (size_t)fsize, in) != (size_t)fsize) {
        printf("[-] fread failed\n");
        free(buf);
        fclose(in);
        return 1;
    }
    fclose(in);

    printf("[+] Read %ld bytes from %s\n", fsize, argv[1]);

    HMODULE hAdvapi32 = LoadLibraryA("advapi32.dll");
    _SystemFunction033 SF033 =
        (_SystemFunction033)GetProcAddress(hAdvapi32, "SystemFunction033");
    if (!SF033) {
        printf("[-] SystemFunction033 not found\n");
        free(buf);
        return 1;
    }

    DWORD klen = (DWORD)strlen((char*)key);

    struct ustring data = { (DWORD)fsize, (DWORD)fsize, buf };
    struct ustring k    = { klen, klen, key };

    NTSTATUS st = SF033(&data, &k);
    if (st != 0) {
        printf("[-] SystemFunction033 failed: 0x%08X\n", st);
        free(buf);
        return 1;
    }

    FILE* out = fopen(argv[2], "wb");
    if (!out) {
        printf("[-] fopen('%s') failed\n", argv[2]);
        free(buf);
        return 1;
    }

    if (fwrite(buf, 1, (size_t)fsize, out) != (size_t)fsize) {
        printf("[-] fwrite failed\n");
        fclose(out);
        free(buf);
        return 1;
    }
    fclose(out);

    printf("[+] Wrote %ld bytes to %s\n", fsize, argv[2]);

    SecureZeroMemory(buf, (SIZE_T)fsize);
    free(buf);
    return 0;
}