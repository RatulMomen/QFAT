// fwscan.c - basic static firmware analysis tool
// build: gcc fwscan.c -o fwscan -lm
// usage: ./fwscan <file>
// performs: magic byte detection, shannon entropy, printable string extraction

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <math.h>

#define BUF 4096
#define MINSTR 4
#define MAX_STRINGS 40

struct magic {
    char bytes[8];
    int len;
    char *name;
};

// covers common firmware/container formats; not exhaustive
struct magic magics[] = {
    { {0x7f,'E','L','F'}, 4, "ELF binary" },
    { {0x1f,0x8b}, 2, "gzip" },
    { {'h','s','q','s'}, 4, "squashfs" },
    { {0x27,0x05,0x19,0x56}, 4, "uboot uImage" },
    { {'P','K',0x03,0x04}, 4, "zip/jffs2-ish" },
    { {0x85,0x19}, 2, "JFFS2" },
    { {'B','Z','h'}, 3, "bzip2" },
};
int nmagic = 7;

void guess_magic(unsigned char *buf, int n) {
    int i;
    for (i = 0; i < nmagic; i++) {
        if (n >= magics[i].len && memcmp(buf, magics[i].bytes, magics[i].len) == 0) {
            printf("[+] magic match: %s\n", magics[i].name);
        }
    }
}

double entropy(unsigned char *buf, int n) {
    int counts[256];
    int i;
    for (i = 0; i < 256; i++) counts[i] = 0;
    for (i = 0; i < n; i++) counts[buf[i]]++;

    double e = 0;
    for (i = 0; i < 256; i++) {
        if (counts[i] == 0) continue;
        double p = (double)counts[i] / n;
        e -= p * (log(p) / log(2));
    }
    return e;
}

void dump_strings(unsigned char *buf, int n) {
    char tmp[BUF]; // strings longer than BUF are truncated
    int ti = 0;
    int i;
    int printed = 0;
    for (i = 0; i < n; i++) {
        if (buf[i] >= 32 && buf[i] < 127) {
            if (ti < BUF - 1) tmp[ti++] = buf[i];
        } else {
            if (ti >= MINSTR) {
                tmp[ti] = 0;
                printf("%s\n", tmp);
                printed++;
                if (printed > MAX_STRINGS) {
                    printf("... (output capped at %d strings)\n", MAX_STRINGS);
                    return;
                }
            }
            ti = 0;
        }
    }
    // flush trailing string if the buffer ends on a printable run
    if (ti >= MINSTR && printed <= MAX_STRINGS) {
        tmp[ti] = 0;
        printf("%s\n", tmp);
    }
}

int main(int argc, char **argv) {
    if (argc < 2) {
        printf("usage: %s <firmware file>\n", argv[0]);
        return 1;
    }

    FILE *f = fopen(argv[1], "rb");
    if (!f) {
        printf("error: could not open file\n");
        return 1;
    }

    // reads the entire file into memory; not suitable for very large images
    fseek(f, 0, SEEK_END);
    long size = ftell(f);
    fseek(f, 0, SEEK_SET);

    unsigned char *data = malloc(size);
    size_t rd = fread(data, 1, size, f);
    fclose(f);
    if ((long)rd != size) {
        printf("warning: short read (%zu of %ld bytes)\n", rd, size);
    }

    printf("=== fwscan: %s ===\n", argv[1]);
    printf("size: %ld bytes\n", size);

    guess_magic(data, size > 8 ? 8 : size);

    double e = entropy(data, size);
    printf("entropy: %.2f / 8.0\n", e);
    if (e > 7.5) {
        printf("[!] high entropy - likely compressed or encrypted data\n");
    }

    printf("\n--- printable strings (max %d) ---\n", MAX_STRINGS);
    dump_strings(data, size);

    free(data);
    return 0;
}
