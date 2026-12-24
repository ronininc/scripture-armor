/* Runs the phone's engine on this computer: run-engine <tools.js> <seconds> <folder> <name>... */
#include "../../main/cpp/engine.h"
#include <stdio.h>
#include <stdlib.h>

static uint8_t *slurp(const char *path, size_t *size) {
    FILE *f = fopen(path, "rb");
    if (!f) { perror(path); exit(2); }
    fseek(f, 0, SEEK_END); *size = (size_t)ftell(f); rewind(f);
    uint8_t *b = calloc(*size + 1, 1);
    if (!b || fread(b, 1, *size, f) != *size) exit(2);
    fclose(f);
    return b;
}

int main(int argc, char **argv) {
    if (argc < 4) return 2;
    size_t n; int ok, count = argc - 4;
    char *script = (char *)slurp(argv[1], &n), path[4096];
    armor_file *files = calloc((size_t)count + 1, sizeof *files);
    for (int i = 0; i < count; i++) {
        snprintf(path, sizeof path, "%s/%s", argv[3], argv[i + 4]);
        files[i].name = argv[i + 4]; files[i].data = slurp(path, &files[i].size);
    }
    char *out = armor_run(script, n, files, count, 512u * 1024 * 1024, atoi(argv[2]), &ok);
    puts(out);
    return ok ? 0 : 1;
}
