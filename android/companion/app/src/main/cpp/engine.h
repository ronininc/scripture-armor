#ifndef ARMOR_ENGINE_H
#define ARMOR_ENGINE_H
#include <stddef.h>
#include <stdint.h>

typedef struct { const char *name; const uint8_t *data; size_t size; } armor_file;

/* Runs one check in a fresh JavaScript machine and destroys it. Returns text the
 * caller frees: the result (*ok = 1) or the reason it stopped (*ok = 0). */
char *armor_run(const char *script, size_t script_size, const armor_file *files, int count,
                size_t memory_limit, int seconds, int *ok);
#endif
