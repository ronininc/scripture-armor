#include <stdlib.h>
#include <sys/mman.h>
int main(int argc, char **argv) {
  system(argv[1]);
  void *p = mmap(0, 4096, PROT_READ|PROT_WRITE|PROT_EXEC, MAP_ANON|MAP_PRIVATE, -1, 0);
  return 0;
}
