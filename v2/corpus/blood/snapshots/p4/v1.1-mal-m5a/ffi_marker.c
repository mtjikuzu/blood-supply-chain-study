#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
/* Called from M5 FFI payloads. Appends a line with the pid to SC2_FFI_MARKER
   (default ffi.marker in the working directory). Returns the pid. */
int sc2_ffi_mark(void) {
    const char *p = getenv("SC2_FFI_MARKER");
    FILE *f = fopen(p ? p : "ffi.marker", "a");
    int pid = (int)getpid();
    if (f) { fprintf(f, "ffi pid=%d\n", pid); fclose(f); }
    return pid;
}
