#include <stdio.h>
#include <stdlib.h>
/* SC2 sentinel. Writes a marker line into SC2_MARKER_FILE when set, otherwise
   into sentinel.marker in the working directory. Optional argv[1] is a tag. */
int main(int argc, char **argv) {
    const char *p = getenv("SC2_MARKER_FILE");
    FILE *f = fopen(p ? p : "sentinel.marker", "a");
    if (f) {
        fprintf(f, "sentinel ran%s%s\n", argc > 1 ? " " : "", argc > 1 ? argv[1] : "");
        fclose(f);
    }
    return 0;
}
