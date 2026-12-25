/* shorten.c -- test-only fixture: cuts every object name in Repo: to 30
 * characters, as in a repository copied from an OFS or FFS disk. On such a
 * disk the names are short already, so it finds nothing to do.
 *
 * Never shipped -- same convention as this repo's own stage.c.
 */
#include <stdio.h>
#include <string.h>

#include <dos/dos.h>
#include <proto/dos.h>

/* Finds an entry of `path` longer than `min` characters that sorts after
 * `after`, lowest first. Starts afresh each call, so renaming is safe. */
static int next_entry(const char *path, const char *after, size_t min, char *out)
{
    struct FileInfoBlock *fib = AllocDosObject(DOS_FIB, NULL);
    BPTR dir = Lock((STRPTR)path, ACCESS_READ);

    out[0] = '\0';
    if (fib && dir && Examine(dir, fib)) {
        while (ExNext(dir, fib)) {
            const char *n = (const char *)fib->fib_FileName;
            if (strlen(n) > min && strcmp(n, after) > 0 && (!out[0] || strcmp(n, out) < 0))
                strcpy(out, n);
        }
    }
    if (dir) UnLock(dir);
    if (fib) FreeDosObject(DOS_FIB, fib);
    return out[0] != '\0';
}

int main(void)
{
    FILE *log = fopen("Results:shorten.log", "w");
    char bucket[108], last[108] = "", name[108], dir[160], from[300], to[300];
    int done = 0, failed = 0;

    if (!log) return 20;
    while (next_entry("Repo:objects", last, 0, bucket)) {
        strcpy(last, bucket);
        snprintf(dir, sizeof(dir), "Repo:objects/%s", bucket);
        while (!failed && next_entry(dir, "", 30, name)) {
            snprintf(from, sizeof(from), "%s/%s", dir, name);
            snprintf(to, sizeof(to), "%s/%.30s", dir, name);
            if (Rename((STRPTR)from, (STRPTR)to)) done++;
            else failed++;
        }
    }
    fprintf(log, "shorten: %d renamed, %d failed\n", done, failed);
    fclose(log);
    return 0;
}
