/* trouble.c -- test-only fixture: runs the command line given to it under
 * the conditions the harnesses' "trouble" snapshot is about.
 *
 *  - Source:root.txt and Source:Sub are held under exclusive locks, so
 *    AmiSnap can list them but not open them. Only a real filesystem
 *    enforces that (run-ffs.sh); Copperline's HOSTFS ignores it. The
 *    file's archive bit is cleared first, or AmiSnap would see it as
 *    unchanged and have no reason to open it.
 *  - The newest manifest (snapshot-other's, of a different SOURCE) is first renamed to a far-future snapid, so the
 *    clock is behind the repository. (The id isn't stored inside an
 *    unencrypted manifest, so the renamed snapshot stays valid.)
 *
 * Never shipped -- same convention as this repo's own stage.c.
 */
#include <stdio.h>
#include <string.h>

#include <dos/dos.h>
#include <dos/dostags.h>
#include <proto/dos.h>

static int rename_newest(void)
{
    struct FileInfoBlock *fib = AllocDosObject(DOS_FIB, NULL);
    BPTR dir = Lock((STRPTR)"Repo:snapshots", ACCESS_READ);
    char newest[32] = "", from[64];

    if (fib && dir && Examine(dir, fib)) {
        while (ExNext(dir, fib)) {
            const char *n = (const char *)fib->fib_FileName;
            if (strlen(n) == 19 && strcmp(n, newest) > 0)
                strcpy(newest, n);
        }
    }
    if (dir) UnLock(dir);
    if (fib) FreeDosObject(DOS_FIB, fib);
    snprintf(from, sizeof(from), "Repo:snapshots/%s", newest);
    return newest[0] && Rename((STRPTR)from, (STRPTR)"Repo:snapshots/0000ffff00000000.mf");
}

int main(int argc, char **argv)
{
    FILE *log = fopen("Results:trouble.log", "w");
    char cmdline[512] = "";
    BPTR file, dir;
    int i, renamed;

    if (!log) return 20;
    for (i = 1; i < argc; i++) {
        if (i > 1) strcat(cmdline, " ");
        strcat(cmdline, argv[i]);
    }
    renamed = rename_newest();
    SetProtection((STRPTR)"Source:root.txt", FIBF_DELETE);
    file = Lock((STRPTR)"Source:root.txt", EXCLUSIVE_LOCK);
    dir = Lock((STRPTR)"Source:Sub", EXCLUSIVE_LOCK);
    fprintf(log, "trouble: renamed=%d file=%d dir=%d\n", renamed, file != 0, dir != 0);
    fprintf(log, "trouble: rc=%ld\n", (long)SystemTags((STRPTR)cmdline, TAG_DONE));
    if (dir) UnLock(dir);
    if (file) UnLock(file);
    fclose(log);
    return 0;
}
