/* links.c -- test-only fixture for soft and hard links.
 *
 * `links MAKE`          makes Source:Links/ with every kind of link
 * `links SPOIL <root>`  puts plain files where two of the restored links are
 * `links SPOIL <root> WIPE`  deletes it all again: xdftool can't read soft links
 * `links SPOIL <root> BLOCK`  makes <root> with a file and a drawer that are
 *                            each other's kind in the snapshot
 * `links SPOIL <n> FILL`     fills Restored: until <n> blocks are free, or
 *                            does nothing if that isn't an OFS or FFS disk
 * `links SPOIL <root> EDIT`   changes one thing about each of several files
 * `links SPOIL <root> EXTRA`  adds to a restored copy what isn't in the snapshot
 * `links SPOIL <root> REPO`, `LINK`, `JOURNAL`  another repository, a link in
 *                            a drawer's place, a broken journal; UN... undoes
 * `links SPOIL <root> SWAP`  a link where there was a file, to that file
 * `links SPOIL <root> CUT`  damages the list of a RESTORE KEEPOLD
 * `links SHOW <root> <log> [ALL]`  writes what is there: type, target, date,
 *                            comment; ALL: protection and dates of each, too
 *
 * Never shipped -- same convention as this repo's own stage.c.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <dos/dos.h>
#include <dos/dosextens.h>
#include <exec/memory.h>
#include <proto/dos.h>
#include <proto/exec.h>

static void put(const char *path, const char *text)
{
    BPTR f = Open((STRPTR)path, MODE_NEWFILE);
    if (f) { Write(f, (APTR)text, (LONG)strlen(text)); Close(f); }
}

static void drawer(const char *path)
{
    BPTR l = CreateDir((STRPTR)path);
    if (l) UnLock(l);
}

static void hard(const char *path, const char *target)
{
    BPTR l = Lock((STRPTR)target, ACCESS_READ);
    if (!l || !MakeLink((STRPTR)path, (LONG)l, LINK_HARD)) printf("no hard link %s\n", path);
    if (l) UnLock(l);
}

static void date(const char *path, LONG days)
{
    struct DateStamp d;
    d.ds_Days = days; d.ds_Minute = 2; d.ds_Tick = 3;
    SetFileDate((STRPTR)path, &d);
}

static void soft(const char *path, const char *target)
{
    if (!MakeLink((STRPTR)path, (LONG)target, LINK_SOFT)) printf("no soft link %s\n", path);
}

static void make(void)
{
    drawer("Source:Links");
    drawer("Source:Links/D");
    drawer("Source:Links/E");
    drawer("Source:Links/Skip");
    put("Source:Links/D/orig", "linked contents");
    SetComment((STRPTR)"Source:Links/D/orig", (STRPTR)"the original");
    put("Source:Links/Skip/x", "excluded target");
    /* "A" sorts before what it links to. */
    hard("Source:Links/A", "Source:Links/D/orig");
    hard("Source:Links/E/hard", "Source:Links/D/orig");
    hard("Source:Links/harddir", "Source:Links/D");
    hard("Source:Links/outside", "Source:root.txt");
    hard("Source:Links/outsidedir", "Source:Sub");
    hard("Source:Links/x", "Source:Links/Skip/x");
    soft("Source:Links/soft", "D/orig");
    soft("Source:Links/E/up", "/D/orig");
    soft("Source:Links/dangling", "Nowhere:at/all");
    put("Source:Links/exclude", "Skip/\n");
    date("Source:Links/D/orig", 1000);
    date("Source:Links/D", 1001);
    date("Source:Links/E", 1002);
}

static void spoil(const char *root)
{
    char a[200];
    sprintf(a, "%s/E/hard", root); DeleteFile((STRPTR)a); put(a, "not a link");
    sprintf(a, "%s/soft", root);   DeleteFile((STRPTR)a); put(a, "not a link");
}

static void wipe(const char *root)
{
    static const char *const names[] = {
        "A", "E/hard", "E/up", "harddir", "outside", "x", "soft", "dangling", "exclude", "D/orig", "D/new", "D/sub/deep", "D/sub",
        "Skip/more", "Skip/x", "Skip", "outsidedir/x", "outsidedir", "D", "E", ""
    };
    char a[200];
    size_t i;

    for (i = 0; i < sizeof(names) / sizeof(names[0]); i++) {
        sprintf(a, "%s%s%s", root, names[i][0] ? "/" : "", names[i]);
        /* Not for all: on the dangling link it asks for the volume. */
        if (strcmp(names[i], "outside") == 0) SetProtection((STRPTR)a, 0);
        DeleteFile((STRPTR)a);
    }
}

static void block(const char *root)
{
    char a[200];

    drawer(root);
    sprintf(a, "%s/D", root); put(a, "in the way");
    sprintf(a, "%s/x", root); drawer(a);
}

static void edit(const char *root)
{
    struct DateStamp d;
    char a[200];

    sprintf(a, "%s/D/orig", root);
    put(a, "LINKED contents"); /* as long, and as old */
    SetComment((STRPTR)a, (STRPTR)"the original");
    d.ds_Days = 1000; d.ds_Minute = 2; d.ds_Tick = 3;
    SetFileDate((STRPTR)a, &d);
    sprintf(a, "%s/E/new", root); put(a, "new");
    sprintf(a, "%s/exclude", root); SetProtection((STRPTR)a, FIBF_DELETE);
    sprintf(a, "%s/outside", root); SetComment((STRPTR)a, (STRPTR)"another");
    sprintf(a, "%s/x", root); DeleteFile((STRPTR)a);
    sprintf(a, "%s/Skip/more", root); put(a, "excluded");
}

static void extra(const char *root)
{
    char a[200], b[200];

    sprintf(a, "%s/D/new", root); put(a, "new");
    sprintf(a, "%s/D/sub", root); drawer(a);
    sprintf(a, "%s/D/sub/deep", root); put(a, "new");
    SetProtection((STRPTR)a, FIBF_DELETE);
    /* The same file to the filesystem, though not to a list of names. */
    sprintf(a, "%s/D/orig", root); sprintf(b, "%s/D/ORIG", root);
    Rename((STRPTR)a, (STRPTR)b);
    sprintf(a, "%s/E/tonew", root); hard(a, "Source:root.txt");
    sprintf(b, "%s/exclude", root);
    sprintf(a, "%s/E/hard2", root); hard(a, b);
    sprintf(a, "%s/E/soft2", root); soft(a, "/D");
    sprintf(a, "%s/zz", root); put(a, "new");
    /* Left out by the rules, and named by SNAPSHOT as left out. */
    sprintf(a, "%s/Skip", root); drawer(a);
    sprintf(a, "%s/Skip/x", root); put(a, "mine");
    sprintf(a, "%s/outsidedir", root); drawer(a);
    sprintf(a, "%s/outsidedir/x", root); put(a, "mine");
}

static void special(const char *root, const char *what)
{
    char a[200], b[240];
    int undo = strncmp(what, "UN", 2) == 0;

    if (strcmp(what, "LINK") == 0) {
        sprintf(a, "%s/E/hard", root); DeleteFile((STRPTR)a);
        sprintf(a, "%s/E/up", root); DeleteFile((STRPTR)a);
        sprintf(a, "%s/E", root); DeleteFile((STRPTR)a);
        soft(a, "D");
        return;
    }
    if (strcmp(what, "SWAP") == 0) { /* x becomes a link to the same thing */
        sprintf(a, "%s/x", root);
        sprintf(b, "%s/zx", root);
        if (Rename((STRPTR)a, (STRPTR)b)) soft(a, b);
        return;
    }
    if (strcmp(what, "CUT") == 0) { /* undo.h's list, cut short */
        sprintf(a, "%s/amisnap-undo/list", root);
        put(a, "AmiSnap undo 1\n");
        return;
    }
    if (strcmp(what, "UNCUT") == 0) { /* all of that drawer, and the journal's */
        static const char *const names[] = {
            "amisnap-undo/old/D/orig", "amisnap-undo/old/D", "amisnap-undo/old", "amisnap-undo/list",
            "amisnap-undo", "amisnap-restore.tmp/journal", "amisnap-restore.tmp"
        };
        size_t i;

        for (i = 0; i < sizeof(names) / sizeof(names[0]); i++) {
            sprintf(a, "%s/%s", root, names[i]);
            if (!DeleteFile((STRPTR)a)) printf("cannot delete %s\n", a);
        }
        return;
    }
    if (strstr(what, "REPO")) {
        sprintf(a, "%s/snapshots", root);
        sprintf(b, "%s/0123456789abcdef.mf", a);
    } else {
        sprintf(a, "%s/amisnap-restore.tmp", root);
        sprintf(b, "%s/journal", a);
    }
    if (undo) { DeleteFile((STRPTR)b); DeleteFile((STRPTR)a); }
    else { drawer(a); put(b, "AmiSnap unfinished restore 2\n"); }
}

static LONG free_blocks(void)
{
    struct InfoData *id = AllocVec(sizeof(*id), MEMF_PUBLIC | MEMF_CLEAR);
    BPTR l = Lock((STRPTR)"Restored:", ACCESS_READ);
    LONG n = -1;

    if (id && l && Info(l, id) && id->id_BytesPerBlock <= 512) n = id->id_NumBlocks - id->id_NumBlocksUsed;
    if (l) UnLock(l);
    FreeVec(id);
    return n;
}

/* Two files, the second for what the first left over, then empty ones: a
 * block each. */
static void fill(LONG want)
{
    static char buf[8192];
    char name[40];
    LONG n, i;
    BPTR f;

    for (i = 0; i < 2; i++) {
        n = free_blocks();
        if (n < 0) return;
        sprintf(name, "Restored:fill%s", i ? "-2" : "");
        f = Open((STRPTR)name, MODE_NEWFILE);
        for (n = (n - want - 12) * 480; f && n > 0; n -= sizeof(buf))
            Write(f, buf, n < (LONG)sizeof(buf) ? n : (LONG)sizeof(buf));
        if (f) Close(f);
    }
    for (i = 0; free_blocks() > want && i < 100; i++) {
        sprintf(name, "Restored:fill%ld", (long)i);
        put(name, "");
    }
}

static void unfill(void)
{
    char name[40];
    LONG i;

    DeleteFile((STRPTR)"Restored:fill");
    DeleteFile((STRPTR)"Restored:fill-2");
    for (i = 0; i < 100; i++) {
        sprintf(name, "Restored:fill%ld", (long)i);
        DeleteFile((STRPTR)name);
    }
}

static int show_all;

static void show(FILE *log, const char *root, const char *sub)
{
    static struct FileInfoBlock *fib;
    char path[300], text[1024];
    BPTR l, d;

    sprintf(path, "%s%s", root, sub);
    d = Lock((STRPTR)path, ACCESS_READ);
    fib = AllocDosObject(DOS_FIB, NULL);
    if (!d || !fib || !Examine(d, fib)) { fprintf(log, "%s: missing\n", path); return; }
    fprintf(log, "%s/ date=%ld\n", sub, (long)fib->fib_Date.ds_Days);
    while (ExNext(d, fib)) {
        LONG type = fib->fib_DirEntryType;

        text[0] = '\0';
        if (type == ST_SOFTLINK) {
            if (ReadLink(((struct FileLock *)BADDR(d))->fl_Task, d, fib->fib_FileName, (STRPTR)text,
                         sizeof(text)) <= 0)
                strcpy(text, "?");
        } else if (type == ST_LINKDIR || type == ST_LINKFILE) {
            sprintf(path, "%s%s/%s", root, sub, (char *)fib->fib_FileName);
            l = Lock((STRPTR)path, ACCESS_READ);
            if (!l || !NameFromLock(l, (STRPTR)text, sizeof(text))) strcpy(text, "?");
            if (l) UnLock(l);
        }
        fprintf(log, "%s/%s type=%ld size=%ld -> %s \"%s\"", sub, (char *)fib->fib_FileName, (long)type,
                (long)fib->fib_Size, text, (char *)fib->fib_Comment);
        if (show_all)
            fprintf(log, " prot=%lx date=%ld,%ld,%ld", (long)fib->fib_Protection, (long)fib->fib_Date.ds_Days,
                    (long)fib->fib_Date.ds_Minute, (long)fib->fib_Date.ds_Tick);
        fprintf(log, "\n");
    }
    FreeDosObject(DOS_FIB, fib);
    UnLock(d);
}

int main(int argc, char **argv)
{
    FILE *log;

    if (argc == 2) make();
    else if (argc == 3) spoil(argv[2]);
    else if (argc == 4 && strcmp(argv[3], "WIPE") == 0) wipe(argv[2]);
    else if (argc == 4 && strcmp(argv[3], "BLOCK") == 0) block(argv[2]);
    else if (argc == 4 && strcmp(argv[3], "EDIT") == 0) edit(argv[2]);
    else if (argc == 4 && strcmp(argv[3], "EXTRA") == 0) extra(argv[2]);
    else if (argc == 4 && (strstr(argv[3], "REPO") || strcmp(argv[3], "LINK") == 0 || strcmp(argv[3], "SWAP") == 0 ||
                           strstr(argv[3], "CUT") ||
                           (strstr(argv[3], "JOURNAL")))) special(argv[2], argv[3]);
    else if (argc == 4 && strcmp(argv[3], "FILL") == 0) { unfill(); if (atol(argv[2]) > 0) fill(atol(argv[2])); }
    else if (argc >= 4 && (log = fopen(argv[3], "w")) != NULL) {
        show_all = argc == 5;
        show(log, argv[2], "");
        show(log, argv[2], "/D");
        show(log, argv[2], "/E");
        if (strstr(argv[2], "Del")) {
            show(log, argv[2], "/Skip");
            if (show_all) show(log, argv[2], "/D/sub");
            show(log, argv[2], "/outsidedir");
        }
        fprintf(log, "links: end\n");
        fclose(log);
    }
    return 0;
}
