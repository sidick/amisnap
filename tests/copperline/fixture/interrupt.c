/* interrupt.c -- test-only fixture: runs a command and gets in its way.
 *
 * `interrupt <text> <command>`  presses Ctrl-C the first time the command
 *     opens or deletes something with <text> in its name
 * `interrupt HOLD <file> <command>`  keeps <file> open meanwhile
 *
 * Never shipped -- same convention as this repo's own stage.c.
 */
#include <stdio.h>
#include <string.h>

#include <dos/dos.h>
#include <dos/dosextens.h>
#include <dos/dostags.h>
#include <exec/execbase.h>
#include <proto/dos.h>
#include <proto/exec.h>

typedef BPTR (*open_fn)(register STRPTR name __asm__("d1"), register LONG mode __asm__("d2"),
                        register struct Library *base __asm__("a6"));
typedef LONG (*delete_fn)(register STRPTR name __asm__("d1"), register struct Library *base __asm__("a6"));

#define LVO_OPEN   (-30)
#define LVO_DELETE (-72)

static open_fn old_open;
static delete_fn old_delete;
static const char *volatile needle;

static void look(const char *name)
{
    if (needle && strstr(name, needle)) {
        needle = NULL;
        Signal(FindTask(NULL), SIGBREAKF_CTRL_C);
    }
}

static BPTR new_open(register STRPTR name __asm__("d1"), register LONG mode __asm__("d2"),
                     register struct Library *base __asm__("a6"))
{
    look((const char *)name);
    return old_open(name, mode, base);
}

static LONG new_delete(register STRPTR name __asm__("d1"), register struct Library *base __asm__("a6"))
{
    look((const char *)name);
    return old_delete(name, base);
}

int main(int argc, char **argv)
{
    char cmdline[512] = "";
    int hold = argc > 1 && strcmp(argv[1], "HOLD") == 0, i;
    struct Library *dos = (struct Library *)DOSBase;
    BPTR file = 0;
    LONG rc;

    if (argc < 3 + hold) return 20;
    for (i = 2 + hold; i < argc; i++) {
        strcat(cmdline, argv[i]);
        strcat(cmdline, " ");
    }
    if (hold) {
        file = Open((STRPTR)argv[2], MODE_OLDFILE);
        if (!file) printf("interrupt: cannot open %s\n", argv[2]);
        rc = SystemTags((STRPTR)cmdline, TAG_DONE);
        if (file) Close(file);
        return (int)rc;
    }
    Forbid();
    old_open = (open_fn)SetFunction(dos, LVO_OPEN, (APTR)new_open);
    old_delete = (delete_fn)SetFunction(dos, LVO_DELETE, (APTR)new_delete);
    Permit();
    needle = argv[1];
    rc = SystemTags((STRPTR)cmdline, TAG_DONE);
    if (needle) printf("interrupt: never saw %s\n", argv[1]);
    needle = NULL;
    Forbid();
    SetFunction(dos, LVO_OPEN, (APTR)old_open);
    SetFunction(dos, LVO_DELETE, (APTR)old_delete);
    Permit();
    return (int)rc;
}
