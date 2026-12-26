/* main.c -- AmiSnap CLI entry point: ReadArgs-based front end wiring
 * every module built so far (backend_dir, repo, scan, restore,
 * restore_meta, index) into the four working verbs (docs/proposal.md
 * "Operations (v1)": snapshot, restore, list, verify -- prune is
 * phase 2, not wired here).
 *
 * Verb dispatch: a single combined ReadArgs template with ACTION as
 * the one positional (/A, required) field and everything else /K
 * (keyword-only: REPO=..., SOURCE=..., ...). Deliberately not
 * per-verb positional templates (which would need a second ReadArgs
 * pass over a CSource-wrapped remainder string) -- with one shared
 * template, a field's position in the template isn't verb-aware, so
 * positional (unlabeled) values would land in the wrong slot for
 * different verbs; keyword syntax sidesteps that ambiguity entirely.
 * Each verb validates its own required fields manually after parsing,
 * since ReadArgs' own /A can't be conditional on ACTION's value.
 *
 * m68k-amigaos-gcc only: real_main() runs behind amisnap_stackswap_run()
 * (docs/implementation-plan.md "Stack management"), which every
 * AmiSnap entry point must do before any real work.
 *
 * RC convention (dos/dos.h RETURN_*, verified against the real NDK):
 * RETURN_OK (0) full success; RETURN_WARN (5) completed with some
 * entries degraded/skipped (reported, not fatal -- implementation-
 * plan.md: restore/verify degrade explicitly, never silently);
 * RETURN_ERROR (10) a usage/argument problem; RETURN_FAIL (20) the
 * operation could not run at all (repository unreachable, out of
 * memory, a corrupt/missing manifest).
 */
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <dos/datetime.h>
#include <dos/dos.h>
#include <dos/dosextens.h>
#include <dos/rdargs.h>
#include <dos/var.h>
#include <proto/dos.h>

#include "amipath.h"
#include "backend_dir.h"
#include "compress.h"
#include "entropy.h"
#include "exclude.h"
#include "base.h"
#include "compare.h"
#include "applyuaem.h"
#include "pbkdf2.h"
#include "prune.h"
#include "repo.h"
#include "repo_header.h"
#include "s3.h"
#include "restore.h"
#include "dest.h"
#include "plan.h"
#include "extras.h"
#include "journal.h"
#include "restore_delete.h"
#include "restore_link.h"
#include "restore_meta.h"
#include "undo_dest.h"
#include "scan.h"
#include "socket.h"
#include "stackswap.h"
#include "tls.h"
#include "webdav.h"
#include "xxhash32.h"

#ifndef VERSION
#define VERSION 0
#endif
#ifndef REVISION
#define REVISION 0
#endif

/* Standard AmigaDOS "$VER:" version cookie (RKRM: DOS, "The Version
 * Command") -- date is DD.MM.YYYY digits per the convention; bump it with
 * version.mk on release. `make dist` greps the binary for exactly this
 * string, so keep the format "AmiSnap <VERSION>.<REVISION> (date)". */
#define XSTR(s) STR(s)
#define STR(s) #s
static const char verstring[] =
    "$VER: AmiSnap " XSTR(VERSION) "." XSTR(REVISION) " (12.08.2026)";

/* --- logging ------------------------------------------------------------
 * LOG=<path> (implementation-plan.md's item 8 scope, decided over
 * relying on untested Startup-Sequence '>' file redirection in a
 * minimal, no-Workbench boot): when given, AmiSnap opens the file
 * itself via fopen() and both normal output (amilog) and error output
 * (amilog_err) go there instead of stdout/stderr -- one combined log
 * a host-mounted directory can read back after the run, no Shell
 * redirection semantics depended on. Without LOG=, behaves exactly as
 * before (stdout/stderr). */
static FILE *g_log = NULL;

static void amilog(const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    vfprintf(g_log ? g_log : stdout, fmt, ap);
    va_end(ap);
}

static void amilog_err(const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    vfprintf(g_log ? g_log : stderr, fmt, ap);
    va_end(ap);
}

/* REPO=/DEST= accepts "scheme://[user[:pass]@]host[...]" for both
 * WebDAV (amisnap_webdav_parse_url) and S3 (amisnap_s3_parse_url) --
 * logging that string verbatim on any error path (every "cannot open
 * ... \"%s\"" message below) puts a plaintext password straight into
 * stderr, the log file, and a Startup-Sequence script's own captured
 * output. Returns a redacted copy (userinfo replaced with "***") for
 * logging when userinfo is present, or `in` unchanged otherwise (a
 * plain AmigaDOS path, or a URL with no embedded credentials at all).
 * Two alternating static buffers, not one -- safe even if a future
 * call site ends up redacting two different URLs as separate
 * arguments to the same amilog_err() call (C doesn't guarantee
 * argument evaluation order, so two calls sharing one buffer could
 * silently clobber each other's result first). Not reentrant/thread-
 * safe, fine for this single-threaded CLI. */
static const char *redact_url_for_log(const char *in)
{
    static char buf[2][320];
    static int which = 0;
    char *out;
    const char *scheme_end, *at, *slash;
    size_t prefix_len, suffix_len;

    scheme_end = strstr(in, "://");
    if (!scheme_end) return in;

    at = strchr(scheme_end + 3, '@');
    if (!at) return in;

    /* A '@' only means "end of userinfo" if it appears before the
     * next '/' (the start of the path) -- otherwise it's just a
     * literal '@' somewhere in a path/query, not credentials. */
    slash = strchr(scheme_end + 3, '/');
    if (slash && slash < at) return in;

    prefix_len = (size_t)(scheme_end + 3 - in);
    suffix_len = strlen(at); /* includes the '@' itself */
    if (prefix_len + 3 + suffix_len + 1 > sizeof(buf[0])) return in; /* doesn't fit -- log as-is */

    which ^= 1;
    out = buf[which];
    memcpy(out, in, prefix_len);
    memcpy(out + prefix_len, "***", 3);
    memcpy(out + prefix_len + 3, at, suffix_len + 1); /* +1: the NUL */
    return out;
}

/* --- backend dispatch: REPO=/DEST= is either a native AmigaDOS path
 * (mounted volume / assign, docs/proposal.md Tier 1) or a
 * "http://"/"https://" URL (Tier 2, WebDAV) -- decided purely by the
 * scheme prefix, same convention curl/git use for the same ambiguity.
 * bsdsocket.library is opened lazily, only the first time a WebDAV
 * destination is actually used: a pure mounted-volume backup (the
 * common case, e.g. a local NAS over SMB) must not require any TCP/IP
 * stack to be installed at all. --------------------------------------- */

static int g_socket_lib_open = 0;
static int g_tls_lib_open = 0;
static amisnap_transport g_bsdsocket_transport;
static amisnap_transport g_tls_transport;
/* Set once from the TLS13 switch in real_main(), before any command
 * dispatch runs -- every open_backend() call for the duration of this
 * process shares one answer to "is TLS 1.3 allowed", same pattern
 * g_socket_lib_open/g_tls_lib_open below already use for other
 * once-per-process state, rather than threading a parameter through
 * every cmd_*() -> open_backend() call site (REPO= and DEST= can each
 * trigger one, e.g. RESTORE). */
static int g_tls_allow_13 = 0;
/* Set once from the TLSINSECURE switch, same lifecycle as
 * g_tls_allow_13 above. Disables certificate verification entirely
 * for every https:// destination this process touches -- an explicit,
 * deliberate opt-out of "trust is everything" (tls.h's own doc
 * comment on amisnap_tls_lib_open()'s `insecure` parameter has the
 * full reasoning) for a self-signed or otherwise untrusted
 * certificate, the common case for a home-lab NAS/WebDAV server. */
static int g_tls_insecure = 0;
/* Set once from CIPHERS=, same lifecycle as g_tls_allow_13/
 * g_tls_insecure above. NULL (the default) keeps AmiSSL's own default
 * cipher preference; a value passes straight to
 * amisnap_tls_lib_open()'s own cipher_list parameter (tls.h's own doc
 * comment has the full "why" -- a CPU-budget lever, not a security
 * one, per implementation-plan.md Phase 3 item 4's own measurements).
 * Was withdrawn from the CLI for a time after a real, intermittent
 * on-target corruption; root-caused and fixed (implementation-plan.md
 * Phase 3 item 4's "root cause found" entry) -- the corruption was
 * never cipher-specific at all, it was AmiSSL never being closed on
 * exit, leaving a stale per-process errno pointer in the shared
 * library's state for a LATER process to wild-write through. That
 * teardown is now added (see the amisnap_tls_lib_close() call near
 * this file's own exit path), and CIPHERS= is safe to expose again --
 * re-verified with 5/5 clean real on-target runs after the fix,
 * against the exact scenario that failed 3/3 before it. Points
 * directly into ReadArgs()'s own argument buffer (freed by
 * FreeArgs() at the very end of real_main(), same lifetime every
 * other `args[]` string here already relies on), not a copy. */
static const char *g_tls_ciphers = NULL;

/* Not to be handed to dos.library: see snapshot_source_repo_overlap(). */
static int is_url(const char *path)
{
    return strncmp(path, "http://", 7) == 0 || strncmp(path, "https://", 8) == 0 ||
           strncmp(path, "s3://", 5) == 0;
}

static int open_backend(const char *path, amisnap_backend *out)
{
    if (strncmp(path, "http://", 7) == 0 || strncmp(path, "https://", 8) == 0) {
        amisnap_webdav_url url;
        amisnap_webdav_config cfg;
        amisnap_transport *transport;
        int rc;

        rc = amisnap_webdav_parse_url(path, &url);
        if (rc != AMISNAP_OK) {
            amilog_err("AmiSnap: malformed WebDAV URL \"%s\"\n", path);
            return rc;
        }

        if (!g_socket_lib_open) {
            rc = amisnap_socket_lib_open();
            if (rc != AMISNAP_OK) {
                amilog_err("AmiSnap: bsdsocket.library not available -- \"%s\" needs "
                           "a running TCP/IP stack\n", path);
                return rc;
            }
            g_bsdsocket_transport.ops = &amisnap_bsdsocket_transport_ops;
            g_bsdsocket_transport.ctx = NULL;
            g_socket_lib_open = 1;
        }

        transport = &g_bsdsocket_transport;

        if (url.tls) {
            /* Re-enabled (2026-08-17), this time on real verified
             * evidence, not the earlier same-day attempt this comment
             * replaces (which had to be walked back within the hour --
             * see implementation-plan.md Phase 3 item 4 for the full,
             * honest record of both the false start and the real fix).
             *
             * The original hang was root-caused precisely, not just
             * worked around: tls.c's old design (SSL_set_fd() + one
             * blocking SSL_connect()) genuinely hangs inside AmiSSL's
             * own SSL_connect() whenever SSL_VERIFY_PEER +
             * SSL_set1_host() are both active -- i.e. always, in
             * production ("trust is everything" means neither is ever
             * optional here) -- confirmed live, deterministic,
             * reproduced twice, against a local server with a real
             * certificate chain to verify (not the VERIFY_NONE scope
             * every earlier "it works" test had quietly relied on).
             *
             * tls_connect() (this file's own tls.c) now uses the fix
             * micropython/ports/amiga/modssl.c already proved works on
             * this exact platform: a BIO_new_bio_pair() memory-BIO
             * pair instead of the raw socket fd, so AmiSSL's own
             * SSL_do_handshake()/SSL_read()/SSL_write() can never
             * block inside AmiSSL's call stack -- this file's own
             * tls_pump() does the real, already-safe blocking
             * send()/recv() instead. Retested against the identical
             * real-verification scenario that hung before (same local
             * server, same throwaway CA genuinely installed into a
             * real WB clone's own AmiSSL:Certs, same SSL_VERIFY_PEER +
             * SSL_set1_host()): real handshake success, real encrypted
             * data exchange, no hang. */
            if (!g_tls_lib_open) {
                if (g_tls_insecure) {
                    /* Never silent, per tls.h's own doc comment on
                     * `insecure`: printed once per process (right
                     * before the one amisnap_tls_lib_open() call that
                     * actually applies it), not per-connection, so a
                     * multi-destination run (e.g. RESTORE's REPO= and
                     * DEST=) doesn't spam duplicate warnings once
                     * g_tls_lib_open latches. */
                    amilog_err("AmiSnap: WARNING: TLSINSECURE set -- certificate "
                               "verification disabled for \"%s\" and every other "
                               "https:// destination this run touches\n", path);
                }
                rc = amisnap_tls_lib_open(g_tls_allow_13, g_tls_insecure, g_tls_ciphers);
                if (rc != AMISNAP_OK) {
                    amilog_err("AmiSnap: TLS init failed for \"%s\" -- AmiSSL not "
                               "installed, its cert store (AmiSSL:Certs) isn't set "
                               "up, or CIPHERS=\"%s\" isn't a cipher this AmiSSL "
                               "build supports\n", path, g_tls_ciphers ? g_tls_ciphers : "");
                    return rc;
                }
                g_tls_transport.ops = &amisnap_tls_transport_ops;
                g_tls_transport.ctx = NULL;
                g_tls_lib_open = 1;
            }
            transport = &g_tls_transport;
        }

        memset(&cfg, 0, sizeof(cfg));
        cfg.host = url.host;
        cfg.port = url.port;
        cfg.base_path = url.base_path;
        cfg.tls = url.tls;
        if (url.username[0]) {
            cfg.username = url.username;
            cfg.password = url.password;
        }
        /* amisnap_backend_webdav_open() copies every string out of cfg/
         * url synchronously before returning (webdav.c's own dup_str()
         * calls) -- url/cfg going out of scope right after this call is
         * safe, same as backend_dir_open()'s own `root` parameter. */
        return amisnap_backend_webdav_open(&cfg, transport, out);
    }

    if (strncmp(path, "s3://", 5) == 0) {
        amisnap_s3_url url;
        amisnap_s3_config cfg;
        int rc;

        rc = amisnap_s3_parse_url(path, &url);
        if (rc != AMISNAP_OK) {
            amilog_err("AmiSnap: malformed S3 URL \"%s\" -- expected "
                       "s3://[<access_key>:<secret_key>@]host[:port]/<bucket>[/prefix]"
                       "[?region=<region>]\n", path);
            return rc;
        }

        /* AWS_ACCESS_KEY_ID/AWS_SECRET_ACCESS_KEY/AWS_REGION/
         * AWS_DEFAULT_REGION fallback -- same standard names and
         * precedence (AWS_REGION over AWS_DEFAULT_REGION) the AWS CLI
         * and SDKs use on every other platform, so a REPO= URL doesn't
         * have to carry credentials in plaintext in a Startup-Sequence
         * script, shell history, or `ps` output. GetVar() with no
         * GVF_GLOBAL_ONLY/GVF_LOCAL_ONLY flag checks local shell
         * variables (`Set`) first, then global ones (`SetEnv`/ENV:) --
         * both are legitimate "environment variable" idioms on
         * AmigaDOS, and this accepts either, mirroring how a Unix
         * shell's `export` and a plain assignment both work for the
         * AWS CLI's own env-var lookup there. Only consulted when the
         * URL itself didn't carry the credentials/region (s3.h's own
         * has_credentials/has_region doc comment) -- a URL that does
         * specify them is never second-guessed against the
         * environment.
         *
         * The AWS_REGION/AWS_DEFAULT_REGION lookup is deliberately
         * nested inside the "no URL credentials" branch, not run
         * unconditionally whenever !url.has_region (the common case --
         * few URLs bother with "?region="): GetVar()'s own documented
         * global-variable fallback resolves through the `ENV:` logical
         * device, and (the same class of quirk as
         * snapshot_source_repo_overlap()'s own Lock()-on-a-URL finding
         * above) confirmed live under Copperline to hang on a real
         * "Please insert volume ENV in any drive" requester rather
         * than failing cleanly when `ENV:` isn't assigned -- rare on a
         * normally-booted AmigaOS system (every stock Startup-Sequence
         * assigns it) but a real risk for an unattended backup run on
         * a minimal/embedded/scripted one. Since region is only worth
         * risking that for when the caller has already opted into
         * "configure entirely from the environment" (no credentials in
         * the URL either), nesting it here keeps every existing
         * URL-with-embedded-credentials deployment exactly as safe as
         * before this fallback existed; a caller that wants an
         * explicit non-default region without env-var credentials can
         * still use "?region=" in the URL, unaffected either way. */
        if (!url.has_credentials) {
            LONG klen = GetVar((STRPTR)"AWS_ACCESS_KEY_ID", (STRPTR)url.access_key,
                                sizeof(url.access_key), LV_VAR);
            LONG slen = GetVar((STRPTR)"AWS_SECRET_ACCESS_KEY", (STRPTR)url.secret_key,
                                sizeof(url.secret_key), LV_VAR);
            if (klen <= 0 || slen <= 0) {
                amilog_err("AmiSnap: no credentials for \"%s\" -- embed them in "
                           "the URL (s3://<access_key>:<secret_key>@...) or set "
                           "AWS_ACCESS_KEY_ID/AWS_SECRET_ACCESS_KEY\n", path);
                return AMISNAP_ERR_MALFORMED;
            }

            if (!url.has_region) {
                char regionbuf[AMISNAP_S3_URL_REGION_MAX];
                LONG rlen = GetVar((STRPTR)"AWS_REGION", (STRPTR)regionbuf, sizeof(regionbuf), LV_VAR);
                if (rlen <= 0)
                    rlen = GetVar((STRPTR)"AWS_DEFAULT_REGION", (STRPTR)regionbuf, sizeof(regionbuf), LV_VAR);
                /* Neither set: leave amisnap_s3_parse_url()'s own
                 * "us-east-1" default in url.region untouched --
                 * written into a separate buffer first specifically so
                 * a failed GetVar() (undocumented whether it leaves
                 * partial output behind) can never clobber that
                 * default. */
                if (rlen > 0) memcpy(url.region, regionbuf, (size_t)rlen + 1);
            }
        }

        /* TLS: s3.h's own doc comment -- not yet supported (no separate
         * "s3s://" scheme to fail into yet). Independent of https://'s
         * own TLS support above (re-enabled, see open_backend()'s own
         * comment there) -- this is simply unimplemented for s3://,
         * not blocked on anything. */

        if (!g_socket_lib_open) {
            rc = amisnap_socket_lib_open();
            if (rc != AMISNAP_OK) {
                amilog_err("AmiSnap: bsdsocket.library not available -- \"%s\" needs "
                           "a running TCP/IP stack\n", path);
                return rc;
            }
            g_bsdsocket_transport.ops = &amisnap_bsdsocket_transport_ops;
            g_bsdsocket_transport.ctx = NULL;
            g_socket_lib_open = 1;
        }

        memset(&cfg, 0, sizeof(cfg));
        cfg.host = url.host;
        cfg.port = url.port;
        cfg.bucket = url.bucket;
        cfg.base_path = url.base_path;
        cfg.region = url.region;
        cfg.access_key = url.access_key;
        cfg.secret_key = url.secret_key;
        /* amisnap_backend_s3_open() copies every string out of cfg/url
         * synchronously before returning -- url/cfg going out of scope
         * right after this call is safe, same as the WebDAV case above. */
        return amisnap_backend_s3_open(&cfg, &g_bsdsocket_transport, out);
    }

    return amisnap_backend_dir_open(path, out);
}

/* --- shared helpers --------------------------------------------------- */

#define MAX_SNAPSHOTS 1024

typedef struct {
    char ids[MAX_SNAPSHOTS][17];
    int count;
} snapshot_list;

static void collect_snapshot_cb(void *user, const char *snapid)
{
    snapshot_list *list = (snapshot_list *)user;
    if (list->count < MAX_SNAPSHOTS) {
        memcpy(list->ids[list->count], snapid, 17);
        list->count++;
    }
}

static int strcmp_qsort(const void *a, const void *b)
{
    return strcmp((const char *)a, (const char *)b);
}

/* Lists every snapshot in `be` (via amisnap_repo_list_snapshots,
 * capped at MAX_SNAPSHOTS -- a real, documented limit, not silently
 * truncated: callers needing more must wait for phase 2's prune/
 * proper index work) sorted lexicographically, which format.md's
 * snapid design makes equivalent to chronological order. Returns
 * AMISNAP_OK or a backend error. */
static int list_all_snapshots(amisnap_backend *be, snapshot_list *out)
{
    int rc;
    out->count = 0;
    rc = amisnap_repo_list_snapshots(be, collect_snapshot_cb, out);
    if (rc != AMISNAP_OK)
        return rc;
    qsort(out->ids, (size_t)out->count, sizeof(out->ids[0]), strcmp_qsort);
    return AMISNAP_OK;
}

/* Resolves SNAPID: if the user supplied one, use it verbatim
 * (validated only by the later backend_get -- a bad id just reports
 * AMISNAP_ERR_NOT_FOUND, an honest failure). Otherwise the latest
 * (lexicographically greatest, per format.md's snapid design)
 * snapshot in the repository. Returns AMISNAP_OK, AMISNAP_ERR_NOT_FOUND
 * if the repository has no snapshots at all and none was requested,
 * or a backend error from listing. */
static int resolve_snapid(amisnap_backend *be, const char *requested, char out[17])
{
    if (requested && requested[0] != '\0') {
        strncpy(out, requested, 16);
        out[16] = '\0';
        return AMISNAP_OK;
    }

    {
        snapshot_list list;
        int rc = list_all_snapshots(be, &list);
        if (rc != AMISNAP_OK)
            return rc;
        if (list.count == 0)
            return AMISNAP_ERR_NOT_FOUND;
        memcpy(out, list.ids[list.count - 1], 17);
        return AMISNAP_OK;
    }
}

/* Keeps out other runs that write to the repository: see repo.h's
 * amisnap_repo_lock_acquire(). Says so if it can't. */
static int lock_repo(amisnap_backend *be, const char *repo, const char *action)
{
    int rc = amisnap_repo_lock_acquire(be, action);

    if (rc == AMISNAP_ERR_LOCKED)
        amilog_err("AmiSnap: repository \"%s\" is locked by another SNAPSHOT, PRUNE or PROTECT "
                   "-- if nothing is actually still running, remove its amisnap.lock\n",
                   redact_url_for_log(repo));
    else if (rc != AMISNAP_OK)
        amilog_err("AmiSnap: cannot acquire repository lock on \"%s\" (error %d)\n",
                   redact_url_for_log(repo), rc);
    return rc;
}

/* --- repository key: amisnap.repo (repo_header.h) + passphrase
 * unwrap (repo_crypto.h) -- every command that opens a repository
 * calls this once, right after open_backend(), and threads the
 * resulting subkeys (or NULL) into whichever of repo.h/restore.h's
 * now-encryption-aware entry points it uses. -------------------- */

typedef struct {
    amisnap_repo_subkeys sk;
    int have; /* 0 = CIPHER 0 (or no amisnap.repo at all -- see below) */
    uint8_t objcomp;   /* AMISNAP_OBJCOMP_*: raw when there's no header at all */
    uint8_t comp_pref; /* AMISNAP_COMP_*: header's COMP_PREF, LZ4 if unset */
} repo_key_ctx;

#define AMISNAP_REPO_HEADER_KEY "amisnap.repo"

/* No amisnap.repo at all is NOT an error here: `init` has always been
 * optional for a plain repository (repo.c's own writer creates
 * snapshots/objects straight away, no header needed) -- only
 * encrypted repositories need one, and only INIT PASSPHRASE writes
 * it. Prompts interactively via amisnap_read_passphrase() when the
 * header says CIPHER != 0; a non-interactive run (no console) or a
 * wrong passphrase both fail closed (a real AMISNAP_ERR_* code, never
 * a silent fall-through to unencrypted access). */
static int open_repo_key(amisnap_backend *be, repo_key_ctx *out)
{
    amisnap_buf raw;
    amisnap_repo_header hdr;
    int rc;

    out->have = 0;
    out->objcomp = AMISNAP_OBJCOMP_RAW;
    out->comp_pref = AMISNAP_COMP_LZ4;

    rc = amisnap_backend_get(be, AMISNAP_REPO_HEADER_KEY, &raw);
    if (rc == AMISNAP_ERR_NOT_FOUND) return AMISNAP_OK;
    if (rc != AMISNAP_OK) return rc;

    rc = amisnap_repo_header_decode(raw.data, raw.len, &hdr);
    /* hdr.salt / hdr.wrapped_key BORROW into raw.data (repo_header.c
     * stores pointers into the input buffer, not copies) -- raw must
     * stay alive until they're copied out below, so it is NOT freed
     * here. Freeing it before the memcpy was a real use-after-free:
     * PBKDF2 would run over a freed (possibly reused) salt, making
     * unwrap fail nondeterministically -- a "wrong passphrase" that
     * isn't. */
    if (rc != AMISNAP_OK) { amisnap_buf_free(&raw); return rc; }

    out->objcomp = hdr.objcomp;
    if (hdr.has_comp_pref) out->comp_pref = hdr.comp_pref;

    if (hdr.cipher == 0) { amisnap_buf_free(&raw); return AMISNAP_OK; }

    {
        char passphrase[256];
        uint8_t salt[64];
        uint8_t wrapped[AMISNAP_WRAPPED_KEY_SIZE];
        uint8_t k_wrap[32];
        uint8_t repo_key[AMISNAP_REPO_KEY_SIZE];

        if (hdr.salt_len > sizeof(salt)) { amisnap_buf_free(&raw); return AMISNAP_ERR_TOO_LONG; }
        memcpy(salt, hdr.salt, hdr.salt_len);
        memcpy(wrapped, hdr.wrapped_key, AMISNAP_WRAPPED_KEY_SIZE);
        amisnap_buf_free(&raw); /* salt/wrapped copied out -- hdr's borrows into raw are done with */

        if (amisnap_read_passphrase("AmiSnap passphrase: ", passphrase, sizeof(passphrase)) != 0) {
            return AMISNAP_ERR_IO;
        }

        amisnap_pbkdf2_hmac_sha256((const uint8_t *)passphrase, strlen(passphrase),
                                    salt, hdr.salt_len, hdr.kdf_iters, k_wrap, sizeof(k_wrap));
        memset(passphrase, 0, sizeof(passphrase));

        rc = amisnap_repo_unwrap_key(k_wrap, wrapped, repo_key);
        memset(k_wrap, 0, sizeof(k_wrap));
        memset(wrapped, 0, sizeof(wrapped));
        if (rc != AMISNAP_OK) {
            memset(repo_key, 0, sizeof(repo_key));
            return rc; /* wrong passphrase (AMISNAP_ERR_HASH_MISMATCH) or a corrupt header */
        }

        amisnap_repo_derive_subkeys(repo_key, &out->sk);
        memset(repo_key, 0, sizeof(repo_key));
        out->have = 1;
    }
    return AMISNAP_OK;
}

/* --- snapshot ----------------------------------------------------------- */

static int g_break; /* stays set: also what comes after must stop */

/* CheckSignal() is dos.library, V36 -- below this codebase's V37 floor,
 * so no runtime version-gate is needed before calling it (implementation-
 * plan.md's "OS floor is V37, not V39" policy only applies to calls
 * newer than the floor). Checks and clears SIGBREAKF_CTRL_C so a long
 * SNAPSHOT or RESTORE can be stopped with Ctrl-C/Break from the Shell
 * instead of hanging around for however long the operation takes.
 * `user` is unused -- matches the shape amisnap_scan_visitor's on_entry
 * and amisnap_restore_options' should_abort both expect. */
static int check_ctrl_c(void *user)
{
    (void)user;
    if (CheckSignal(SIGBREAKF_CTRL_C)) g_break = 1;
    return g_break;
}

/* libnix calls this in its file functions. Its own ends the program on the
 * spot after Ctrl-C: with the repository still locked, files left open, and
 * no word of what was done. amisnap_backend_break does it instead. */
void __chkabort(void);
void __chkabort(void)
{
}

typedef struct {
    amisnap_repo_writer *rw;
    const char *source_root;
    amisnap_base *base; /* the previous snapshot of this same SOURCE; NULL if none */
    int paranoid;
    int no_archive_bit; /* NOARCHIVEBIT: skip mark_backed_up() -- every file is always
                           * re-read+hashed next run, never the fast path, by the user's
                           * own choice (see cmd_snapshot's own TEMPLATE help text) */
    const amisnap_exclude_list *exclude; /* NULL if none */
    size_t files_ok, files_failed, files_unchanged, files_paranoid_mismatch, entries_kept;
    amisnap_buf missed; /* there, but not in this snapshot: for VOL_MISSED */
} snapshot_ctx;

static int snapshot_missed(snapshot_ctx *ctx, const void *path, size_t len, long ioerr)
{
    int rc;

    if (ioerr == ERROR_OBJECT_NOT_FOUND) return AMISNAP_OK; /* gone meanwhile */
    rc = amisnap_buf_bytes(&ctx->missed, path, len);
    return rc == AMISNAP_OK ? amisnap_buf_bytes(&ctx->missed, "", 1) : rc;
}

/* Sets the archive bit on the just-backed-up source file (best-effort,
 * failure silently ignored -- see below) so a later snapshot can
 * recognize it as provably unchanged via amisnap_entry_unchanged().
 * implementation-plan.md's "Decisions since the proposal": "the
 * filesystem clears the bit when a file is written; backup software
 * sets it" -- AmiSnap is that backup software, and nothing else in
 * this codebase ever sets this bit, so without this call the fast path
 * below could never fire on a second run.
 *
 * Best-effort because a failure here (write-protected media, a
 * filesystem that doesn't support protection bits) doesn't lose or
 * corrupt anything already safely written to the repository -- it
 * only means the NEXT run won't get the fast-path speed-up for this
 * one file and will fall back to a full read+hash, which is always
 * correct, just slower. Not worth failing an otherwise-successful
 * backup over.
 *
 * Skipped when the scan already saw the bit set, which is always so for
 * an unchanged file: the write would cost a filesystem round trip per
 * file for nothing, and if the file was modified since the scan it
 * would re-set the bit that write just cleared, hiding the change. */
static void mark_backed_up(const char *path, uint32_t prot)
{
    if (prot & AMISNAP_FIBF_ARCHIVE)
        return;
    SetProtection((STRPTR)path, (LONG)(prot | AMISNAP_FIBF_ARCHIVE));
}

typedef struct {
    BPTR fh;
} amiga_chunk_read_ctx;

/* repo.h's amisnap_repo_writer_file_chunked()'s own read_fn contract:
 * fill buf with up to `want` bytes, fewer only at real EOF. Read()'s
 * own autodoc: negative return is a real I/O error, 0 is a clean EOF
 * (which repo.c's own loop already treats as "got=0, stop" via this
 * function's normal *got=0 return -- no special case needed here). */
static int amiga_chunk_read(void *ctx_v, void *buf, size_t want, size_t *got)
{
    amiga_chunk_read_ctx *ctx = (amiga_chunk_read_ctx *)ctx_v;
    LONG n;

    if (check_ctrl_c(NULL)) return AMISNAP_ERR_ABORTED;
    n = Read(ctx->fh, buf, (LONG)want);
    if (n < 0) return AMISNAP_ERR_IO;
    *got = (size_t)n;
    return AMISNAP_OK;
}

/* A file that can't be backed up now is not a file that is gone. Leaving
 * it out of the snapshot would let retention delete the last good copy,
 * so its entry from the previous snapshot is carried over whole: old
 * metadata with old content, a version that really existed. Always
 * logged by name.
 *
 * `ioerr` is the AmigaDOS error, or 0 with `rc` an AMISNAP_ERR_*. The one
 * case not carried over is ERROR_OBJECT_NOT_FOUND: that file was deleted
 * after the scan listed it, so it really is gone. */
static int snapshot_file_failed(snapshot_ctx *ctx, const amisnap_entry_meta *entry,
                                 const amisnap_entry_meta *prev, LONG ioerr, int rc)
{
    char why[84];
    int keep = prev && prev->type == AMISNAP_ETYPE_FILE &&
               ioerr != ERROR_OBJECT_NOT_FOUND;

    if (rc == AMISNAP_ERR_ABORTED) return rc;

    ctx->files_failed++;
    if (!ioerr || !Fault(ioerr, NULL, (STRPTR)why, sizeof(why)))
        snprintf(why, sizeof(why), "error %ld", ioerr ? (long)ioerr : (long)rc);
    amilog("Cannot back up \"%.*s\" (%s) -- %s\n", (int)entry->path_len,
           (const char *)entry->path, why,
           keep ? "keeping the previous snapshot's copy" : "not in this snapshot");
    if (!keep)
        return snapshot_missed(ctx, entry->path, entry->path_len, ioerr);
    ctx->entries_kept++;
    return amisnap_repo_writer_entry(ctx->rw, prev);
}

/* scan.h's on_dir_failed: same policy as snapshot_file_failed(), for
 * everything below a directory that can't be opened. */
static int snapshot_on_dir_failed(void *user, const char *path, size_t path_len, long ioerr)
{
    snapshot_ctx *ctx = (snapshot_ctx *)user;
    char why[84];
    size_t kept = 0;

    if (ctx->base && ioerr != ERROR_OBJECT_NOT_FOUND) {
        const amisnap_entry_meta *e;

        while ((e = amisnap_base_next_below(ctx->base, (const uint8_t *)path, path_len)) != NULL) {
            int rc;

            if (amisnap_exclude_match_below(ctx->exclude, (const char *)e->path, e->path_len, path_len,
                                  e->type == AMISNAP_ETYPE_DIR))
                continue;
            rc = amisnap_repo_writer_entry(ctx->rw, e);
            if (rc != AMISNAP_OK)
                return rc;
            kept++;
        }
        if (ctx->base->error)
            return ctx->base->error;
    }
    ctx->entries_kept += kept;

    if (!Fault(ioerr, NULL, (STRPTR)why, sizeof(why)))
        snprintf(why, sizeof(why), "error %ld", ioerr);
    amilog("Cannot read directory \"%.*s\" (%s) -- keeping %lu entries from the previous "
           "snapshot\n", (int)path_len, path, why, (unsigned long)kept);
    return snapshot_missed(ctx, path, path_len, ioerr);
}

static const char *fault_text(long ioerr, char *buf, size_t size)
{
    if (!Fault(ioerr, NULL, (STRPTR)buf, (LONG)size))
        snprintf(buf, size, "error %ld", ioerr);
    return buf;
}

static int snapshot_on_link_skipped(void *user, const char *path, size_t path_len, long ioerr)
{
    char why[84];

    amilog("Link \"%.*s\" is not in the snapshot (%s)\n", (int)path_len, path,
           ioerr ? fault_text(ioerr, why, sizeof(why)) : "its directory is outside SOURCE or excluded");
    return snapshot_missed((snapshot_ctx *)user, path, path_len, ioerr);
}

/* A RESTORE that was cut off is no part of what was there. */
static int snapshot_wants(void *user, const char *path, size_t len)
{
    (void)user;
    if (amisnap_undo_is_dir(path, len)) {
        amilog("Left out: " AMISNAP_UNDO_DIR " -- what RESTORE KEEPOLD replaced in SOURCE\n");
        return 0;
    }
    if (!amisnap_journal_is_staging(path, len)) return 1;
    amilog("Warning: a RESTORE into SOURCE was not finished -- this snapshot has what it got to\n");
    return 0;
}

static int snapshot_on_entry(void *user, const amisnap_entry_meta *entry)
{
    snapshot_ctx *ctx = (snapshot_ctx *)user;
    amisnap_entry_meta e = *entry; /* local mutable copy -- writer_file overwrites size/content */
    int rc;

    /* scan.h's own visitor contract propagates a nonzero return verbatim
     * as amisnap_scan_volume()'s result -- this is the one place that
     * gets called once per file read from the real source volume, so
     * it's the hook point for letting a large SNAPSHOT be stopped with
     * Ctrl-C/Break rather than running to completion regardless. */
    if (check_ctrl_c(NULL))
        return AMISNAP_ERR_ABORTED;

    if (entry->type != AMISNAP_ETYPE_FILE)
        return amisnap_repo_writer_entry(ctx->rw, &e);

    /* AMISNAP_ETYPE_FILE: read the real content from the source
     * volume (scan.c deliberately captures metadata only -- see
     * scan.h). */
    {
        char path[AMISNAP_SCAN_PATH_BUF_LEN + 256];
        BPTR lock, fh;
        struct FileInfoBlock *fib; /* AllocDosObject(DOS_FIB), NOT a stack
                                    * struct -- same longword-alignment
                                    * hazard as scan.c's own FIB (see its
                                    * comment): Examine() hands this to the
                                    * handler as a BPTR, and m68k gcc only
                                    * 2-byte-aligns a stack struct. */
        LONG size;
        uint8_t *data = NULL;
        const amisnap_entry_meta *prev;
        int unchanged;

        prev = ctx->base ? amisnap_base_find(ctx->base, entry->path, entry->path_len) : NULL;
        if (ctx->base && ctx->base->error)
            return ctx->base->error;

        /* Pure fast path (metadata-first, no paranoid re-check): every
         * field index_unchanged() checks, size included, came from the
         * scan's own ExAll() and proves this file's bytes are identical
         * to what the previous snapshot already has safely stored, so
         * reuse its content refs verbatim without touching the file at
         * all. No mark_backed_up(): index_unchanged() requires the
         * archive bit to be set already. */
        if (!ctx->paranoid && !ctx->no_archive_bit && prev && amisnap_entry_unchanged(prev, &e)) {
            e.content = prev->content;
            e.content_count = prev->content_count;
            rc = amisnap_repo_writer_entry(ctx->rw, &e);
            if (rc != AMISNAP_OK) return rc;
            ctx->files_ok++;
            ctx->files_unchanged++;
            return 0;
        }

        rc = amisnap_join_amiga_path(ctx->source_root, entry->path, entry->path_len, path, sizeof(path));
        if (rc != AMISNAP_OK) return snapshot_file_failed(ctx, entry, prev, 0, rc);

        fib = (struct FileInfoBlock *)AllocDosObject(DOS_FIB, NULL);
        if (!fib) return snapshot_file_failed(ctx, entry, prev, ERROR_NO_FREE_STORE, 0);

        lock = Lock((STRPTR)path, ACCESS_READ);
        if (!lock || !Examine(lock, fib)) {
            LONG err = IoErr();
            if (lock) UnLock(lock);
            FreeDosObject(DOS_FIB, fib);
            return snapshot_file_failed(ctx, entry, prev, err, 0);
        }
        size = fib->fib_Size;
        UnLock(lock);
        FreeDosObject(DOS_FIB, fib);

        /* Replace the scan's size with a fresh one now that the file
         * is about to be read; the amisnap_entry_unchanged() check
         * below compares it.
         *
         * fib_Size is dos.h's `LONG` (signed), but "Number of bytes
         * in file" (its own autodoc) is inherently an unsigned count,
         * and every classic AmigaDOS filesystem this runs against
         * (OFS/FFS[+DC/Intl]) caps a file's real size well under 4GiB
         * by its own on-disk block-count structures -- there is no
         * real file this ever needs to represent in the 2-4GiB range
         * that a plain `(uint64_t)size` sign-extension wouldn't get
         * wrong (a file at, say, 3GiB reads back as a huge bogus
         * negative-cast value instead of 3GiB). Reinterpreting the
         * same 32 bits as unsigned instead gives the right answer for
         * the entire 0..4GiB-1 range any of these filesystems can
         * actually produce. Issue #32: a file genuinely at or past
         * 4GiB (not possible on OFS/FFS, conceivably possible on a
         * third-party filesystem like SFS/PFS3 this codebase hasn't
         * verified against) is a real, inherent limit of this 32-bit
         * dos.library ABI -- not detectable from fib_Size alone, and
         * not fixed by this change, since there is no 64-bit
         * alternative anywhere in the NDK to fall back to. */
        e.has_size = 1;
        e.size = (uint64_t)(uint32_t)size;

        unchanged = !ctx->no_archive_bit && prev && amisnap_entry_unchanged(prev, &e);

        /* Files over the chunk threshold never get malloc'd whole --
         * a real Amiga's RAM budget can't always afford it -- so they
         * split into repo.c's own streaming chunked writer instead.
         * PARANOID mode's byte-for-byte re-check (below, for small
         * files) is deliberately skipped here even when `unchanged`:
         * reading the whole file just to verify a metadata match
         * would defeat the entire point of chunking in the first
         * place. A known, honest scope limit -- large files still get
         * the ordinary metadata-trust fast path even under PARANOID;
         * only small files get the full re-check. */
        if ((uint64_t)size > AMISNAP_DEFAULT_CHUNK_SIZE) {
            if (unchanged) {
                e.content = prev->content;
                e.content_count = prev->content_count;
                rc = amisnap_repo_writer_entry(ctx->rw, &e);
                if (rc != AMISNAP_OK) return rc;
                ctx->files_ok++;
                ctx->files_unchanged++;
                if (!ctx->no_archive_bit) mark_backed_up(path, e.prot);
                return 0;
            }

            {
                amiga_chunk_read_ctx cctx;
                cctx.fh = Open((STRPTR)path, MODE_OLDFILE);
                if (!cctx.fh) return snapshot_file_failed(ctx, entry, prev, IoErr(), 0);
                rc = amisnap_repo_writer_file_chunked(ctx->rw, &e, (uint64_t)size,
                                                       AMISNAP_DEFAULT_CHUNK_SIZE,
                                                       amiga_chunk_read, &cctx);
                Close(cctx.fh);
            }
            if (rc != AMISNAP_OK) return snapshot_file_failed(ctx, entry, prev, 0, rc);
            ctx->files_ok++;
            if (!ctx->no_archive_bit) mark_backed_up(path, e.prot);
            return 0;
        }

        /* Everything else (a file at or under the chunk threshold)
         * needs the actual bytes, read whole into memory: a genuine
         * change, OR paranoid mode re-checking a metadata match before
         * trusting it (docs/proposal.md: "Optional paranoid mode adds
         * xxHash32 verification of allegedly-unchanged files"). */
        if (size > 0) {
            LONG got = 0, err = 0;
            data = (uint8_t *)malloc((size_t)size);
            if (!data) return snapshot_file_failed(ctx, entry, prev, ERROR_NO_FREE_STORE, 0);

            fh = Open((STRPTR)path, MODE_OLDFILE);
            if (!fh) {
                err = IoErr();
                free(data);
                return snapshot_file_failed(ctx, entry, prev, err, 0);
            }
            while (got < size) {
                LONG n = Read(fh, data + got, size - got);
                if (n < 0) err = IoErr();
                if (n <= 0) break;
                got += n;
            }
            Close(fh);
            if (got != size) {
                free(data);
                return snapshot_file_failed(ctx, entry, prev, err, AMISNAP_ERR_IO);
            }
        }

        if (unchanged) {
            /* Paranoid re-check: cross-check the CHEAP xxHash32 (near-
             * memory-speed, docs/proposal.md's own CPU-budget case for
             * using it freely) against what was stored alongside the
             * previous entry's content, rather than trusting the
             * metadata match blindly. A previous entry with no xhash
             * at all (predates repo.c always recording one) can't be
             * cross-checked -- degrades to "can't confirm, so don't
             * claim it", i.e. falls through to a full re-hash+write
             * below, the same as a genuine mismatch. */
            if (prev->has_xhash &&
                amisnap_xxh32(data, (size_t)(size > 0 ? size : 0), 0) == prev->xhash) {
                free(data);
                e.content = prev->content;
                e.content_count = prev->content_count;
                e.has_xhash = 1;
                e.xhash = prev->xhash;
                rc = amisnap_repo_writer_entry(ctx->rw, &e);
                if (rc != AMISNAP_OK) return rc;
                ctx->files_ok++;
                ctx->files_unchanged++;
                if (!ctx->no_archive_bit) mark_backed_up(path, e.prot);
                return 0;
            }
            /* Metadata said "unchanged" but the paranoid re-check
             * couldn't confirm it -- an honest, worth-reporting
             * degradation (implementation-plan.md principle 1: never
             * silently trust a fast path that might be wrong), not a
             * silent fall-through. */
            ctx->files_paranoid_mismatch++;
        }

        rc = amisnap_repo_writer_file(ctx->rw, &e, data, (size_t)(size > 0 ? size : 0));
        free(data);
        if (rc != AMISNAP_OK) return snapshot_file_failed(ctx, entry, prev, 0, rc);
        ctx->files_ok++;
        if (!ctx->no_archive_bit) mark_backed_up(path, e.prot);
        return 0;
    }
}

/* Returns 1 if `descendant` is the same object as `ancestor`, or is
 * nested anywhere underneath it (walking ParentDir() up from
 * `descendant` until either a SameLock() match or the top of the
 * logical volume tree, which ParentDir()'s own autodoc says returns a
 * NULL lock rather than looping). Returns 0 if it reaches the top
 * without a match. `descendant` is borrowed (never UnLock()'d here);
 * every intermediate lock this function itself creates via ParentDir()
 * is UnLock()'d before returning.
 *
 * SameLock()'s own autodoc warns LOCK_SAME_VOLUME ("same volume,
 * different object") shouldn't be treated as an alias -- e.g. sibling
 * directories DH0:Work and DH0:Backups are on the same volume but
 * don't overlap -- so only an exact LOCK_SAME counts as a match here,
 * checked at every level on the way up, not just at the two starting
 * points. */
static int lock_is_ancestor_or_self(BPTR ancestor, BPTR descendant)
{
    BPTR cur = descendant;
    BPTR next;
    int owns_cur = 0;

    for (;;) {
        if (SameLock(ancestor, cur) == LOCK_SAME) {
            if (owns_cur) UnLock(cur);
            return 1;
        }
        next = ParentDir(cur);
        if (owns_cur) UnLock(cur);
        if (!next) return 0;
        cur = next;
        owns_cur = 1;
    }
}

/* Refuses a SNAPSHOT whose REPO= is the same object as, nested inside,
 * or an ancestor of SOURCE= -- backing up a volume onto itself. Without
 * this, writing new repository objects into a directory that's also
 * being scanned would feed the scan its own just-written output on any
 * later run (or even mid-run, depending on scan/write interleaving),
 * silently corrupting or endlessly growing the backup -- exactly the
 * "data-losing bug" implementation-plan.md's principle 1 says must
 * never happen quietly. Checked both directions: REPO under SOURCE is
 * the dangerous, likely-accidental case ("SOURCE=DH0: REPO=DH0:
 * Backups"), but SOURCE under REPO is also a real misconfiguration
 * worth refusing rather than silently backing up the repository's own
 * previous output as if it were user data.
 *
 * Lock() failures here are deliberately non-fatal to this check alone
 * -- if either path can't be locked, the normal scan/backend-open path
 * a few lines below reports that failure with its own clear message;
 * this guard only needs to fire when both locks are real and it can
 * prove an overlap.
 *
 * A WebDAV or S3 `repo` (a "http://"/"https://"/"s3://" URL,
 * open_backend()'s own scheme dispatch) is skipped outright, not just
 * left to fail Lock() "normally": a URL can never alias a local
 * AmigaDOS path (categorically different address space, no shared
 * Lock()/SameLock() identity possible), so the check is meaningless
 * there -- and, confirmed live under Copperline, calling `Lock()` on a
 * URL string doesn't fail cleanly the way a merely-unmounted device
 * name would; it hangs indefinitely instead (Phase 3's own finding for
 * "http://"/"https://"; Phase 5's on-target S3 smoke test hit the
 * identical hang for "s3://" -- a real "Please insert volume s3 in any
 * drive" requester -- because this check's scheme list was never
 * extended when the S3 backend was added). Not investigated further (a
 * real AmigaDOS bug/quirk parsing a string shaped nothing like a
 * device:path, not this codebase's own to fix) -- avoided entirely
 * instead, same "degrade explicitly rather than chase an unrelated
 * hang" instinct as every other honest gap in this codebase. */
static int snapshot_source_repo_overlap(const char *source, const char *repo)
{
    BPTR source_lock, repo_lock;

    int overlap = 0;

    if (is_url(repo))
        return 0;

    source_lock = Lock((STRPTR)source, ACCESS_READ);
    if (!source_lock)
        return 0;

    repo_lock = Lock((STRPTR)repo, ACCESS_READ);
    if (!repo_lock) {
        UnLock(source_lock);
        return 0;
    }

    if (lock_is_ancestor_or_self(source_lock, repo_lock) ||
        lock_is_ancestor_or_self(repo_lock, source_lock))
        overlap = 1;

    UnLock(repo_lock);
    UnLock(source_lock);
    return overlap;
}

/* Reads `path` whole via stdio (same convention as this file's own
 * LOG= handling above -- libnix's fopen/fread, not a raw Amiga Open/
 * Read pair) and parses it as exclude.h's plain-text pattern list.
 * `*have_out` is set on success; left 0 (with *out left zeroed) if
 * `path` is NULL, matching every other optional-file argument in this
 * file. A file that exists but can't be opened/read is a real error
 * (AMISNAP_ERR_IO) -- an EXCLUDE= the user gave that silently did
 * nothing would be exactly the "quiet, wrong backup" class of failure
 * principle 1 rules out. */
static int load_exclude_file(const char *path, amisnap_exclude_list *out, int *have_out)
{
    FILE *f;
    char *buf;
    long size;
    size_t got;
    int rc;

    memset(out, 0, sizeof(*out));
    *have_out = 0;
    if (!path)
        return AMISNAP_OK;

    f = fopen(path, "rb");
    if (!f)
        return AMISNAP_ERR_IO;

    if (fseek(f, 0, SEEK_END) != 0 || (size = ftell(f)) < 0 || fseek(f, 0, SEEK_SET) != 0) {
        fclose(f);
        return AMISNAP_ERR_IO;
    }

    if (size == 0) {
        fclose(f);
        rc = amisnap_exclude_parse(NULL, 0, out);
        if (rc == AMISNAP_OK)
            *have_out = 1;
        return rc;
    }

    buf = (char *)malloc((size_t)size);
    if (!buf) {
        fclose(f);
        return AMISNAP_ERR_NOMEM;
    }

    got = fread(buf, 1, (size_t)size, f);
    fclose(f);
    if (got != (size_t)size) {
        free(buf);
        return AMISNAP_ERR_IO;
    }

    rc = amisnap_exclude_parse(buf, (size_t)size, out);
    free(buf);
    if (rc == AMISNAP_OK)
        *have_out = 1;
    return rc;
}

static int str_ieq(const char *a, const char *b)
{
    while (*a && *b) {
        char ca = (*a >= 'a' && *a <= 'z') ? (char)(*a - 32) : *a;
        char cb = (*b >= 'a' && *b <= 'z') ? (char)(*b - 32) : *b;
        if (ca != cb) return 0;
        a++; b++;
    }
    return *a == '\0' && *b == '\0';
}

/* COMPRESS= keyword to a frame algorithm (compress.h). NONE is only
 * meaningful per-snapshot (frame everything as stored -- the repository
 * stays framed, the CPU cost drops to zero); INIT rejects it because a
 * repository that never compresses is just a raw one. Returns -1 on an
 * unrecognised word. */
static int parse_compress_arg(const char *word, int allow_none)
{
    if (str_ieq(word, "LZ4")) return AMISNAP_COMP_LZ4;
    if (str_ieq(word, "DEFLATE") || str_ieq(word, "ZLIB")) return AMISNAP_COMP_ZLIB;
    if (allow_none && str_ieq(word, "NONE")) return AMISNAP_COMP_STORED;
    return -1;
}

/* How many snapshots back to look for one of the same SOURCE. Each step
 * asks the destination for the start of a manifest, so the first backup of a
 * new volume into a long-lived repository must not walk all of it. */
#define PREV_SEARCH_MAX 16

/* Opens the newest snapshot of `source` older than `before` as the base: a
 * repository can hold several sources, so the newest snapshot of all may be
 * of another one. A manifest that can't be read is reported and passed over
 * -- it costs speed, not data. Returns 1 with *out open and its id in
 * `before`, or 0. */
static int open_base(amisnap_backend *be, const repo_key_ctx *rk, const char *source,
                      amisnap_base *out, char before[17])
{
    snapshot_list *list; /* heap: 17KB, about half the whole stack */
    int found = 0, tried = 0, unsorted = 0, rc, i;

    list = (snapshot_list *)malloc(sizeof(*list));
    if (!list) {
        amilog_err("AmiSnap: not enough memory to look for a previous snapshot "
                   "-- doing a full scan\n");
        return 0;
    }
    rc = list_all_snapshots(be, list);
    if (rc != AMISNAP_OK) {
        amilog_err("AmiSnap: could not list previous snapshots (error %d) -- doing a full scan\n", rc);
        free(list);
        return 0;
    }

    for (i = list->count - 1; i >= 0 && tried < PREV_SEARCH_MAX && !found; i--) {
        if (strcmp(list->ids[i], before) >= 0)
            continue;
        tried++;
        rc = amisnap_base_open(out, be, rk->have ? &rk->sk : NULL, list->ids[i], source);
        if (rc == AMISNAP_OK) {
            memcpy(before, list->ids[i], 17);
            found = 1;
        } else if (rc == AMISNAP_BASE_UNSORTED) {
            unsorted = 1;
        } else if (rc < 0) {
            amilog_err("AmiSnap: could not use previous snapshot %s (error %d)\n", list->ids[i], rc);
        }
    }
    free(list);
    if (!found && unsorted)
        amilog("The previous snapshots were made by an older AmiSnap -- reading every file this once\n");
    return found;
}

/* AmiSnap did not exist before 2026, so an earlier date is a clock that
 * was never set (no battery-backed clock, or a dead battery). */
#define DAYS_TO_2026 17532

/* Only a warning: the snapshot is good and repo.c still orders it last. */
static void warn_clock(const struct DateStamp *now, const char *what)
{
    struct DateTime dt;
    char day[LEN_DATSTRING] = "?";

    memset(&dt, 0, sizeof(dt));
    dt.dat_Stamp = *now;
    dt.dat_Format = FORMAT_DOS;
    dt.dat_StrDate = (STRPTR)day;
    DateToStr(&dt);
    amilog("Warning: the clock %s (it says %s) -- this snapshot's date will be wrong\n", what, day);
}

#define SNAPSHOT_BAD_BASE 1

/* One pass over the source, start to commit. Returns AMISNAP_OK, an error
 * already reported, or SNAPSHOT_BAD_BASE with the culprit in `base_id`: no
 * snapshot was made, and calling again looks for a base before that one. */
static int snapshot_attempt(snapshot_ctx *ctx, amisnap_backend *be, const repo_key_ctx *rk,
                             const char *comment, uint32_t dostype, int alg, char base_id[17],
                             amisnap_scan_result *scan_result, char snapid[17])
{
    amisnap_repo_writer rw;
    amisnap_base base;
    amisnap_snap_meta snap;
    amisnap_volume_meta vol;
    amisnap_scan_caps caps;
    amisnap_scan_visitor visitor;
    struct DateStamp now;
    const char *what = "start snapshot";
    int rc;

    ctx->rw = &rw;
    ctx->base = NULL;
    ctx->files_ok = ctx->files_failed = ctx->files_unchanged = 0;
    ctx->files_paranoid_mismatch = ctx->entries_kept = 0;
    amisnap_buf_init(&ctx->missed);

    DateStamp(&now);
    memset(&snap, 0, sizeof(snap));
    snap.created_days = (uint32_t)now.ds_Days;
    snap.created_mins = (uint32_t)now.ds_Minute;
    snap.created_ticks = (uint32_t)now.ds_Tick;
    snap.order = AMISNAP_ORDER_TREE; /* scan.c sorts each directory */
    if (comment) {
        snap.has_comment = 1;
        snap.comment = (const uint8_t *)comment;
        snap.comment_len = strlen(comment);
    }
    memset(&vol, 0, sizeof(vol));
    vol.vol_root = (const uint8_t *)ctx->source_root;
    vol.vol_root_len = strlen(ctx->source_root);
    vol.has_dostype = 1;
    vol.dostype = dostype;
    vol.has_exclude = 1;
    vol.exclude = ctx->exclude;

    amisnap_repo_writer_init(&rw, be, rk->have ? &rk->sk : NULL);
    if (alg >= 0)
        amisnap_repo_writer_set_compression(&rw, (uint8_t)alg);
    if (rk->have) {
        uint8_t salt[16];

        if (amisnap_random(salt, sizeof(salt)) == 0)
            amisnap_repo_writer_set_salt(&rw, salt);
    }
    rc = amisnap_repo_writer_snap(&rw, &snap);
    if (rc == AMISNAP_OK)
        rc = amisnap_repo_writer_volume(&rw, &vol);
    if (rc != AMISNAP_OK)
        goto out;

    /* The id was taken from the clock, unless the clock was behind. */
    if (now.ds_Days < DAYS_TO_2026)
        warn_clock(&now, "is not set");
    {
        char now_snapid[17];

        amisnap_repo_snapid_encode((uint32_t)now.ds_Days, (uint16_t)now.ds_Minute,
                                   (uint16_t)now.ds_Tick, now_snapid);
        if (strcmp(now_snapid, rw.snapid) < 0)
            warn_clock(&now, "is behind the newest snapshot");
    }

    /* Incremental base (implementation-plan.md's archive-bit policy): the
     * previous snapshot of this SOURCE, so snapshot_on_entry() can skip
     * provably-unchanged files and stand in for unreadable ones. None is
     * normal for a first backup; every file is then read. Opened under
     * NOARCHIVEBIT too, which re-reads every file but still needs the
     * previous entries for the ones it can't. */
    if (open_base(be, rk, ctx->source_root, &base, base_id))
        ctx->base = &base;

    what = "scan the source";
    visitor.user = ctx;
    visitor.on_entry = snapshot_on_entry;
    visitor.on_dir_failed = snapshot_on_dir_failed;
    visitor.on_link_skipped = snapshot_on_link_skipped;
    visitor.wants = snapshot_wants;
    rc = amisnap_scan_volume(ctx->source_root, &visitor, ctx->exclude, &caps, scan_result);
    if (ctx->base) {
        if (rc == AMISNAP_OK || base.error) {
            if (amisnap_base_finish(&base) != AMISNAP_OK)
                rc = SNAPSHOT_BAD_BASE;
        }
        amisnap_base_close(&base);
        ctx->base = NULL;
    }
    if (rc == AMISNAP_OK) {
        what = "commit snapshot";
        rc = amisnap_repo_writer_volume_end(&rw, caps.maxnamelen,
                                            caps.owner_supported ? AMISNAP_VOLCAP_OWNER : 0, &ctx->missed);
    }
    if (rc == AMISNAP_OK)
        rc = amisnap_repo_writer_finish(&rw, snapid);

out:
    amisnap_buf_free(&ctx->missed);
    amisnap_repo_writer_free(&rw);
    if (rc < 0)
        amilog_err("AmiSnap: could not %s (error %d)\n", what, rc);
    return rc;
}

static LONG cmd_snapshot(const char *source, const char *repo, const char *comment, int paranoid,
                          const char *exclude_path, const char *compress_arg, int no_archive_bit)
{
    amisnap_backend be;
    amisnap_scan_result scan_result;
    uint32_t dostype;
    snapshot_ctx ctx;
    char snapid[17], base_id[17] = "~"; /* sorts after every id */
    int alg = -1;
    amisnap_exclude_list exclude;
    int have_exclude = 0;
    repo_key_ctx rk;
    int rc;

    if (!source || !repo) {
        amilog_err("AmiSnap: SNAPSHOT needs SOURCE=<path> and REPO=<path>\n");
        return RETURN_ERROR;
    }

    rc = load_exclude_file(exclude_path, &exclude, &have_exclude);
    if (rc != AMISNAP_OK) {
        amilog_err("AmiSnap: cannot read EXCLUDE=\"%s\" (error %d)\n", exclude_path, rc);
        return RETURN_FAIL;
    }

    rc = open_backend(repo, &be);
    if (rc != AMISNAP_OK) {
        amilog_err("AmiSnap: cannot open repository \"%s\" (error %d)\n", redact_url_for_log(repo), rc);
        if (have_exclude) amisnap_exclude_free(&exclude);
        return RETURN_FAIL;
    }

    rc = open_repo_key(&be, &rk);
    if (rc != AMISNAP_OK) {
        amilog_err("AmiSnap: cannot unlock repository \"%s\" (error %d)\n", redact_url_for_log(repo), rc);
        amisnap_backend_close(&be);
        if (have_exclude) amisnap_exclude_free(&exclude);
        return RETURN_FAIL;
    }

    /* Mutually exclusive against a concurrent PRUNE (or SNAPSHOT) --
     * see repo.h's own comment on amisnap_repo_lock_acquire() for why
     * this matters (PRUNE's mark phase can't see this snapshot's
     * objects until the manifest is committed, so it would otherwise
     * look exactly like garbage to sweep). */
    rc = lock_repo(&be, repo, "SNAPSHOT");
    if (rc != AMISNAP_OK) {
        amisnap_backend_close(&be);
        if (have_exclude) amisnap_exclude_free(&exclude);
        return RETURN_FAIL;
    }

    if (snapshot_source_repo_overlap(source, repo)) {
        amilog_err("AmiSnap: REPO=\"%s\" is the same as, inside, or an ancestor of "
                        "SOURCE=\"%s\" -- refusing to back a volume up onto itself\n",
                redact_url_for_log(repo), source);
        amisnap_repo_lock_release(&be);
        amisnap_backend_close(&be);
        if (have_exclude) amisnap_exclude_free(&exclude);
        return RETURN_ERROR;
    }

    rc = amisnap_scan_dostype(source, &dostype);
    if (rc != AMISNAP_OK) {
        amilog_err("AmiSnap: cannot scan \"%s\" (error %d)\n", source, rc);
        amisnap_repo_lock_release(&be);
        amisnap_backend_close(&be);
        if (have_exclude) amisnap_exclude_free(&exclude);
        return RETURN_FAIL;
    }

    if (rk.objcomp == AMISNAP_OBJCOMP_FRAMED) {
        alg = compress_arg ? parse_compress_arg(compress_arg, 1) : (int)rk.comp_pref;
        if (!compress_arg && alg > (int)AMISNAP_COMP_ZLIB) {
            /* Frames name their own algorithm, so mixing is safe. */
            amilog("This version doesn't have the repository's own compression -- using LZ4\n");
            alg = AMISNAP_COMP_LZ4;
        }
        if (alg < 0) {
            amilog_err("AmiSnap: COMPRESS=\"%s\" -- expected LZ4, DEFLATE, or NONE\n", compress_arg);
            amisnap_repo_lock_release(&be);
            amisnap_backend_close(&be);
            if (have_exclude) amisnap_exclude_free(&exclude);
            return RETURN_ERROR;
        }
    } else if (compress_arg) {
        amilog_err("AmiSnap: COMPRESS given, but \"%s\" is a raw (uncompressed) repository -- "
                   "compression is fixed at INIT (INIT REPO=... COMPRESS=LZ4|DEFLATE)\n",
                   redact_url_for_log(repo));
        amisnap_repo_lock_release(&be);
        amisnap_backend_close(&be);
        if (have_exclude) amisnap_exclude_free(&exclude);
        return RETURN_ERROR;
    }

    memset(&ctx, 0, sizeof(ctx));
    ctx.source_root = source;
    ctx.paranoid = paranoid;
    ctx.no_archive_bit = no_archive_bit;
    ctx.exclude = have_exclude ? &exclude : NULL;

    /* A damaged base shows only at its end, after entries were copied from
     * it. That attempt is dropped and made again without it: its objects
     * are stored already, so mostly it costs reading. */
    do {
        rc = snapshot_attempt(&ctx, &be, &rk, comment, dostype, alg, base_id, &scan_result, snapid);
        if (rc == SNAPSHOT_BAD_BASE)
            amilog_err("AmiSnap: previous snapshot %s is damaged -- starting again without it\n", base_id);
    } while (rc == SNAPSHOT_BAD_BASE);
    amisnap_repo_lock_release(&be);
    amisnap_backend_close(&be);
    if (rc != AMISNAP_OK) {
        if (have_exclude) amisnap_exclude_free(&exclude);
        return RETURN_FAIL;
    }

    amilog("Snapshot %s: %lu dirs, %lu files (%lu unchanged, %lu failed), %lu links skipped, "
           "%lu dirs and %lu files excluded, %lu dirs failed (could not be read)\n",
           snapid, (unsigned long)scan_result.dirs_seen, (unsigned long)ctx.files_ok,
           (unsigned long)ctx.files_unchanged, (unsigned long)ctx.files_failed,
           (unsigned long)scan_result.links_skipped, (unsigned long)scan_result.dirs_excluded,
           (unsigned long)scan_result.files_excluded, (unsigned long)scan_result.dirs_failed);
    if (scan_result.links_seen > 0 || scan_result.links_as_files > 0)
        amilog("Links: %lu, and %lu hard links to files outside SOURCE or excluded, saved as files\n",
               (unsigned long)scan_result.links_seen, (unsigned long)scan_result.links_as_files);
    if (ctx.entries_kept > 0)
        amilog("Kept %lu entries from the previous snapshot for files that could not be read\n",
               (unsigned long)ctx.entries_kept);
    if (paranoid)
        amilog("Paranoid verify: %lu file(s) claimed unchanged by metadata but failed the "
                   "xxHash32 re-check and were re-read in full\n",
               (unsigned long)ctx.files_paranoid_mismatch);

    if (have_exclude) amisnap_exclude_free(&exclude);
    if (ctx.files_failed > 0 || scan_result.links_skipped > 0 || scan_result.dirs_failed > 0)
        return RETURN_WARN;
    return RETURN_OK;
}

/* --- list ----------------------------------------------------------------- */

typedef struct {
    int seen;
    char comment[160]; /* a copy: the record is gone once the next is read */
    size_t entry_count;
    char source[108];
    size_t exclude_count;
} list_summary_ctx;

static int list_on_volume(void *user, const amisnap_volume_meta *vol)
{
    list_summary_ctx *ctx = (list_summary_ctx *)user;

    if (!ctx->source[0])
        snprintf(ctx->source, sizeof(ctx->source), "%.*s", (int)vol->vol_root_len,
                 (const char *)vol->vol_root);
    ctx->exclude_count += vol->exclude_count;
    return 0;
}

static int list_on_snap(void *user, const amisnap_snap_meta *snap)
{
    list_summary_ctx *ctx = (list_summary_ctx *)user;
    ctx->seen = 1;
    if (snap->has_comment)
        snprintf(ctx->comment, sizeof(ctx->comment), "%.*s", (int)snap->comment_len,
                 (const char *)snap->comment);
    return 0;
}

static int list_on_entry(void *user, const amisnap_entry_meta *entry)
{
    list_summary_ctx *ctx = (list_summary_ctx *)user;
    (void)entry;
    ctx->entry_count++;
    return 0;
}

static LONG cmd_list(const char *repo)
{
    amisnap_backend be;
    snapshot_list list;
    repo_key_ctx rk;
    int rc, i;
    int degraded = 0; /* any snapshot's manifest unreadable/invalid */
    unsigned char *flags; /* heap: `list` takes half the stack already */

    if (!repo) {
        amilog_err("AmiSnap: LIST needs REPO=<path>\n");
        return RETURN_ERROR;
    }

    rc = open_backend(repo, &be);
    if (rc != AMISNAP_OK) {
        amilog_err("AmiSnap: cannot open repository \"%s\" (error %d)\n", redact_url_for_log(repo), rc);
        return RETURN_FAIL;
    }

    rc = open_repo_key(&be, &rk);
    if (rc != AMISNAP_OK) {
        amilog_err("AmiSnap: cannot unlock repository \"%s\" (error %d)\n", redact_url_for_log(repo), rc);
        amisnap_backend_close(&be);
        return RETURN_FAIL;
    }

    rc = list_all_snapshots(&be, &list);
    if (rc != AMISNAP_OK) {
        amilog_err("AmiSnap: cannot list snapshots (error %d)\n", rc);
        amisnap_backend_close(&be);
        return RETURN_FAIL;
    }

    flags = (unsigned char *)malloc((size_t)list.count + 1);
    rc = flags ? amisnap_prune_list_protected(&be, (const char (*)[17])list.ids, (size_t)list.count, flags)
               : AMISNAP_ERR_NOMEM;
    if (rc != AMISNAP_OK) {
        amilog_err("AmiSnap: cannot list protected snapshots (error %d)\n", rc);
        free(flags);
        amisnap_backend_close(&be);
        return RETURN_FAIL;
    }

    if (list.count == 0)
        amilog("No snapshots in \"%s\"\n", redact_url_for_log(repo));

    for (i = 0; i < list.count; i++) {
        list_summary_ctx ctx;
        amisnap_manifest_visitor v;

        memset(&ctx, 0, sizeof(ctx));
        memset(&v, 0, sizeof(v));
        v.user = &ctx;
        v.on_snap = list_on_snap;
        v.on_volume = list_on_volume;
        v.on_entry = list_on_entry;
        rc = amisnap_repo_manifest_visit(&be, rk.have ? &rk.sk : NULL, list.ids[i], &v);
        if (rc == AMISNAP_ERR_ABORTED) break;

        if (rc != AMISNAP_OK || !ctx.seen) {
            amilog("%s  (manifest invalid, error %d)%s\n", list.ids[i], rc, flags[i] ? "  protected" : "");
            degraded = 1;
            continue;
        }

        amilog("%s  %lu entries  %s", list.ids[i], (unsigned long)ctx.entry_count, ctx.source);
        if (ctx.exclude_count)
            amilog("  (%lu exclude rules)", (unsigned long)ctx.exclude_count);
        if (flags[i])
            amilog("  protected");
        if (ctx.comment[0])
            amilog("  \"%s\"", ctx.comment);
        amilog("\n");
    }

    free(flags);
    amisnap_backend_close(&be);
    /* WARN, not OK, if any snapshot's manifest couldn't be read or
     * parsed -- a script using LIST as a repository health probe must
     * see a non-zero RC (this file's own RC convention: WARN =
     * "completed with some entries degraded"), not a clean success for
     * a repository whose snapshots are corrupt. */
    return degraded ? RETURN_WARN : RETURN_OK;
}

/* --- verify ----------------------------------------------------------------- */

static LONG cmd_verify(const char *repo, const char *snapid_arg, int full)
{
    amisnap_backend be;
    char snapid[17];
    amisnap_verify_result result;
    repo_key_ctx rk;
    int rc;

    if (!repo) {
        amilog_err("AmiSnap: VERIFY needs REPO=<path>\n");
        return RETURN_ERROR;
    }

    rc = open_backend(repo, &be);
    if (rc != AMISNAP_OK) {
        amilog_err("AmiSnap: cannot open repository \"%s\" (error %d)\n", redact_url_for_log(repo), rc);
        return RETURN_FAIL;
    }

    rc = open_repo_key(&be, &rk);
    if (rc != AMISNAP_OK) {
        amilog_err("AmiSnap: cannot unlock repository \"%s\" (error %d)\n", redact_url_for_log(repo), rc);
        amisnap_backend_close(&be);
        return RETURN_FAIL;
    }

    rc = resolve_snapid(&be, snapid_arg, snapid);
    if (rc != AMISNAP_OK) {
        amilog_err("AmiSnap: no snapshot to verify (error %d)\n", rc);
        amisnap_backend_close(&be);
        return RETURN_FAIL;
    }

    rc = amisnap_verify_snapshot(&be, rk.have ? &rk.sk : NULL, rk.objcomp, snapid, full, &result);
    amisnap_backend_close(&be);
    if (rc != AMISNAP_OK) {
        if (rc != AMISNAP_ERR_ABORTED)
            amilog_err("AmiSnap: manifest %s failed to decode (error %d)\n", snapid, rc);
        return RETURN_FAIL;
    }

    amilog("Verify %s (%s): %lu objects checked, %lu missing, %lu corrupt\n",
           snapid, full ? "FULL" : "structural",
           (unsigned long)result.objects_checked, (unsigned long)result.objects_missing,
           (unsigned long)result.objects_corrupt);

    if (result.objects_unsupported > 0)
        amilog("%lu objects use a compression this version doesn't have: a newer AmiSnap is needed\n",
               (unsigned long)result.objects_unsupported);

    if (result.objects_missing > 0 || result.objects_corrupt > 0 || result.objects_unsupported > 0)
        return RETURN_WARN;
    return RETURN_OK;
}

/* --- prune ---------------------------------------------------------------- */

/* PRUNE SNAPID=<id> deletes exactly that one snapshot (format.md's own
 * raw "delete the target snapshot" primitive, verbatim). PRUNE
 * KEEP_LAST=<n> is the retention-policy layer this CLI adds on top:
 * keep the N most recent snapshots of each SOURCE, delete every older
 * one (amisnap_prune_keep_last()). Exactly one of the two
 * must be given -- combining them, or giving neither, is a usage error,
 * not a guess at what the user meant. Daily/weekly/monthly retention
 * (docs/proposal.md's fuller policy) needs real calendar arithmetic
 * over AmigaDOS's day-since-1978 DateStamp and is deliberately not
 * attempted here -- a separate follow-up, not silently approximated by
 * KEEP_LAST alone. */
static LONG cmd_prune(const char *repo, const char *snapid_arg, const LONG *keep_last)
{
    amisnap_backend be;
    amisnap_prune_result result;
    repo_key_ctx rk;
    int rc;

    if (!repo) {
        amilog_err("AmiSnap: PRUNE needs REPO=<path>\n");
        return RETURN_ERROR;
    }
    if (!snapid_arg && !keep_last) {
        amilog_err("AmiSnap: PRUNE needs SNAPID=<id> or KEEP_LAST=<n>\n");
        return RETURN_ERROR;
    }
    if (snapid_arg && keep_last) {
        amilog_err("AmiSnap: PRUNE takes SNAPID= or KEEP_LAST=, not both\n");
        return RETURN_ERROR;
    }
    if (keep_last && *keep_last < 0) {
        amilog_err("AmiSnap: KEEP_LAST must be >= 0\n");
        return RETURN_ERROR;
    }

    rc = open_backend(repo, &be);
    if (rc != AMISNAP_OK) {
        amilog_err("AmiSnap: cannot open repository \"%s\" (error %d)\n", redact_url_for_log(repo), rc);
        return RETURN_FAIL;
    }

    rc = open_repo_key(&be, &rk);
    if (rc != AMISNAP_OK) {
        amilog_err("AmiSnap: cannot unlock repository \"%s\" (error %d)\n", redact_url_for_log(repo), rc);
        amisnap_backend_close(&be);
        return RETURN_FAIL;
    }

    rc = lock_repo(&be, repo, "PRUNE");
    if (rc != AMISNAP_OK) {
        amisnap_backend_close(&be);
        return RETURN_FAIL;
    }

    if (snapid_arg) {
        const char *ids[1];
        ids[0] = snapid_arg;
        rc = amisnap_prune_execute(&be, rk.have ? &rk.sk : NULL, ids, 1, &result);
    } else {
        /* Heap: together about 22KB, most of the 32KB stack. */
        struct prune_lists {
            snapshot_list list;
            const char *delete_ids[MAX_SNAPSHOTS];
            unsigned char del[MAX_SNAPSHOTS];
        } *pl = (struct prune_lists *)malloc(sizeof(*pl));
        size_t delete_count = 0, bad = 0, i, n = 0;

        rc = pl ? list_all_snapshots(&be, &pl->list) : AMISNAP_ERR_NOMEM;
        if (rc != AMISNAP_OK) {
            amilog_err("AmiSnap: cannot list snapshots (error %d)\n", rc);
        } else {
            n = (size_t)pl->list.count;
            rc = amisnap_prune_keep_last(&be, rk.have ? &rk.sk : NULL,
                                         (const char (*)[17])pl->list.ids, n,
                                         (size_t)*keep_last, pl->del, &bad);
            if (rc == AMISNAP_ERR_ABORTED)
                amilog_err("AmiSnap: nothing was deleted\n");
            else if (rc != AMISNAP_OK && bad < n)
                amilog_err("AmiSnap: cannot tell which source snapshot %s is of (error %d) -- "
                           "nothing was deleted. If it is damaged, delete it with PRUNE SNAPID=%s "
                           "and try again\n", pl->list.ids[bad], rc, pl->list.ids[bad]);
            else if (rc != AMISNAP_OK)
                amilog_err("AmiSnap: cannot choose snapshots to delete (error %d) -- "
                           "nothing was deleted\n", rc);
        }
        if (rc != AMISNAP_OK) {
            free(pl);
            amisnap_repo_lock_release(&be);
            amisnap_backend_close(&be);
            return RETURN_FAIL;
        }

        for (i = 0; i < n; i++)
            if (pl->del[i] == AMISNAP_PRUNE_PROTECTED)
                amilog("Protected, not deleted: %s\n", pl->list.ids[i]);
            else if (pl->del[i])
                pl->delete_ids[delete_count++] = pl->list.ids[i];

        rc = amisnap_prune_execute(&be, rk.have ? &rk.sk : NULL, pl->delete_ids,
                                    delete_count, &result);
        free(pl);
    }

    amisnap_repo_lock_release(&be);
    amisnap_backend_close(&be);
    if (rc == AMISNAP_ERR_PROTECTED) {
        amilog_err("AmiSnap: snapshot %s is protected -- nothing was deleted. "
                   "ACTION=UNPROTECT takes that away\n", snapid_arg ? snapid_arg : "");
        return RETURN_FAIL;
    }
    if (rc != AMISNAP_OK) {
        amilog_err("AmiSnap: prune of \"%s\" aborted (error %d) -- %lu snapshots, %lu objects, "
                        "%lu tmp entries removed before the failure\n",
                redact_url_for_log(repo), rc, (unsigned long)result.snapshots_deleted,
                (unsigned long)result.objects_deleted, (unsigned long)result.tmp_deleted);
        return RETURN_FAIL;
    }

    amilog("Prune %s: %lu snapshots, %lu objects, %lu tmp entries removed\n",
           redact_url_for_log(repo), (unsigned long)result.snapshots_deleted,
           (unsigned long)result.objects_deleted, (unsigned long)result.tmp_deleted);
    return RETURN_OK;
}

/* --- protect ----------------------------------------------------------------- */

/* PROTECT and UNPROTECT. No passphrase: the marker is a file of its own, and
 * whoever can write to the repository could delete the snapshot anyway. */
static LONG cmd_protect(const char *repo, const char *snapid_arg, int protect)
{
    const char *action = protect ? "PROTECT" : "UNPROTECT";
    amisnap_backend be;
    char latest[17];
    const char *snapid = snapid_arg;
    int rc;

    if (!repo || (!snapid_arg && !protect)) {
        amilog_err("AmiSnap: %s needs REPO=<path>%s\n", action, protect ? "" : " and SNAPID=<id>");
        return RETURN_ERROR;
    }

    rc = open_backend(repo, &be);
    if (rc != AMISNAP_OK) {
        amilog_err("AmiSnap: cannot open repository \"%s\" (error %d)\n", redact_url_for_log(repo), rc);
        return RETURN_FAIL;
    }
    rc = lock_repo(&be, repo, action);
    if (rc != AMISNAP_OK) {
        amisnap_backend_close(&be);
        return RETURN_FAIL;
    }

    if (!snapid) {
        rc = resolve_snapid(&be, NULL, latest);
        snapid = rc == AMISNAP_OK ? latest : "(newest)";
    }
    if (rc == AMISNAP_OK) rc = amisnap_prune_protect(&be, snapid, protect);
    amisnap_repo_lock_release(&be);
    amisnap_backend_close(&be);

    if (rc == AMISNAP_ERR_MALFORMED) {
        amilog_err("AmiSnap: SNAPID=\"%s\" is not a snapshot id -- see ACTION=LIST\n", snapid);
        return RETURN_ERROR;
    }
    if (rc == AMISNAP_ERR_NOT_FOUND)
        amilog_err("AmiSnap: there is no snapshot %s\n", snapid);
    else if (rc < 0)
        amilog_err("AmiSnap: %s of %s failed (error %d)\n", action, snapid, rc);
    if (rc < 0) return RETURN_FAIL;

    amilog("Snapshot %s %s %sprotected\n", snapid, rc ? "is now" : "was already", protect ? "" : "un");
    return RETURN_OK;
}

/* --- applyuaem -------------------------------------------------------------- */

/* Companion to `tools/amisnap_reader.py restore --uaem`: applies
 * .uaem sidecars a host reader wrote (real AmigaDOS metadata that host
 * couldn't apply itself) onto a tree that's now on real AmigaDOS --
 * see src/amiga/applyuaem.h for the full rationale. */
static LONG cmd_applyuaem(const char *source)
{
    amisnap_applyuaem_result result;
    int rc;

    if (!source) {
        amilog_err("AmiSnap: APPLYUAEM needs SOURCE=<path>\n");
        return RETURN_ERROR;
    }

    rc = amisnap_applyuaem_run(source, &result);
    if (rc != AMISNAP_OK) {
        amilog_err("AmiSnap: APPLYUAEM of \"%s\" aborted (error %d) -- %lu applied, %lu failed "
                        "before the failure\n",
                source, rc, (unsigned long)result.applied, (unsigned long)result.failed);
        return RETURN_FAIL;
    }

    amilog("ApplyUAEM %s: %lu applied, %lu failed\n",
           source, (unsigned long)result.applied, (unsigned long)result.failed);
    return result.failed > 0 ? RETURN_WARN : RETURN_OK;
}

/* --- restore ----------------------------------------------------------------- */

/* "contents, 10 to 12 bytes, date)" and a newline. */
static void log_diff(unsigned diff, uint64_t was, uint64_t is)
{
    static const struct { unsigned bit; const char *text; } words[] = {
        { AMISNAP_DIFF_LINK, "target" }, { AMISNAP_DIFF_CONTENT, "contents" },
        { AMISNAP_DIFF_SIZE, NULL }, { AMISNAP_DIFF_DATE, "date" }, { AMISNAP_DIFF_PROT, "protection" },
        { AMISNAP_DIFF_COMMENT, "comment" }, { AMISNAP_DIFF_OWNER, "owner" },
        { AMISNAP_DIFF_UNREAD, "contents could not be read" }
    };
    const char *sep = "";
    size_t i;

    for (i = 0; i < sizeof(words) / sizeof(words[0]); i++) {
        if (!(diff & words[i].bit)) continue;
        if (words[i].text) amilog("%s%s", sep, words[i].text);
        else amilog("%s%lu to %lu bytes", sep, (unsigned long)was, (unsigned long)is);
        sep = ", ";
    }
    amilog(")\n");
}

/* --- what is on the disk against a snapshot: for COMPARE and RESTORE DELETE */

#define COMPARE_BUF_LEN 32768

typedef struct {
    amisnap_base was, is; /* `is` only with AGAINST */
    amisnap_exclude_list was_rules, is_rules;
    amisnap_compare_options opts;
    amisnap_compare cmp;
    char *source;
    uint8_t *buf;
    char path[AMISNAP_SCAN_PATH_BUF_LEN + 256];
} compare_ctx;

static const char *etype_text(int type)
{
    return type == AMISNAP_ETYPE_DIR ? "drawer" : type == AMISNAP_ETYPE_SOFTLINK ? "soft link"
           : type == AMISNAP_ETYPE_HARDLINK ? "hard link" : "file";
}

static int compare_report(void *user, const amisnap_entry_meta *was, const amisnap_entry_meta *is,
                           unsigned diff)
{
    const amisnap_entry_meta *e = is ? is : was;
    int len = (int)e->path_len;
    const char *path = (const char *)e->path, *slash = e->type == AMISNAP_ETYPE_DIR ? "/" : "";

    (void)user;
    if (check_ctrl_c(NULL)) return AMISNAP_ERR_ABORTED;
    if (!was || !is) {
        amilog("%s %.*s%s\n", was ? "Removed: " : "Added:   ", len, path, slash);
    } else if (diff & AMISNAP_DIFF_TYPE) {
        amilog("Changed:  %.*s (%s, was a %s)\n", len, path, etype_text(is->type), etype_text(was->type));
    } else {
        amilog("%s %.*s%s (", diff & AMISNAP_DIFF_REAL ? "Changed: "
                              : diff == AMISNAP_DIFF_UNREAD ? "Unread:  " : "Metadata:", len, path, slash);
        log_diff(diff, was->size, is->size);
    }
    return 0;
}

static int compare_same_content(void *user, const amisnap_entry_meta *was, const amisnap_entry_meta *is)
{
    compare_ctx *ctx = (compare_ctx *)user;
    amiga_chunk_read_ctx in;
    int rc;

    if (check_ctrl_c(NULL)) return AMISNAP_ERR_ABORTED;
    if (amisnap_join_amiga_path(ctx->source, is->path, is->path_len, ctx->path, sizeof(ctx->path)) != AMISNAP_OK)
        return AMISNAP_COMPARE_UNREAD;
    in.fh = Open((STRPTR)ctx->path, MODE_OLDFILE);
    if (!in.fh) return AMISNAP_COMPARE_UNREAD;
    rc = amisnap_compare_data(was, ctx->buf, COMPARE_BUF_LEN, amiga_chunk_read, &in);
    Close(in.fh);
    if (rc == AMISNAP_ERR_ABORTED) return rc;
    return rc < 0 ? AMISNAP_COMPARE_UNREAD : rc;
}

static int compare_on_entry(void *user, const amisnap_entry_meta *entry)
{
    if (check_ctrl_c(NULL)) return AMISNAP_ERR_ABORTED;
    return amisnap_compare_entry(&((compare_ctx *)user)->cmp, entry);
}

static int compare_wants(void *user, const char *path, size_t len)
{
    if (amisnap_journal_is_staging(path, len) || amisnap_undo_is_dir(path, len)) return 0;
    return amisnap_compare_wants(&((compare_ctx *)user)->cmp, (const uint8_t *)path, len);
}

/* A directory or link the scan couldn't read. One that has just gone is
 * left to be reported as removed. */
static int compare_on_unread(void *user, const char *path, size_t len, long ioerr)
{
    char why[84];

    if (ioerr == ERROR_OBJECT_NOT_FOUND) return 0;
    if (ioerr == 0) {
        amilog("Skipped:  %.*s (a hard link to a drawer, which SNAPSHOT leaves out)\n", (int)len, path);
        return 0;
    }
    amilog("Unread:   %.*s (%s)\n", (int)len, path, fault_text(ioerr, why, sizeof(why)));
    return amisnap_compare_unread(&((compare_ctx *)user)->cmp, (const uint8_t *)path, len);
}

/* Opens `id` as one side, and copies its rules. Reports what goes wrong. */
static int compare_open(amisnap_backend *be, const repo_key_ctx *rk, const char *id, amisnap_base *b,
                         amisnap_exclude_list *rules, const amisnap_exclude_list **use)
{
    int rc = amisnap_base_open(b, be, rk->have ? &rk->sk : NULL, id, NULL);

    if (rc == AMISNAP_OK) {
        rc = amisnap_manifest_exclude(&b->rec.u.volume, rules);
        if (rc != AMISNAP_OK) amisnap_base_close(b);
    }
    if (rc == AMISNAP_BASE_UNSORTED)
        amilog_err("AmiSnap: snapshot %s was made by an older AmiSnap and can't be compared\n", id);
    else if (rc == AMISNAP_ERR_CRITICAL_TAG)
        amilog_err("AmiSnap: snapshot %s uses something this version doesn't have: a newer AmiSnap "
                   "is needed\n", id);
    else if (rc != AMISNAP_OK)
        amilog_err("AmiSnap: cannot read snapshot %s (error %d)\n", id, rc);
    if (rc != AMISNAP_OK) return rc;
    if (b->rec.u.volume.has_exclude) *use = rules;
    else amilog("Snapshot %s doesn't record what it left out\n", id);
    return AMISNAP_OK;
}

/* --- RESTORE DELETE ------------------------------------------------- */

typedef struct {
    amisnap_restore_meta_ctx meta; /* first: restore_meta.h's callbacks get this */
    amisnap_extras extras;
    unsigned long deleted, not_deleted;
    unsigned long blocked, unread;
    amisnap_undo_dest undo;
    int keep_old;         /* `undo` is open */
    int trust;            /* SKIPSAME: what looks the same is only read if SNAPSHOT would */
    /* For its list: */
    amisnap_backend *repo;
    const amisnap_repo_subkeys *subkeys;
    const char *snapid;
    const amisnap_restore_options *opts;
    amisnap_entry_meta root;
    int have_root;
    char root_comment[80];
    uint8_t *buf; /* COMPARE_BUF_LEN, for is_there */
    char path[AMISNAP_SCAN_PATH_BUF_LEN + 256];
} restore_ctx;

/* restore.h's is_there. */
static int restore_is_there(void *user, const amisnap_entry_meta *entry)
{
    restore_ctx *rctx = (restore_ctx *)user;
    struct FileInfoBlock *fib;
    amisnap_plan_old old;
    amiga_chunk_read_ctx in;
    const char *name;
    int same, answer = 1;

    if (check_ctrl_c(NULL)) return 0; /* restore.c asks, too */
    if (amisnap_join_amiga_path(rctx->meta.dest_root, entry->path, entry->path_len, rctx->path,
                                sizeof(rctx->path)) != AMISNAP_OK)
        return 0;
    fib = (struct FileInfoBlock *)AllocDosObject(DOS_FIB, NULL);
    if (!fib) return 0;
    amisnap_dest_look(rctx->path, fib, &old);
    same = old.present && !old.is_dir && amisnap_plan_diff(entry, &old) == 0;
    if (same && rctx->trust) {
        /* It won't get its metadata again, so its name must be spelt right. */
        name = (const char *)FilePart((STRPTR)rctx->path);
        same = strcmp((const char *)fib->fib_FileName, name) == 0;
        if (!entry->has_owner || !old.has_owner || (entry->uid == old.uid && entry->gid == old.gid)) answer = 2;
    }
    same = same && amisnap_dest_is_itself(rctx->path);
    FreeDosObject(DOS_FIB, fib);
    if (!same) return 0;
    if (rctx->trust && (old.prot & AMISNAP_FIBF_ARCHIVE)) return answer; /* not written to since a backup */
    in.fh = Open((STRPTR)rctx->path, MODE_OLDFILE);
    if (!in.fh) return 0;
    same = amisnap_compare_data(entry, rctx->buf, COMPARE_BUF_LEN, amiga_chunk_read, &in) == 1;
    Close(in.fh);
    return same ? answer : 0;
}

/* The note of an unfinished RESTORE in `dest`. Returns 1, 0 if there is none,
 * or an error. */
static int read_journal(const char *dest, amisnap_journal *out)
{
    static const char key[] = AMISNAP_JOURNAL_KEY;
    char path[512];
    uint8_t *data;
    LONG got, len = 0, max = AMISNAP_SCAN_PATH_BUF_LEN + 256;
    BPTR lock, fh;
    int rc;

    memset(out, 0, sizeof(*out));
    if (amisnap_join_amiga_path(dest, (const uint8_t *)key, sizeof(key) - 1, path, sizeof(path)) != AMISNAP_OK)
        return AMISNAP_ERR_TOO_LONG;
    lock = amisnap_quiet_lock(path); /* Open() may ask for the volume */
    if (!lock) return 0;
    UnLock(lock);
    data = (uint8_t *)malloc((size_t)max);
    if (!data) return AMISNAP_ERR_NOMEM;
    fh = Open((STRPTR)path, MODE_OLDFILE);
    if (!fh) {
        free(data);
        return AMISNAP_ERR_IO;
    }
    while (len < max && (got = Read(fh, data + len, max - len)) > 0) len += got;
    Close(fh);
    rc = amisnap_journal_decode(data, (size_t)len, out);
    free(data);
    return rc == AMISNAP_OK ? 1 : rc;
}

static int write_fh(void *user, const void *data, size_t len)
{
    return Write((BPTR)user, (APTR)data, (LONG)len) == (LONG)len ? AMISNAP_OK : AMISNAP_ERR_IO;
}

static int read_fh_at(void *user, uint32_t pos, void *buf, size_t len)
{
    BPTR fh = (BPTR)user;

    return Seek(fh, (LONG)pos, OFFSET_BEGINNING) >= 0 && Read(fh, buf, (LONG)len) == (LONG)len ? AMISNAP_OK
                                                                                              : AMISNAP_ERR_IO;
}

static int dest_has(const char *dest, const char *name)
{
    char path[512];
    BPTR lock = amisnap_join_amiga_path(dest, (const uint8_t *)name, strlen(name), path, sizeof(path)) == AMISNAP_OK
                    ? amisnap_quiet_lock(path) : 0;

    if (lock) UnLock(lock);
    return lock != 0;
}

/* The list of an earlier RESTORE KEEPOLD into `dest`, or 0. Close() it. */
static BPTR open_undo_list(const char *dest, amisnap_undo_options *opts)
{
    static const char key[] = AMISNAP_UNDO_LIST;
    char path[512];
    BPTR fh, lock;
    LONG size;

    memset(opts, 0, sizeof(*opts));
    if (amisnap_join_amiga_path(dest, (const uint8_t *)key, sizeof(key) - 1, path, sizeof(path)) != AMISNAP_OK)
        return 0;
    lock = amisnap_quiet_lock(path);
    if (!lock) return 0;
    UnLock(lock);
    fh = Open((STRPTR)path, MODE_OLDFILE);
    if (!fh) return 0;
    Seek(fh, 0, OFFSET_END);
    size = Seek(fh, 0, OFFSET_BEGINNING); /* where it was */
    opts->read_at = read_fh_at;
    opts->user = (void *)fh;
    opts->size = size > 0 ? (uint32_t)size : 0;
    opts->should_abort = check_ctrl_c;
    return fh;
}

typedef struct {
    amisnap_undo_writer w;
    restore_ctx *rctx;
    char path[AMISNAP_SCAN_PATH_BUF_LEN];
} undo_list_ctx;

static int note_entry(void *user, const amisnap_entry_meta *entry)
{
    undo_list_ctx *ctx = (undo_list_ctx *)user;

    if (check_ctrl_c(NULL)) return AMISNAP_ERR_ABORTED;
    if (entry->path_len >= sizeof(ctx->path)) return AMISNAP_ERR_TOO_LONG;
    memcpy(ctx->path, entry->path, entry->path_len);
    ctx->path[entry->path_len] = '\0';
    return amisnap_undo_note(&ctx->w, &ctx->rctx->undo.fs, ctx->path, entry);
}

static int note_all(undo_list_ctx *ctx)
{
    restore_ctx *rctx = ctx->rctx;
    const amisnap_restore_options *opts = rctx->opts;
    amisnap_entry_meta dir;
    size_t i;
    int rc = AMISNAP_OK;

    /* SUBTREE: the directories above it are made or changed, too. */
    memset(&dir, 0, sizeof(dir));
    dir.type = AMISNAP_ETYPE_DIR;
    dir.path = opts->subtree_prefix;
    for (i = 0; rc == AMISNAP_OK && i < opts->subtree_prefix_len; i++) {
        if (i > 0 && opts->subtree_prefix[i] != '/') continue;
        dir.path_len = i;
        rc = note_entry(ctx, &dir);
    }
    if (rc == AMISNAP_OK)
        rc = amisnap_restore_plan(rctx->repo, rctx->subkeys, rctx->snapid, opts, note_entry, ctx);
    for (i = 0; rc == AMISNAP_OK && i < rctx->extras.count; i++) {
        const amisnap_extra *x = rctx->extras.list[i];

        if (x->fate == AMISNAP_EXTRA_DELETE) rc = amisnap_undo_note(&ctx->w, &rctx->undo.fs, x->path, NULL);
    }
    return rc;
}

/* restore.h's before_files: undo.h's list, unless a run that was cut off has
 * written it. */
static int write_undo_list(void *user)
{
    static const char key[] = AMISNAP_UNDO_LIST;
    restore_ctx *rctx = (restore_ctx *)user;
    amisnap_undo_options have;
    amisnap_entry_meta now;
    struct DateStamp ds;
    undo_list_ctx *ctx;
    char path[512], why[84];
    BPTR fh = open_undo_list(rctx->meta.dest_root, &have);
    int rc, end;

    if (fh) {
        rc = amisnap_undo_check(&have);
        Close(fh);
        if (rc != AMISNAP_ERR_MALFORMED) return rc;
    }
    if (dest_has(rctx->meta.dest_root, AMISNAP_UNDO_OLD)) { /* too late to write it */
        amilog_err("AmiSnap: " AMISNAP_UNDO_LIST " is damaged or gone, so this RESTORE couldn't be undone any "
                   "more. The old files are in " AMISNAP_UNDO_OLD ": move the drawer " AMISNAP_UNDO_DIR
                   " somewhere else, then RESUME finishes the RESTORE\n");
        return AMISNAP_ERR_MALFORMED;
    }
    ctx = (undo_list_ctx *)malloc(sizeof(*ctx));
    if (!ctx) return AMISNAP_ERR_NOMEM;
    ctx->rctx = rctx;
    memset(&now, 0, sizeof(now));
    DateStamp(&ds);
    now.date_days = (uint32_t)ds.ds_Days;
    now.date_mins = (uint32_t)ds.ds_Minute;
    now.date_ticks = (uint32_t)ds.ds_Tick;
    rctx->undo.ioerr = 0;
    rc = rctx->undo.fs.make_dir(rctx->undo.fs.user, AMISNAP_UNDO_DIR);
    if (rc == AMISNAP_OK)
        rc = amisnap_join_amiga_path(rctx->meta.dest_root, (const uint8_t *)key, sizeof(key) - 1, path, sizeof(path));
    if (rc == AMISNAP_OK) {
        fh = Open((STRPTR)path, MODE_NEWFILE);
        if (!fh) {
            rctx->undo.ioerr = IoErr();
            rc = AMISNAP_ERR_IO;
        } else {
            amisnap_undo_begin(&ctx->w, &now, rctx->have_root ? &rctx->root : NULL, write_fh, (void *)fh);
            rc = note_all(ctx);
            end = amisnap_undo_end(&ctx->w);
            if (rc == AMISNAP_OK) rc = end;
            if (rc == AMISNAP_ERR_IO && !rctx->undo.ioerr) rctx->undo.ioerr = IoErr();
            if (!Close(fh) && rc == AMISNAP_OK) rc = AMISNAP_ERR_IO;
        }
    }
    free(ctx);
    if (rc != AMISNAP_OK && rc != AMISNAP_ERR_ABORTED)
        amilog_err("AmiSnap: cannot write down what is there now (%s): nothing was replaced\n",
                   rctx->undo.ioerr ? fault_text(rctx->undo.ioerr, why, sizeof(why)) : "see the error below");
    return rc;
}

/* restore.h's set_aside. */
static int restore_set_aside(void *user, const amisnap_entry_meta *entry)
{
    restore_ctx *rctx = (restore_ctx *)user;
    char why[84];
    int rc;

    if (entry->path_len >= sizeof(rctx->path)) return AMISNAP_ERR_TOO_LONG;
    memcpy(rctx->path, entry->path, entry->path_len);
    rctx->path[entry->path_len] = '\0';
    rc = amisnap_undo_aside(&rctx->undo.fs, rctx->path, 0);
    if (rc != AMISNAP_OK)
        amilog_err("AmiSnap: cannot move \"%s\" aside (%s)\n", rctx->path,
                   fault_text(rctx->undo.ioerr, why, sizeof(why)));
    return rc;
}

static int clear_for_link(void *user)
{
    restore_ctx *rctx = (restore_ctx *)user;

    if (amisnap_undo_aside(&rctx->undo.fs, rctx->path, 1) == AMISNAP_OK) return 1;
    SetIoErr(rctx->undo.ioerr);
    return 0;
}

static int restore_make_link(void *user, const amisnap_entry_meta *entry)
{
    amisnap_restore_meta_ctx *ctx = (amisnap_restore_meta_ctx *)user;
    char why[84];
    long err;
    restore_ctx *rctx = (restore_ctx *)user; /* `meta` is its first */
    amisnap_link_clear clear;
    int rc;

    clear.fn = clear_for_link;
    clear.user = rctx;
    if (rctx->keep_old && entry->path_len < sizeof(rctx->path)) {
        memcpy(rctx->path, entry->path, entry->path_len);
        rctx->path[entry->path_len] = '\0';
    }
    rc = amisnap_restore_link(ctx->dest_root, entry, rctx->keep_old ? &clear : NULL, &err);

    if (rc == AMISNAP_LINK_FAILED) {
        amilog("Cannot make link \"%.*s\" to \"%.*s\" (%s)\n", (int)entry->path_len,
               (const char *)entry->path, (int)entry->link_len, (const char *)entry->link,
               fault_text(err, why, sizeof(why)));
    } else if (rc == AMISNAP_LINK_COPIED) {
        amilog("Copied \"%.*s\" to \"%.*s\": no hard links here\n", (int)entry->link_len,
               (const char *)entry->link, (int)entry->path_len, (const char *)entry->path);
        ctx->links_copied++;
    }
    return rc != AMISNAP_LINK_FAILED;
}

static int extras_report(void *user, const amisnap_entry_meta *was, const amisnap_entry_meta *is, unsigned diff)
{
    restore_ctx *rctx = (restore_ctx *)user;

    if (!was) return amisnap_extras_add(&rctx->extras, is);
    /* Restoring into it would write wherever it leads. */
    if (is && (diff & AMISNAP_DIFF_TYPE) && was->type == AMISNAP_ETYPE_DIR && is->type != AMISNAP_ETYPE_FILE) {
        amilog("Blocked: %.*s -- a link has that name\n", (int)is->path_len, (const char *)is->path);
        rctx->blocked++;
    }
    return 0;
}

/* Any answer will do: only what is added matters. */
static int extras_same_content(void *user, const amisnap_entry_meta *was, const amisnap_entry_meta *is)
{
    (void)user;
    (void)was;
    (void)is;
    return 1;
}

static void spare_missed(void *user, const uint8_t *path, size_t len)
{
    amisnap_extras_spare_below((amisnap_extras *)user, path, len);
}

/* Finds what is in `dest` but not in the snapshot. Reports what goes wrong,
 * and returns RETURN_OK or worse; then nothing may be written. */
static LONG find_extras(amisnap_backend *be, const repo_key_ctx *rk, const char *repo, const char *snapid,
                         const char *dest, const char *subtree, size_t name_max, int force, restore_ctx *rctx)
{
    compare_ctx *ctx;
    amisnap_scan_visitor visitor;
    amisnap_scan_caps caps;
    amisnap_scan_result scan_result;
    LONG result = RETURN_FAIL;
    BPTR lock = amisnap_quiet_lock(dest), root;
    char *vol_root = NULL;
    int rc, is_open = 0, same;

    amisnap_extras_init(&rctx->extras, name_max);
    if (!lock) return RETURN_OK; /* nothing there yet */
    UnLock(lock);
    if (snapshot_source_repo_overlap(dest, repo)) {
        amilog_err("AmiSnap: the repository is in DEST, or DEST in the repository: DELETE could delete it "
                   "-- nothing was written\n");
        return RETURN_FAIL;
    }

    ctx = (compare_ctx *)calloc(1, sizeof(*ctx));
    if (!ctx) {
        amilog_err("AmiSnap: not enough memory\n");
        return RETURN_FAIL;
    }
    if (compare_open(be, rk, snapid, &ctx->was, &ctx->was_rules, &ctx->opts.was_rules) != AMISNAP_OK) goto done;
    is_open = 1;
    vol_root = (char *)calloc(1, ctx->was.rec.u.volume.vol_root_len + 1);
    if (!vol_root) {
        amilog_err("AmiSnap: not enough memory\n");
        goto done;
    }
    memcpy(vol_root, ctx->was.rec.u.volume.vol_root, ctx->was.rec.u.volume.vol_root_len);

    ctx->opts.report = extras_report;
    ctx->opts.same_content = extras_same_content;
    ctx->opts.user = rctx;
    ctx->opts.subtree = (const uint8_t *)(subtree ? subtree : "");
    ctx->opts.subtree_len = subtree ? strlen(subtree) : 0;
    amisnap_compare_init(&ctx->cmp, &ctx->was, &ctx->opts);
    visitor.user = ctx;
    visitor.on_entry = compare_on_entry;
    visitor.on_dir_failed = compare_on_unread;
    visitor.on_link_skipped = compare_on_unread;
    visitor.wants = compare_wants;
    rc = amisnap_scan_volume(dest, &visitor, ctx->opts.was_rules, &caps, &scan_result);
    if (rc == AMISNAP_OK) rc = amisnap_compare_finish(&ctx->cmp);
    if (rc != AMISNAP_OK) {
        amilog_err("AmiSnap: cannot tell what to delete from \"%s\" (error %d) -- nothing was written\n", dest, rc);
        goto done;
    }
    if (!ctx->opts.was_rules || !ctx->was.has_missed) {
        amilog_err("AmiSnap: snapshot %s was made by an older AmiSnap and doesn't say what it left out, so "
                   "DELETE can't tell what is new -- nothing was written\n", snapid);
        goto done;
    }
    rc = amisnap_manifest_missed(ctx->was.missed.data, ctx->was.missed.len, spare_missed, &rctx->extras);
    if (rc != AMISNAP_OK) {
        amilog_err("AmiSnap: cannot read snapshot %s (error %d) -- nothing was written\n", snapid, rc);
        goto done;
    }
    rctx->unread = ctx->cmp.unread;
    if (rctx->extras.has_repo) {
        amilog_err("AmiSnap: there is a repository in \"%s\" that isn't in the snapshot: DELETE would delete "
                   "it -- nothing was written\n", dest);
        goto done;
    }
    same = amisnap_same_source((const uint8_t *)vol_root, strlen(vol_root), (const uint8_t *)dest, strlen(dest));
    if (!same && (root = amisnap_quiet_lock(vol_root)) != 0) {
        lock = amisnap_quiet_lock(dest);
        same = lock && SameLock(root, lock) == LOCK_SAME;
        if (lock) UnLock(lock);
        UnLock(root);
    }
    result = RETURN_OK;
    if (!same && rctx->extras.count > 0) {
        amilog_err("AmiSnap: the snapshot is of \"%s\", not of \"%s\"%s\n", vol_root, dest,
                   force ? "" : ": DELETE there needs FORCE as well");
        if (!force) result = RETURN_ERROR; /* once the list is out */
    }

done:
    if (is_open) amisnap_base_close(&ctx->was);
    amisnap_exclude_free(&ctx->was_rules);
    free(vol_root);
    free(ctx);
    return result;
}

/* After amisnap_extras_spare() for every path: says what will go. */
static void list_extras(const amisnap_extras *x, unsigned long *kept)
{
    unsigned long n = 0;
    uint64_t bytes = 0;
    size_t i;

    *kept = 0;
    for (i = 0; i < x->count; i++) {
        const amisnap_extra *e = x->list[i];
        const char *slash = e->type == AMISNAP_ETYPE_DIR ? "/" : "";

        if (e->fate == AMISNAP_EXTRA_DELETE) {
            amilog("Delete: %s%s\n", e->path, slash);
            n++;
            bytes += e->size;
        } else if (e->fate == AMISNAP_EXTRA_KEEP) {
            amilog("Keep:   %s%s -- not in the snapshot, but it may have been there\n", e->path, slash);
            (*kept)++;
        }
    }
    amilog("DELETE: %lu files, links and drawers (%lu KB) are not in the snapshot\n", n,
           (unsigned long)((bytes + 1023) / 1024));
}

/* restore.h's before_links. */
static int delete_extras(void *user)
{
    restore_ctx *rctx = (restore_ctx *)user;
    size_t i;

    for (i = rctx->extras.count; i-- > 0;) { /* what is in a drawer goes first */
        const amisnap_extra *e = rctx->extras.list[i];
        amisnap_delete_result rc;
        char why[84];
        long err;

        if (e->fate != AMISNAP_EXTRA_DELETE) continue;
        if (check_ctrl_c(NULL)) return AMISNAP_ERR_ABORTED;
        rc = amisnap_restore_delete(rctx->meta.dest_root, e, rctx->keep_old ? &rctx->undo : NULL, &err);
        if (rc == AMISNAP_DELETE_DONE) {
            rctx->deleted++;
            continue;
        }
        rctx->not_deleted++;
        amilog("Not deleted: %s (%s)\n", e->path,
               rc == AMISNAP_DELETE_CHANGED ? "it has changed meanwhile" : fault_text(err, why, sizeof(why)));
    }
    return AMISNAP_OK;
}

typedef struct {
    amisnap_plan plan;
    const char *dest;
    int url, list;
    amisnap_extras *extras; /* NULL without DELETE */
    struct FileInfoBlock *fib;
    int have_absent; /* nothing at or below `absent` is there: don't look */
    size_t absent_len;
    char absent[AMISNAP_SCAN_PATH_BUF_LEN];
    char path[AMISNAP_SCAN_PATH_BUF_LEN + 256];
} plan_ctx;

static void plan_look(plan_ctx *ctx, const uint8_t *path, size_t len, amisnap_plan_old *old)
{
    memset(old, 0, sizeof(*old));
    if (ctx->url) return;
    if (ctx->have_absent && len >= ctx->absent_len && memcmp(path, ctx->absent, ctx->absent_len) == 0 &&
        (ctx->absent_len == 0 || len == ctx->absent_len || path[ctx->absent_len] == '/'))
        return;
    if (amisnap_join_amiga_path(ctx->dest, path, len, ctx->path, sizeof(ctx->path)) == AMISNAP_OK)
        amisnap_dest_look(ctx->path, ctx->fib, old);
    if (!old->present && len < sizeof(ctx->absent)) {
        ctx->have_absent = 1;
        ctx->absent_len = len;
        memcpy(ctx->absent, path, len);
    }
}

static int plan_on_entry(void *user, const amisnap_entry_meta *entry)
{
    plan_ctx *ctx = (plan_ctx *)user;
    int is_dir = entry->type == AMISNAP_ETYPE_DIR, len = (int)entry->path_len;
    const char *path = (const char *)entry->path;
    amisnap_plan_old old;
    amisnap_plan_step step;

    if (check_ctrl_c(NULL)) return AMISNAP_ERR_ABORTED;
    if (ctx->extras && amisnap_extras_spare(ctx->extras, entry->path, entry->path_len) != AMISNAP_OK)
        return AMISNAP_ERR_NOMEM;
    plan_look(ctx, entry->path, entry->path_len, &old);
    step = amisnap_plan_add(&ctx->plan, entry, &old);

    if (step.action == AMISNAP_PLAN_BLOCKED) {
        /* What is below it can't be there either. */
        amilog("Blocked: %.*s -- %s has that name\n", len, path, is_dir ? "a file" : "a drawer");
        return 0;
    }
    if (step.name_cut)
        amilog("Name too long: %.*s -- may be cut to %lu characters\n", len, path,
               (unsigned long)ctx->plan.name_max);
    if (!ctx->list || len == 0) return 0;

    if (step.action == AMISNAP_PLAN_LINK) {
        amilog("Link:   %.*s -> %.*s\n", len, path, (int)entry->link_len, (const char *)entry->link);
    } else if (step.action == AMISNAP_PLAN_NEW) {
        if (is_dir) amilog("New:    %.*s/\n", len, path);
        else amilog("%s %.*s (%lu bytes)\n", ctx->url ? "Write: " : "New:   ", len, path,
                    (unsigned long)entry->size);
    } else if (step.action == AMISNAP_PLAN_CHANGE) {
        amilog("Change: %.*s%s (", len, path, is_dir ? "/" : "");
        log_diff(step.diff, old.size, entry->size);
    }
    return 0;
}

static unsigned long to_kb(uint64_t bytes)
{
    return (unsigned long)((bytes + 1023) / 1024);
}

/* Looks at DEST before anything is written to it. Returns RETURN_OK or
 * RETURN_WARN if RESTORE can go ahead. `list` is DRYRUN's: name each change.
 * `force`: only what is certain to fail halfway still stops it. */
static LONG restore_plan(amisnap_backend *repo_be, const repo_key_ctx *rk, const char *snapid,
                          const char *repo, const char *dest, const char *subtree,
                          const amisnap_restore_options *opts, int list, int force, restore_ctx *with_delete,
                          int resume, int keep_old, int skip_same)
{
    LONG refused = RETURN_OK;
    plan_ctx *ctx = (plan_ctx *)calloc(1, sizeof(*ctx));
    amisnap_dest_space space;
    const char *problem = NULL;
    LONG result = RETURN_OK;
    uint64_t need;
    size_t i;
    int rc;

    memset(&space, 0, sizeof(space));
    if (ctx) ctx->fib = (struct FileInfoBlock *)AllocDosObject(DOS_FIB, NULL);
    if (!ctx || !ctx->fib) {
        free(ctx);
        amilog_err("AmiSnap: not enough memory\n");
        return RETURN_FAIL;
    }
    ctx->dest = dest;
    ctx->url = is_url(dest);
    ctx->list = list;
    if (!ctx->url) amisnap_dest_get_space(dest, &space);
    amisnap_plan_init(&ctx->plan, space.block_size, space.name_max);
    ctx->plan.skip_same = resume || skip_same;
    ctx->plan.resumed = resume;
    ctx->plan.keep_old = keep_old;
    if (with_delete) {
        ctx->extras = &with_delete->extras;
        refused = find_extras(repo_be, rk, repo, snapid, dest, subtree, space.name_max,
                              force || resume, with_delete);
        if (refused == RETURN_FAIL) {
            result = refused;
            goto done;
        }
    }

    /* SUBTREE: the directories above it are made, too. */
    for (i = 0; !ctx->url && opts->subtree_prefix_len > 0 && i < opts->subtree_prefix_len; i++) {
        amisnap_plan_old old;

        if (i > 0 && opts->subtree_prefix[i] != '/') continue;
        plan_look(ctx, opts->subtree_prefix, i, &old);
        if (!old.present) amisnap_plan_add_dir(&ctx->plan);
    }

    rc = amisnap_restore_plan(repo_be, rk->have ? &rk->sk : NULL, snapid, opts, plan_on_entry, ctx);
    if (rc != AMISNAP_OK) {
        if (rc == AMISNAP_ERR_CRITICAL_TAG)
            amilog_err("AmiSnap: snapshot %s uses something this version doesn't have: a newer AmiSnap "
                       "is needed\n", snapid);
        amilog_err("AmiSnap: cannot plan the restore of %s (error %d) -- nothing was written\n", snapid, rc);
        result = RETURN_FAIL;
        goto done;
    }
    if (ctx->plan.dirs + ctx->plan.files + ctx->plan.links == 0) {
        amilog_err("AmiSnap: SUBTREE=\"%.*s\" is not in snapshot %s -- upper and lower case count\n",
                   (int)opts->subtree_prefix_len,
                   opts->subtree_prefix ? (const char *)opts->subtree_prefix : "", snapid);
        result = RETURN_ERROR;
        goto done;
    }

    need = amisnap_plan_need(&ctx->plan);
    if (ctx->url)
        amilog("Plan: %lu files to write (%lu KB). What is there now was not looked at\n",
               (unsigned long)ctx->plan.files, to_kb(ctx->plan.bytes));
    else
        amilog("Plan: %lu new files, %lu changed, %lu that look the same; %lu new drawers, %lu links\n",
               (unsigned long)ctx->plan.new_files, (unsigned long)ctx->plan.changed_files,
               (unsigned long)ctx->plan.same_files, (unsigned long)ctx->plan.new_dirs,
               (unsigned long)ctx->plan.links);
    if (ctx->plan.names_cut > 0) result = RETURN_WARN;
    if (with_delete) {
        unsigned long kept;

        list_extras(&with_delete->extras, &kept);
        if (kept > 0 || with_delete->unread > 0) result = RETURN_WARN;
        ctx->plan.blocked += with_delete->blocked;
    }

    if (ctx->plan.blocked > 0) {
        amilog_err("AmiSnap: names taken by something else: %lu (see above)\n",
                   (unsigned long)ctx->plan.blocked);
        result = RETURN_FAIL; /* FORCE or not: it would stop there */
    }
    if (!ctx->url) {
        if (space.state == AMISNAP_SPACE_KNOWN && space.free >= need) {
            amilog("Space: at least %lu KB needed, %lu KB free\n", to_kb(need), (unsigned long)(space.free / 1024));
        } else if (space.state == AMISNAP_SPACE_KNOWN) {
            amilog_err("AmiSnap: at least %lu KB needed on \"%s\", %lu KB free: %lu KB too little\n",
                       to_kb(need), dest, (unsigned long)(space.free / 1024), to_kb(need - space.free));
            problem = "space";
        } else if (space.state == AMISNAP_SPACE_UNKNOWN) {
            amilog("Space: at least %lu KB needed; \"%s\" doesn't say how much is free\n", to_kb(need), dest);
        } else {
            amilog_err("AmiSnap: \"%s\" %s\n", dest,
                       space.state == AMISNAP_SPACE_READONLY ? "is write-protected"
                                                             : "is still being validated: try again later");
            problem = "state";
        }
    }
    if (problem && force) {
        amilog("Going on all the same (FORCE)\n");
        if (result == RETURN_OK) result = RETURN_WARN;
    } else if (problem) {
        result = RETURN_FAIL;
    }
    if (refused != RETURN_OK) result = RETURN_FAIL;
    if (result == RETURN_FAIL)
        amilog_err("AmiSnap: nothing was written%s\n",
                   (problem || refused) && ctx->plan.blocked == 0 ? ". FORCE tries it all the same" : "");
    else if (list)
        amilog("Nothing was written (DRYRUN). The contents in the repository were not checked: "
               "ACTION=VERIFY FULL does that\n");

done:
    FreeDosObject(DOS_FIB, ctx->fib);
    free(ctx);
    return result;
}

static LONG cmd_restore(const char *repo, const char *dest, const char *snapid_arg,
                         const char *subtree, int dryrun, int force, int with_delete, int resume,
                         int keep_old, int skip_same)
{
    LONG planned;
    amisnap_backend repo_be, dest_be;
    char snapid[17];
    amisnap_restore_options opts;
    amisnap_restore_result result;
    static restore_ctx rctx; /* too big for the stack */
    amisnap_restore_meta_ctx *meta = &rctx.meta;
    amisnap_journal journal, left;
    amisnap_buf note;
    int unfinished = 0;
    repo_key_ctx rk;
    int rc;

    if (!repo || !dest) {
        amilog_err("AmiSnap: RESTORE needs REPO=<path> and DEST=<path>\n");
        return RETURN_ERROR;
    }
    if (with_delete && is_url(dest)) {
        amilog_err("AmiSnap: DELETE doesn't work with a URL as DEST\n");
        return RETURN_ERROR;
    }
    if (keep_old && is_url(dest)) {
        amilog_err("AmiSnap: KEEPOLD doesn't work with a URL as DEST\n");
        return RETURN_ERROR;
    }
    if (skip_same && is_url(dest)) {
        amilog_err("AmiSnap: SKIPSAME doesn't work with a URL as DEST\n");
        return RETURN_ERROR;
    }
    if (resume && is_url(dest)) {
        amilog_err("AmiSnap: RESUME doesn't work with a URL as DEST -- run the whole RESTORE again\n");
        return RETURN_ERROR;
    }

    memset(&left, 0, sizeof(left));
    if (!is_url(dest)) unfinished = read_journal(dest, &left);
    if (unfinished < 0) {
        amilog_err("AmiSnap: an earlier RESTORE into \"%s\" was not finished, and its journal can't be read "
                   "(error %d). Nothing was written. To start again, delete the drawer "
                   AMISNAP_RESTORE_STAGING " there first\n", dest, unfinished);
        return RETURN_FAIL;
    }
    if (resume && !unfinished) {
        amilog("There is no unfinished RESTORE in \"%s\"\n", dest);
        return RETURN_WARN;
    }
    if (!is_url(dest) && !unfinished && !dryrun && dest_has(dest, AMISNAP_UNDO_DIR)) {
        amilog_err("AmiSnap: \"%s\" still has what an earlier RESTORE replaced, in the drawer " AMISNAP_UNDO_DIR
                   ". ACTION=UNDO takes that RESTORE back; or delete or move the drawer. Nothing was "
                   "written\n", dest);
        return RETURN_ERROR;
    }
    if (resume && keep_old && !left.keep_old) {
        amilog_err("AmiSnap: that RESTORE was begun without KEEPOLD: it is too late for that\n");
        amisnap_journal_free(&left);
        return RETURN_ERROR;
    }
    if (resume && ((snapid_arg && strcmp(snapid_arg, left.snapid) != 0) || (with_delete && !left.with_delete) ||
                   (subtree && strcmp(subtree, left.subtree ? left.subtree : "") != 0))) {
        amilog_err("AmiSnap: that is not the RESTORE to finish: it was SNAPID=%s%s%s%s%s\n", left.snapid,
                   left.subtree ? " SUBTREE=\"" : "", left.subtree ? left.subtree : "", left.subtree ? "\"" : "",
                   left.with_delete ? " DELETE" : "");
        amisnap_journal_free(&left);
        return RETURN_ERROR;
    }
    if (resume) {
        snapid_arg = left.snapid;
        subtree = left.subtree;
        with_delete = left.with_delete;
    }

    rc = open_backend(repo, &repo_be);
    if (rc != AMISNAP_OK) {
        amilog_err("AmiSnap: cannot open repository \"%s\" (error %d)\n", redact_url_for_log(repo), rc);
        return RETURN_FAIL;
    }
    rc = open_repo_key(&repo_be, &rk);
    if (rc != AMISNAP_OK) {
        amilog_err("AmiSnap: cannot unlock repository \"%s\" (error %d)\n", redact_url_for_log(repo), rc);
        amisnap_backend_close(&repo_be);
        return RETURN_FAIL;
    }

    rc = resolve_snapid(&repo_be, snapid_arg, snapid);
    if (rc != AMISNAP_OK) {
        amilog_err("AmiSnap: no snapshot to restore (error %d)\n", rc);
        amisnap_backend_close(&repo_be);
        return RETURN_FAIL;
    }

    memset(&journal, 0, sizeof(journal));
    memcpy(journal.snapid, snapid, sizeof(journal.snapid));
    journal.with_delete = with_delete;
    if (unfinished && left.keep_old) keep_old = 1; /* or it can't be undone any more */
    journal.keep_old = keep_old;
    journal.subtree = (char *)subtree;
    if (unfinished && !amisnap_journal_same(&journal, &left)) {
        amilog_err("AmiSnap: an earlier RESTORE of %s into \"%s\" was not finished: RESUME finishes it%s\n",
                   left.snapid, dest, left.keep_old ? ", ACTION=UNDO takes it back" : "");
        if ((!force || left.keep_old) && !dryrun) {
            amilog_err("AmiSnap: nothing was written%s\n",
                       left.keep_old ? "" : ". FORCE starts this one instead");
            amisnap_backend_close(&repo_be);
            return RETURN_ERROR;
        }
    } else if (unfinished) {
        resume = 1;
        amilog("Finishing the RESTORE of %s that was cut off\n", snapid);
    }

    memset(&rctx, 0, sizeof(rctx));
    meta->dest_root = dest;

    memset(&opts, 0, sizeof(opts));
    if (subtree) {
        opts.subtree_prefix = (const uint8_t *)subtree;
        opts.subtree_prefix_len = strlen(subtree);
    }
    if (is_url(dest)) {
        amilog("DEST is a URL: only the contents of files are restored, without protection bits, "
               "comments, dates or links\n");
    } else {
        opts.on_entry_restored = amisnap_restore_meta_on_entry;
        opts.unprotect = amisnap_restore_meta_unprotect;
        opts.make_link = restore_make_link;
    }
    opts.user = &rctx;
    opts.should_abort = check_ctrl_c;

    planned = restore_plan(&repo_be, &rk, snapid, repo, dest, subtree, &opts, dryrun, force,
                           with_delete ? &rctx : NULL, resume, keep_old, skip_same);
    if (planned >= RETURN_ERROR || dryrun) {
        amisnap_extras_free(&rctx.extras);
        amisnap_backend_close(&repo_be);
        return planned;
    }

    if (with_delete) opts.before_links = delete_extras;
    if (!is_url(dest)) {
        if ((resume || skip_same) && (rctx.buf = (uint8_t *)malloc(COMPARE_BUF_LEN)) != NULL)
            opts.is_there = restore_is_there;
        rctx.trust = !resume; /* the one that was cut off may have left anything */
        rc = amisnap_journal_encode(&journal, &note);
        if (rc != AMISNAP_OK) {
            amilog_err("AmiSnap: not enough memory\n");
            free(rctx.buf);
            amisnap_extras_free(&rctx.extras);
            amisnap_backend_close(&repo_be);
            return RETURN_FAIL;
        }
        opts.journal = &note;
    }
    if (keep_old) {
        rctx.keep_old = 1;
        meta->keep_links = 1;
        rctx.repo = &repo_be;
        rctx.subkeys = rk.have ? &rk.sk : NULL;
        rctx.snapid = snapid;
        rctx.opts = &opts;
        opts.before_files = write_undo_list;
        opts.set_aside = restore_set_aside;
        rc = amisnap_undo_dest_open(&rctx.undo, dest);
        if (rc == AMISNAP_OK && rctx.undo.fs.look(rctx.undo.fs.user, "", &rctx.root) == 1) {
            rctx.have_root = 1;
            memcpy(rctx.root_comment, rctx.root.comment, rctx.root.comment_len);
            rctx.root.comment = (const uint8_t *)rctx.root_comment;
        }
        if (rc != AMISNAP_OK) {
            amilog_err("AmiSnap: not enough memory\n");
            amisnap_undo_dest_close(&rctx.undo);
            free(rctx.buf);
            amisnap_buf_free(&note);
            amisnap_extras_free(&rctx.extras);
            amisnap_backend_close(&repo_be);
            return RETURN_FAIL;
        }
    }

    /* Not before: it makes DEST. */
    rc = open_backend(dest, &dest_be);
    if (rc != AMISNAP_OK) {
        amilog_err("AmiSnap: cannot open destination \"%s\" (error %d)\n", redact_url_for_log(dest), rc);
        amisnap_extras_free(&rctx.extras);
        free(rctx.buf);
        if (opts.journal) amisnap_buf_free(&note);
        if (keep_old) amisnap_undo_dest_close(&rctx.undo);
        amisnap_backend_close(&repo_be);
        return RETURN_FAIL;
    }

    rc = amisnap_restore_snapshot(&repo_be, &dest_be, rk.have ? &rk.sk : NULL,
                                   rk.objcomp, snapid, &opts, &result);
    amisnap_backend_close(&repo_be);
    amisnap_backend_close(&dest_be);
    amisnap_extras_free(&rctx.extras);
    free(rctx.buf);
    if (opts.journal) amisnap_buf_free(&note);
    if (keep_old) amisnap_undo_dest_close(&rctx.undo);

    if (rc == AMISNAP_ERR_CRITICAL_TAG)
        amilog_err("AmiSnap: snapshot %s uses something this version doesn't have: a newer AmiSnap "
                   "is needed\n", snapid);
    if (rc != AMISNAP_OK) {
        amilog_err("AmiSnap: restore of %s aborted (error %d) -- %lu dirs, %lu files "
                        "written before the failure\n",
                snapid, rc, (unsigned long)result.dirs_created, (unsigned long)result.files_written);
        if (with_delete) amilog_err("AmiSnap: %lu deleted before the failure\n", rctx.deleted);
        if (result.unfinished || unfinished)
            amilog_err("AmiSnap: \"%s\" is now partly restored. RESTORE with RESUME finishes it%s\n", dest,
                       keep_old ? ", ACTION=UNDO takes it back" : "");
        return RETURN_FAIL;
    }

    amilog("Restored %s: %lu dirs, %lu files (%lu bytes), %lu links skipped, %lu entries "
           "outside the subtree filter\n",
           snapid, (unsigned long)result.dirs_created, (unsigned long)result.files_written,
           (unsigned long)result.bytes_written, (unsigned long)result.links_skipped,
           (unsigned long)result.entries_skipped);
    if (result.files_there > 0)
        amilog("Already there: %lu files\n", (unsigned long)result.files_there);
    if (with_delete)
        amilog("Deleted: %lu, not deleted: %lu\n", rctx.deleted, rctx.not_deleted);
    if (keep_old)
        amilog("What was replaced or deleted is in " AMISNAP_UNDO_DIR ": ACTION=UNDO takes this RESTORE back. "
               "If all is well, delete that drawer\n");
    if (result.links_made > 0)
        amilog("Links: %lu made, %lu of them as copies\n", (unsigned long)result.links_made,
               (unsigned long)meta->links_copied);
    amilog("Metadata: protection %lu/%lu, comment %lu/%lu, date %lu/%lu, owner %lu/%lu ok\n",
           (unsigned long)meta->totals.prot_ok,
           (unsigned long)(meta->totals.prot_ok + meta->totals.prot_failed),
           (unsigned long)meta->totals.comment_ok,
           (unsigned long)(meta->totals.comment_ok + meta->totals.comment_failed),
           (unsigned long)meta->totals.date_ok,
           (unsigned long)(meta->totals.date_ok + meta->totals.date_failed),
           (unsigned long)meta->totals.owner_ok,
           (unsigned long)(meta->totals.owner_ok + meta->totals.owner_failed));

    if (planned == RETURN_WARN || rctx.not_deleted > 0 || is_url(dest) || result.links_skipped > 0 || meta->links_copied > 0 || meta->totals.prot_failed > 0 ||
        meta->totals.comment_failed > 0 || meta->totals.date_failed > 0 ||
        meta->totals.owner_failed > 0)
        return RETURN_WARN;
    return RETURN_OK;
}

/* --- undo --------------------------------------------------------------- */

typedef struct {
    amisnap_undo_dest dest;
    int dryrun;
} undo_ctx;

static void undo_say(void *user, amisnap_undo_event what, const char *path)
{
    undo_ctx *ctx = (undo_ctx *)user;
    char why[84];

    switch (what) {
    case AMISNAP_UNDO_REMOVE:
        amilog("Delete: %s\n", path);
        break;
    case AMISNAP_UNDO_BRING:
        amilog("Bring back: %s\n", path);
        break;
    case AMISNAP_UNDO_CHANGED:
        amilog("Changed since the RESTORE: %s -- %s to " AMISNAP_UNDO_DIR "/changed\n", path,
               ctx->dryrun ? "would be moved" : "moved");
        break;
    case AMISNAP_UNDO_NOT_EMPTY:
        amilog("Not deleted: %s (%s)\n", path, fault_text(ctx->dest.ioerr, why, sizeof(why)));
        break;
    case AMISNAP_UNDO_FAILED:
        amilog("Not undone: %s (%s)\n", path, fault_text(ctx->dest.ioerr, why, sizeof(why)));
        break;
    }
}

static LONG cmd_undo(const char *dest, int dryrun)
{
    static undo_ctx ctx;
    amisnap_undo_options opts;
    amisnap_undo_result result;
    amisnap_entry_meta root;
    amisnap_journal journal;
    amisnap_backend be;
    int unfinished, rc, nothing = 0;
    BPTR fh;

    if (!dest || is_url(dest)) {
        amilog_err("AmiSnap: UNDO needs DEST=<path>%s\n", dest ? ", not a URL" : "");
        return RETURN_ERROR;
    }
    unfinished = read_journal(dest, &journal);
    amisnap_journal_free(&journal);
    fh = open_undo_list(dest, &opts);
    if (unfinished == 1 && !journal.keep_old) {
        if (fh) Close(fh);
        amilog_err("AmiSnap: the unfinished RESTORE in \"%s\" was begun without KEEPOLD, so it can't be undone. "
                   "RESTORE with RESUME finishes it\n", dest);
        return RETURN_ERROR;
    }
    if (!fh && unfinished == 0) {
        amilog("There is nothing to undo in \"%s\"\n", dest);
        return RETURN_WARN;
    }
    rc = fh ? amisnap_undo_check(&opts) : AMISNAP_ERR_MALFORMED;
    /* The list is whole before anything else is changed. */
    if (rc == AMISNAP_ERR_MALFORMED && unfinished == 1 && !dest_has(dest, AMISNAP_UNDO_OLD)) {
        nothing = 1;
        rc = AMISNAP_OK;
    }
    if (rc != AMISNAP_OK) {
        if (fh) Close(fh);
        amilog_err("AmiSnap: cannot read what was in \"%s\" before (error %d). Nothing was changed. The old files "
                   "are in " AMISNAP_UNDO_DIR "/old\n", dest, rc);
        return RETURN_FAIL;
    }

    memset(&ctx, 0, sizeof(ctx));
    memset(&result, 0, sizeof(result));
    memset(&root, 0, sizeof(root));
    ctx.dryrun = dryrun;
    opts.unfinished = unfinished != 0;
    opts.dry_run = dryrun;
    opts.say = undo_say;
    rc = amisnap_undo_dest_open(&ctx.dest, dest);
    if (rc == AMISNAP_OK && !nothing) {
        opts.say_user = &ctx;
        rc = amisnap_undo_run(&ctx.dest.fs, &opts, &root, &result);
    }
    if (fh) Close(fh);
    if (rc == AMISNAP_OK && !dryrun && !result.failed) {
        rc = open_backend(dest, &be);
        if (rc == AMISNAP_OK) {
            rc = amisnap_undo_finish(&ctx.dest.fs, &be, nothing ? NULL : &root);
            amisnap_backend_close(&be);
        }
    }
    free((void *)root.comment);
    amisnap_undo_dest_close(&ctx.dest);
    if (rc != AMISNAP_OK) {
        amilog_err("AmiSnap: UNDO in \"%s\" stopped (error %d) -- run it again to finish it\n", dest, rc);
        return RETURN_FAIL;
    }
    if (nothing) {
        amilog("The RESTORE had not changed anything yet\n");
        return RETURN_OK;
    }
    amilog("Undo %s: %lu brought back, %lu deleted%s\n", dest, (unsigned long)result.brought,
           (unsigned long)result.removed, dryrun ? " -- nothing was changed (DRYRUN)" : "");
    if (result.failed)
        amilog_err("AmiSnap: %lu could not be undone (see above): run UNDO again\n", (unsigned long)result.failed);
    if (result.left && !result.failed)
        amilog("Some old files are still in " AMISNAP_UNDO_DIR "/old: they were not on the list\n");
    return result.failed || result.changed || result.not_empty || result.left ? RETURN_WARN : RETURN_OK;
}

/* --- init ------------------------------------------------------------- */

/* INIT REPO=<path> [PASSPHRASE] [COMPRESS=LZ4|DEFLATE]: creates
 * amisnap.repo. PASSPHRASE makes the repository encrypted (a fresh,
 * randomly-generated repository key wrapped under the passphrase --
 * docs/format.md "Encryption (CIPHER 1)"); COMPRESS makes it framed
 * (OBJCOMP 1, with the chosen algorithm recorded as COMP_PREF, the
 * per-snapshot default). Both options compose. A plain, uncompressed
 * repository still needs no header at all -- repo.c's writer creates
 * snapshots/objects the first time it's used -- so INIT with neither
 * option is refused as useless. Refuses to run against a
 * repository that already has an amisnap.repo, encrypted or not --
 * this is a one-time setup step, not an idempotent one (re-running it
 * would either silently keep the old key under a new passphrase's
 * wrapping, which is fine, or generate a brand new key that makes
 * every already-written object/manifest permanently unreadable, which
 * is not -- refusing outright avoids the caller ever needing to know
 * which case they're in). */
#define AMISNAP_INIT_PBKDF2_CALIBRATION_ITERS 20000u
#define AMISNAP_INIT_PBKDF2_TARGET_MS 1500u
#define AMISNAP_INIT_PBKDF2_FALLBACK_ITERS 200000u
#define AMISNAP_INIT_SALT_LEN 16u

/* Prompts for (and confirms) a fresh passphrase into `pass_out`
 * (>= 256 bytes), scrubbing every intermediate buffer. Shared by
 * cmd_init() and cmd_rekey() -- both need exactly this same "type it
 * twice, refuse a mismatch or an empty line" step. Returns AMISNAP_OK,
 * AMISNAP_ERR_IO (no interactive console), or AMISNAP_ERR_MALFORMED
 * (mismatch/empty) -- the caller logs a specific message either way,
 * this just reports which case. */
static int prompt_new_passphrase(char pass_out[256])
{
    char pass1[256], pass2[256];

    if (amisnap_read_passphrase("New passphrase: ", pass1, sizeof(pass1)) != 0 ||
        pass1[0] == '\0') {
        memset(pass1, 0, sizeof(pass1));
        return AMISNAP_ERR_IO;
    }
    if (amisnap_read_passphrase("Confirm passphrase: ", pass2, sizeof(pass2)) != 0 ||
        strcmp(pass1, pass2) != 0) {
        memset(pass1, 0, sizeof(pass1));
        memset(pass2, 0, sizeof(pass2));
        return AMISNAP_ERR_MALFORMED;
    }
    memset(pass2, 0, sizeof(pass2));
    memcpy(pass_out, pass1, 256);
    memset(pass1, 0, sizeof(pass1));
    return AMISNAP_OK;
}

/* Generates a fresh salt+wrap-nonce, calibrates PBKDF2 iterations
 * against this machine's real speed (a short timed run scaled to land
 * near a TARGET_MS wall-clock cost -- implementation-plan.md Phase 4
 * item 3, same pattern AmiAuth's own vault KDF calibration uses;
 * amisnap_millis() returning 0, no timer available, falls back to a
 * fixed conservative count rather than under-costing the KDF), and
 * wraps `repo_key` under the result. Shared by cmd_init() (a brand new
 * repo_key) and cmd_rekey() (the same repo_key, unwrapped under the
 * OLD passphrase, rewrapped under a new one). `*iters_out` is
 * reported back so the caller can log it. */
static int calibrate_and_wrap(const char *passphrase,
                               const uint8_t repo_key[AMISNAP_REPO_KEY_SIZE],
                               uint8_t salt_out[AMISNAP_INIT_SALT_LEN], uint32_t *iters_out,
                               uint8_t wrapped_out[AMISNAP_WRAPPED_KEY_SIZE])
{
    uint8_t wrap_nonce[AMISNAP_REPO_NONCE_SIZE];
    uint8_t k_wrap[32];
    uint32_t t0, elapsed;

    if (amisnap_random(salt_out, AMISNAP_INIT_SALT_LEN) != 0 ||
        amisnap_random(wrap_nonce, sizeof(wrap_nonce)) != 0)
        return AMISNAP_ERR_IO;

    t0 = amisnap_millis();
    {
        uint8_t scratch[32];
        amisnap_pbkdf2_hmac_sha256((const uint8_t *)passphrase, strlen(passphrase),
                                    salt_out, AMISNAP_INIT_SALT_LEN,
                                    AMISNAP_INIT_PBKDF2_CALIBRATION_ITERS, scratch, sizeof(scratch));
        memset(scratch, 0, sizeof(scratch));
    }
    elapsed = amisnap_millis() - t0; /* unsigned: safe even across an EClock wrap mid-calibration */

    if (t0 == 0 || elapsed == 0) {
        *iters_out = AMISNAP_INIT_PBKDF2_FALLBACK_ITERS;
    } else {
        uint64_t scaled = (uint64_t)AMISNAP_INIT_PBKDF2_CALIBRATION_ITERS
                         * (uint64_t)AMISNAP_INIT_PBKDF2_TARGET_MS / (uint64_t)elapsed;
        if (scaled < 1) scaled = 1;
        if (scaled > 0xFFFFFFFFu) scaled = 0xFFFFFFFFu;
        *iters_out = (uint32_t)scaled;
    }

    amisnap_pbkdf2_hmac_sha256((const uint8_t *)passphrase, strlen(passphrase),
                                salt_out, AMISNAP_INIT_SALT_LEN, *iters_out, k_wrap, sizeof(k_wrap));
    amisnap_repo_wrap_key(k_wrap, wrap_nonce, repo_key, wrapped_out);
    memset(k_wrap, 0, sizeof(k_wrap));
    return AMISNAP_OK;
}

/* --- COMPARE ---------------------------------------------------------- */

static LONG cmd_compare(const char *repo, const char *source, const char *snapid_arg,
                         const char *against, const char *subtree, int full)
{
    amisnap_backend be;
    repo_key_ctx rk;
    compare_ctx *ctx;
    amisnap_compare *c;
    amisnap_scan_caps caps;
    amisnap_scan_result scan_result;
    amisnap_scan_visitor visitor;
    char snapid[17] = "~", other[17];
    int was_open = 0, is_open = 0, rc;
    LONG result = RETURN_FAIL;

    if (!repo || (source && against) || (against && !against[0]) || (source && is_url(source))) {
        amilog_err(!repo     ? "AmiSnap: COMPARE needs REPO=<path>\n"
                   : against ? "AmiSnap: AGAINST takes a snapshot id, and no SOURCE with it\n"
                             : "AmiSnap: SOURCE can't be a URL\n");
        return RETURN_ERROR;
    }

    rc = open_backend(repo, &be);
    if (rc != AMISNAP_OK) {
        amilog_err("AmiSnap: cannot open repository \"%s\" (error %d)\n", redact_url_for_log(repo), rc);
        return RETURN_FAIL;
    }
    rc = open_repo_key(&be, &rk);
    if (rc != AMISNAP_OK) {
        amilog_err("AmiSnap: cannot unlock repository \"%s\" (error %d)\n", redact_url_for_log(repo), rc);
        amisnap_backend_close(&be);
        return RETURN_FAIL;
    }
    ctx = (compare_ctx *)calloc(1, sizeof(*ctx));
    if (ctx) ctx->buf = (uint8_t *)malloc(COMPARE_BUF_LEN);
    if (!ctx || !ctx->buf) {
        amilog_err("AmiSnap: not enough memory\n");
        goto done;
    }
    c = &ctx->cmp;

    /* With SOURCE and no SNAPID, the newest snapshot of that source. */
    if (source && !snapid_arg) {
        if (!open_base(&be, &rk, source, &ctx->was, snapid)) {
            amilog_err("AmiSnap: there is no snapshot of \"%s\" -- give SNAPID\n", source);
            goto done;
        }
        amisnap_base_close(&ctx->was);
    } else {
        rc = resolve_snapid(&be, snapid_arg, snapid);
        if (rc != AMISNAP_OK) {
            amilog_err("AmiSnap: no snapshot to compare (error %d)\n", rc);
            goto done;
        }
    }
    if (compare_open(&be, &rk, snapid, &ctx->was, &ctx->was_rules, &ctx->opts.was_rules) != AMISNAP_OK)
        goto done;
    was_open = 1;
    {
        const amisnap_volume_meta *v = &ctx->was.rec.u.volume;
        size_t len = source ? strlen(source) : v->vol_root_len;

        ctx->source = (char *)calloc(1, len + 1);
        if (!ctx->source) {
            amilog_err("AmiSnap: not enough memory\n");
            goto done;
        }
        memcpy(ctx->source, source ? (const uint8_t *)source : v->vol_root, len);
    }
    if (against) {
        resolve_snapid(&be, against, other); /* cuts it to length */
        against = other;
        if (compare_open(&be, &rk, against, &ctx->is, &ctx->is_rules, &ctx->opts.is_rules) != AMISNAP_OK)
            goto done;
        is_open = 1;
        if (!amisnap_same_source((const uint8_t *)ctx->source, strlen(ctx->source),
                                 ctx->is.rec.u.volume.vol_root, ctx->is.rec.u.volume.vol_root_len))
            amilog("Note: snapshot %s is of \"%s\", %s of \"%.*s\"\n", snapid, ctx->source, against,
                   (int)ctx->is.rec.u.volume.vol_root_len, (const char *)ctx->is.rec.u.volume.vol_root);
    }

    ctx->opts.report = compare_report;
    ctx->opts.same_content = against ? NULL : compare_same_content;
    ctx->opts.user = ctx;
    ctx->opts.full = full;
    ctx->opts.subtree = (const uint8_t *)(subtree ? subtree : "");
    ctx->opts.subtree_len = subtree ? strlen(subtree) : 0;
    if (ctx->opts.subtree_len > 0 && subtree[ctx->opts.subtree_len - 1] == '/') ctx->opts.subtree_len--;
    amisnap_compare_init(c, &ctx->was, &ctx->opts);

    if (against) amilog("Comparing snapshot %s with snapshot %s\n", snapid, against);
    else amilog("Comparing snapshot %s with what is now in \"%s\"\n", snapid, ctx->source);
    if (against) {
        const amisnap_entry_meta *e;

        while (rc == AMISNAP_OK && (e = amisnap_base_next_before(&ctx->is, NULL, 0)) != NULL)
            rc = compare_on_entry(ctx, e);
        if (rc == AMISNAP_OK) rc = amisnap_base_finish(&ctx->is);
    } else {
        visitor.user = ctx;
        visitor.on_entry = compare_on_entry;
        visitor.on_dir_failed = compare_on_unread;
        visitor.on_link_skipped = compare_on_unread;
        visitor.wants = compare_wants;
        rc = amisnap_scan_volume(ctx->source, &visitor, ctx->opts.was_rules, &caps, &scan_result);
    }
    if (rc == AMISNAP_OK) rc = amisnap_compare_finish(c);
    if (rc != AMISNAP_OK) {
        if (rc == AMISNAP_ERR_ABORTED) amilog_err("AmiSnap: stopped\n");
        else amilog_err("AmiSnap: could not compare everything (error %d) -- don't rely on the list above\n", rc);
        goto done;
    }
    if (c->seen == 0) {
        amilog_err("AmiSnap: there is no \"%s\", then or now\n", subtree ? subtree : "");
        result = RETURN_ERROR;
        goto done;
    }

    amilog("Compare %s: %lu added, %lu removed, %lu changed, %lu with other metadata, %lu the same\n",
           snapid, c->added, c->removed, c->changed, c->metadata, c->same);
    if (c->only_dates) amilog("Drawers and links with only another date: %lu\n", c->only_dates);
    if (c->left_out) amilog("Not compared, as one snapshot's exclude rules leave them out: %lu\n", c->left_out);
    if (c->unread) amilog("Could not be read: %lu\n", c->unread);
    result = c->added || c->removed || c->changed || c->metadata || c->unread ? RETURN_WARN : RETURN_OK;

done:
    if (ctx) {
        if (was_open) amisnap_base_close(&ctx->was);
        if (is_open) amisnap_base_close(&ctx->is);
        amisnap_exclude_free(&ctx->was_rules);
        amisnap_exclude_free(&ctx->is_rules);
        free(ctx->source);
        free(ctx->buf);
        free(ctx);
    }
    amisnap_backend_close(&be);
    return result;
}

static LONG cmd_init(const char *repo, int want_passphrase, const char *compress_arg)
{
    amisnap_backend be;
    amisnap_repo_header hdr;
    amisnap_buf hdr_bytes;
    int comp_alg = -1;
    int rc;

    if (!repo) {
        amilog_err("AmiSnap: INIT needs REPO=<path>\n");
        return RETURN_ERROR;
    }
    if (compress_arg) {
        comp_alg = parse_compress_arg(compress_arg, 0);
        if (comp_alg < 0) {
            amilog_err("AmiSnap: COMPRESS=\"%s\" -- expected LZ4 or DEFLATE\n", compress_arg);
            return RETURN_ERROR;
        }
    }
    if (!want_passphrase && comp_alg < 0) {
        amilog_err("AmiSnap: INIT only does something useful with PASSPHRASE and/or "
                   "COMPRESS -- a plain, uncompressed repository needs no init step at "
                   "all, just SNAPSHOT straight to REPO=\"%s\"\n", redact_url_for_log(repo));
        return RETURN_ERROR;
    }

    rc = open_backend(repo, &be);
    if (rc != AMISNAP_OK) {
        amilog_err("AmiSnap: cannot open repository \"%s\" (error %d)\n", redact_url_for_log(repo), rc);
        return RETURN_FAIL;
    }

    rc = amisnap_backend_exists(&be, AMISNAP_REPO_HEADER_KEY);
    if (rc != 0) {
        if (rc > 0)
            amilog_err("AmiSnap: \"%s\" is already initialized (amisnap.repo exists)\n", redact_url_for_log(repo));
        else
            amilog_err("AmiSnap: cannot check for an existing amisnap.repo (error %d)\n", rc);
        amisnap_backend_close(&be);
        return RETURN_FAIL;
    }

    {
        char passphrase[256];
        uint8_t repo_key[AMISNAP_REPO_KEY_SIZE];
        uint8_t salt[AMISNAP_INIT_SALT_LEN];
        uint8_t wrapped[AMISNAP_WRAPPED_KEY_SIZE];
        uint32_t iters = 0;

        memset(&hdr, 0, sizeof(hdr));
        if (amisnap_random(hdr.repo_id, AMISNAP_REPO_ID_SIZE) != 0) {
            amilog_err("AmiSnap: could not gather entropy for REPO_ID\n");
            amisnap_backend_close(&be);
            return RETURN_FAIL;
        }
        hdr.has_chunk_size = 1;
        hdr.chunk_size = AMISNAP_DEFAULT_CHUNK_SIZE;
        hdr.has_format_app = 1;
        hdr.format_app = (const uint8_t *)"AmiSnap";
        hdr.format_app_len = 7;
        if (comp_alg >= 0) {
            hdr.objcomp = AMISNAP_OBJCOMP_FRAMED;
            hdr.has_comp_pref = 1;
            hdr.comp_pref = (uint8_t)comp_alg;
        }

        if (want_passphrase) {
            rc = prompt_new_passphrase(passphrase);
            if (rc != AMISNAP_OK) {
                amilog_err(rc == AMISNAP_ERR_IO
                           ? "AmiSnap: no passphrase entered (need an interactive console)\n"
                           : "AmiSnap: passphrases did not match\n");
                amisnap_backend_close(&be);
                return RETURN_ERROR;
            }

            if (amisnap_random(repo_key, sizeof(repo_key)) != 0) {
                amilog_err("AmiSnap: could not gather entropy for the repository key\n");
                memset(passphrase, 0, sizeof(passphrase));
                amisnap_backend_close(&be);
                return RETURN_FAIL;
            }

            rc = calibrate_and_wrap(passphrase, repo_key, salt, &iters, wrapped);
            memset(passphrase, 0, sizeof(passphrase));
            memset(repo_key, 0, sizeof(repo_key));
            if (rc != AMISNAP_OK) {
                amilog_err("AmiSnap: could not gather entropy for the repository salt/nonce\n");
                amisnap_backend_close(&be);
                return RETURN_FAIL;
            }

            hdr.cipher = 1;
            hdr.kdf_id = AMISNAP_KDF_PBKDF2_HMAC_SHA256;
            hdr.kdf_iters = iters;
            hdr.salt = salt;
            hdr.salt_len = sizeof(salt);
            hdr.wrapped_key = wrapped;
        }

        rc = amisnap_repo_header_encode(&hdr, &hdr_bytes);
        if (want_passphrase) memset(wrapped, 0, sizeof(wrapped));
        if (rc != AMISNAP_OK) {
            amilog_err("AmiSnap: could not encode the repository header (error %d)\n", rc);
            amisnap_backend_close(&be);
            return RETURN_FAIL;
        }

        rc = amisnap_backend_put(&be, AMISNAP_REPO_HEADER_KEY, hdr_bytes.data, hdr_bytes.len);
        amisnap_buf_free(&hdr_bytes);
        amisnap_backend_close(&be);
        if (rc != AMISNAP_OK) {
            amilog_err("AmiSnap: could not write amisnap.repo (error %d)\n", rc);
            return RETURN_FAIL;
        }

        if (want_passphrase)
            amilog("AmiSnap: initialized %s repository \"%s\" (%lu PBKDF2 iterations)\n",
                   comp_alg >= 0 ? "encrypted, compressed" : "encrypted",
                   redact_url_for_log(repo), (unsigned long)iters);
        else
            amilog("AmiSnap: initialized compressed repository \"%s\" (%s)\n",
                   redact_url_for_log(repo), comp_alg == AMISNAP_COMP_ZLIB ? "DEFLATE" : "LZ4");
        return RETURN_OK;
    }
}

/* --- rekey -------------------------------------------------------------- */

/* REKEY REPO=<path>: changes the passphrase wrapping an already-
 * encrypted repository's key, WITHOUT changing the repository key
 * itself -- every already-written object/manifest stays exactly as it
 * is (docs/format.md "Encryption": "the 32-byte repository key ...
 * never changes -- so losing/changing the passphrase re-wraps one
 * header field, not the repository"). Requires the CURRENT passphrase
 * to unwrap the existing key before re-wrapping it, same fail-closed
 * contract as every other command's open_repo_key(). Refuses against
 * a plain (CIPHER 0) repository -- there is no key to re-key -- and
 * against one with no amisnap.repo at all (needs INIT PASSPHRASE
 * first). REPO_ID/CHUNK_SIZE/FORMAT_APP are carried over unchanged
 * from the existing header; only KDF (salt, recalibrated iterations)
 * and WRAPPED_KEY actually change. */
static LONG cmd_rekey(const char *repo)
{
    amisnap_backend be;
    amisnap_buf raw;
    amisnap_repo_header old_hdr;
    uint8_t old_repo_id[AMISNAP_REPO_ID_SIZE];
    int old_has_chunk_size;
    uint32_t old_chunk_size;
    uint8_t old_salt[64];
    size_t old_salt_len;
    uint8_t old_wrapped[AMISNAP_WRAPPED_KEY_SIZE];
    uint32_t old_iters;
    int rc;

    if (!repo) {
        amilog_err("AmiSnap: REKEY needs REPO=<path>\n");
        return RETURN_ERROR;
    }

    rc = open_backend(repo, &be);
    if (rc != AMISNAP_OK) {
        amilog_err("AmiSnap: cannot open repository \"%s\" (error %d)\n", redact_url_for_log(repo), rc);
        return RETURN_FAIL;
    }

    rc = amisnap_backend_get(&be, AMISNAP_REPO_HEADER_KEY, &raw);
    if (rc == AMISNAP_ERR_NOT_FOUND) {
        amilog_err("AmiSnap: \"%s\" has no amisnap.repo -- REKEY needs an already-"
                   "encrypted repository (INIT PASSPHRASE first)\n", redact_url_for_log(repo));
        amisnap_backend_close(&be);
        return RETURN_FAIL;
    }
    if (rc != AMISNAP_OK) {
        amilog_err("AmiSnap: cannot read amisnap.repo (error %d)\n", rc);
        amisnap_backend_close(&be);
        return RETURN_FAIL;
    }
    rc = amisnap_repo_header_decode(raw.data, raw.len, &old_hdr);
    if (rc != AMISNAP_OK) {
        amilog_err("AmiSnap: amisnap.repo is corrupt (error %d)\n", rc);
        amisnap_buf_free(&raw);
        amisnap_backend_close(&be);
        return RETURN_FAIL;
    }
    if (old_hdr.cipher == 0) {
        amilog_err("AmiSnap: \"%s\" is a plain repository -- there is no key to REKEY\n", redact_url_for_log(repo));
        amisnap_buf_free(&raw);
        amisnap_backend_close(&be);
        return RETURN_FAIL;
    }
    if (old_hdr.salt_len > sizeof(old_salt)) {
        amilog_err("AmiSnap: amisnap.repo's salt is implausibly long -- refusing\n");
        amisnap_buf_free(&raw);
        amisnap_backend_close(&be);
        return RETURN_FAIL;
    }

    /* Copy everything this call still needs out of `old_hdr` (which
     * borrows into `raw`) before freeing `raw` -- same lifetime rule
     * repo_header.h documents. */
    memcpy(old_repo_id, old_hdr.repo_id, AMISNAP_REPO_ID_SIZE);
    old_has_chunk_size = old_hdr.has_chunk_size;
    old_chunk_size = old_hdr.chunk_size;
    memcpy(old_salt, old_hdr.salt, old_hdr.salt_len);
    old_salt_len = old_hdr.salt_len;
    memcpy(old_wrapped, old_hdr.wrapped_key, AMISNAP_WRAPPED_KEY_SIZE);
    old_iters = old_hdr.kdf_iters;
    amisnap_buf_free(&raw);

    {
        char old_pass[256], new_pass[256];
        uint8_t k_wrap[32];
        uint8_t repo_key[AMISNAP_REPO_KEY_SIZE];
        uint8_t new_salt[AMISNAP_INIT_SALT_LEN];
        uint8_t new_wrapped[AMISNAP_WRAPPED_KEY_SIZE];
        uint32_t new_iters;
        amisnap_repo_header new_hdr;
        amisnap_buf hdr_bytes;

        if (amisnap_read_passphrase("Current passphrase: ", old_pass, sizeof(old_pass)) != 0) {
            amilog_err("AmiSnap: no passphrase entered (need an interactive console)\n");
            amisnap_backend_close(&be);
            return RETURN_ERROR;
        }
        amisnap_pbkdf2_hmac_sha256((const uint8_t *)old_pass, strlen(old_pass),
                                    old_salt, old_salt_len, old_iters, k_wrap, sizeof(k_wrap));
        memset(old_pass, 0, sizeof(old_pass));

        rc = amisnap_repo_unwrap_key(k_wrap, old_wrapped, repo_key);
        memset(k_wrap, 0, sizeof(k_wrap));
        if (rc != AMISNAP_OK) {
            amilog_err("AmiSnap: wrong passphrase (or a corrupt amisnap.repo)\n");
            memset(repo_key, 0, sizeof(repo_key));
            amisnap_backend_close(&be);
            return RETURN_FAIL;
        }

        rc = prompt_new_passphrase(new_pass);
        if (rc != AMISNAP_OK) {
            amilog_err(rc == AMISNAP_ERR_IO
                       ? "AmiSnap: no passphrase entered (need an interactive console)\n"
                       : "AmiSnap: passphrases did not match\n");
            memset(repo_key, 0, sizeof(repo_key));
            amisnap_backend_close(&be);
            return RETURN_ERROR;
        }

        rc = calibrate_and_wrap(new_pass, repo_key, new_salt, &new_iters, new_wrapped);
        memset(new_pass, 0, sizeof(new_pass));
        memset(repo_key, 0, sizeof(repo_key));
        if (rc != AMISNAP_OK) {
            amilog_err("AmiSnap: could not gather entropy for the new salt/nonce\n");
            amisnap_backend_close(&be);
            return RETURN_FAIL;
        }

        memset(&new_hdr, 0, sizeof(new_hdr));
        memcpy(new_hdr.repo_id, old_repo_id, AMISNAP_REPO_ID_SIZE);
        new_hdr.cipher = 1;
        new_hdr.has_chunk_size = old_has_chunk_size;
        new_hdr.chunk_size = old_chunk_size;
        new_hdr.kdf_id = AMISNAP_KDF_PBKDF2_HMAC_SHA256;
        new_hdr.kdf_iters = new_iters;
        new_hdr.salt = new_salt;
        new_hdr.salt_len = sizeof(new_salt);
        new_hdr.wrapped_key = new_wrapped;
        new_hdr.has_format_app = 1;
        new_hdr.format_app = (const uint8_t *)"AmiSnap";
        new_hdr.format_app_len = 7;

        rc = amisnap_repo_header_encode(&new_hdr, &hdr_bytes);
        memset(new_wrapped, 0, sizeof(new_wrapped));
        if (rc != AMISNAP_OK) {
            amilog_err("AmiSnap: could not encode the repository header (error %d)\n", rc);
            amisnap_backend_close(&be);
            return RETURN_FAIL;
        }

        rc = amisnap_backend_put(&be, AMISNAP_REPO_HEADER_KEY, hdr_bytes.data, hdr_bytes.len);
        amisnap_buf_free(&hdr_bytes);
        amisnap_backend_close(&be);
        if (rc != AMISNAP_OK) {
            amilog_err("AmiSnap: could not write amisnap.repo (error %d)\n", rc);
            return RETURN_FAIL;
        }

        amilog("AmiSnap: re-keyed \"%s\" (%lu PBKDF2 iterations) -- the repository key "
               "itself is unchanged, every existing snapshot stays readable\n",
               redact_url_for_log(repo), (unsigned long)new_iters);
        return RETURN_OK;
    }
}

/* --- benchmark ------------------------------------------------------------
 *
 * The right compression choice (docs/implementation-plan.md's own
 * "Compression: LZ4 + deflate built in" decision) depends on the ratio
 * of this specific machine's CPU speed to this specific destination's
 * real throughput -- both vary enormously across the real Amiga
 * install base (bare 68020 to accelerated 060; a mounted volume on the
 * same box to WebDAV over home broadband), so a documented rule of
 * thumb can't substitute for a real measurement. BENCHMARK measures
 * both against a sample (real file content from SOURCE= if given,
 * otherwise a synthetic 50/50 compressible/incompressible mix -- real
 * Amiga volumes are a blend of text/structured data and already-packed
 * archives, and only sampling one extreme would mislead) and reports
 * which choice minimizes total time.
 *
 * Deliberately out of scope: benchmarking multiple TLS CIPHERS= choices
 * in one run by reopening AmiSSL in a loop. implementation-plan.md's
 * TLS section documents a real, hard-won investigation into AmiSSL
 * handshake fragility on this platform (tests/copperline/tlsbench.c,
 * a dev-only diagnostic never linked into AmiSnap, exists precisely
 * because of it) -- looping tls.c's open/close sequence inside a
 * shipped command risks reintroducing exactly that fragility for a
 * real user. Comparing ciphers is still possible and already works
 * with zero extra code: re-run BENCHMARK once per CIPHERS= candidate
 * (a cross-action keyword, read once at startup) and compare the
 * "Destination write" line -- that line already reflects the full
 * real pipeline (TLS handshake + bulk cipher) for whatever CIPHERS=
 * this invocation used, for both plain and encrypted repositories
 * alike (ChaCha20 itself is cheap; TLS is the actual CPU-budget lever
 * here, per tls.h's own doc comment on CIPHERS=). */

#define AMISNAP_BENCHMARK_KEY "tmp/benchmark"  /* under tmp/: prune's sweep
                                                 * cleans it up even if this
                                                 * command's own removal
                                                 * below fails (prune.c:
                                                 * "nothing legitimately
                                                 * persists [in tmp/]
                                                 * between normally-
                                                 * completed runs") */
#define AMISNAP_BENCHMARK_DEFAULT_SIZE (512u * 1024u)

typedef struct {
    const char *source_root;
    amisnap_buf *out;
    size_t budget;
} benchmark_sample_ctx;

/* Scan visitor: reads real file content from SOURCE= into ctx->out up
 * to ctx->budget bytes, skipping unreadable files (best-effort
 * sampling, not a hard requirement -- a few unreadable files shouldn't
 * abort the whole benchmark). Returns 1 (abort the scan) once the
 * budget is filled or on OOM, 0 to keep scanning otherwise -- both
 * non-negative, so cmd_benchmark's own `rc < 0` check unambiguously
 * means a real scan error (amisnap_scan_volume's contract: "Returns
 * ... a visitor abort value ..." propagated verbatim). */
static int benchmark_sample_on_entry(void *user, const amisnap_entry_meta *entry)
{
    benchmark_sample_ctx *ctx = (benchmark_sample_ctx *)user;
    char path[AMISNAP_SCAN_PATH_BUF_LEN + 256];
    BPTR fh;
    uint8_t buf[4096];
    size_t remaining;

    if (entry->type != AMISNAP_ETYPE_FILE)
        return 0;
    if (ctx->out->len >= ctx->budget)
        return 1;
    if (amisnap_join_amiga_path(ctx->source_root, entry->path, entry->path_len,
                                 path, sizeof(path)) != AMISNAP_OK)
        return 0;

    fh = Open((STRPTR)path, MODE_OLDFILE);
    if (!fh) return 0;

    remaining = ctx->budget - ctx->out->len;
    while (remaining > 0) {
        LONG want = (LONG)(remaining < sizeof(buf) ? remaining : sizeof(buf));
        LONG n = Read(fh, buf, want);
        if (n <= 0) break;
        if (amisnap_buf_bytes(ctx->out, buf, (size_t)n) != AMISNAP_OK) {
            Close(fh);
            return 1;
        }
        remaining -= (size_t)n;
    }
    Close(fh);
    return ctx->out->len >= ctx->budget ? 1 : 0;
}

/* No SOURCE= given (or SOURCE= had nothing readable): a deterministic
 * 512-byte-block mix, alternating a repeating text-like pattern
 * (compressible, like structured data/text) with xorshift32 noise
 * (incompressible, like an LhA archive or a tracker module) -- a
 * synthetic stand-in for the realistic blend a real Amiga volume
 * holds, so LZ4/DEFLATE aren't benchmarked against one misleading
 * extreme. Best-effort: an OOM partway through just yields a shorter
 * (still usable, still representative) sample. */
static void benchmark_fill_synthetic(amisnap_buf *out, size_t want)
{
    uint32_t x = 0xA1B2C3D4u;
    uint8_t block[512];
    size_t i;

    for (i = 0; i < want; i += sizeof(block)) {
        size_t n = (want - i < sizeof(block)) ? (want - i) : sizeof(block);
        size_t j;

        if ((i / sizeof(block)) % 2 == 0) {
            for (j = 0; j < n; j++) block[j] = (uint8_t)('A' + (j % 26));
        } else {
            for (j = 0; j < n; j++) {
                x ^= x << 13; x ^= x >> 17; x ^= x << 5;
                block[j] = (uint8_t)x;
            }
        }
        if (amisnap_buf_bytes(out, block, n) != AMISNAP_OK) return;
    }
}

/* KB/s from a byte count and an elapsed-ms reading, all-integer (no
 * float use anywhere else in this codebase -- applyuaem.c's own
 * comment states the same rule for the same reason: soft-float m68k
 * has no reason to pay for it). ms == 0 means "too fast for this
 * timer's granularity to resolve" (amisnap_millis()'s own contract),
 * not division by zero -- reported as "instant" rather than a bogus
 * infinite rate. */
static void print_kbps_line(const char *label, size_t len, uint64_t ms)
{
    if (ms == 0)
        amilog("  %-18s instant (increase SIZE= for a precise measurement)\n", label);
    else
        amilog("  %-18s %lu KB/s\n", label,
               (unsigned long)(((uint64_t)len * 1000u / ms) / 1024u));
}

/* Estimated total time to compress+write `sample_len` source bytes at
 * this run's measured rates: `compress_ms` once for the whole sample,
 * plus `compressed_len` bytes at the measured raw destination-write
 * rate (`put_ms` per `sample_len` raw bytes, scaled -- a multiply, not
 * a divide, so put_ms == 0, i.e. destination write too fast to
 * resolve, correctly yields 0 added time rather than a division
 * fault). A pipeline model: assumes compression and the write don't
 * overlap, so it's a conservative (not optimistic) estimate. */
static uint64_t benchmark_effective_ms(uint32_t compress_ms, size_t compressed_len,
                                        size_t sample_len, uint32_t put_ms)
{
    uint64_t write_ms = sample_len ? ((uint64_t)compressed_len * put_ms) / sample_len : 0;
    return (uint64_t)compress_ms + write_ms;
}

static LONG cmd_benchmark(const char *repo, const char *source, const LONG *size_arg)
{
    amisnap_backend be;
    amisnap_buf sample, lz4_out, zlib_out;
    size_t want;
    uint32_t t0, t1, put_ms, get_ms = 0, lz4_ms, zlib_ms;
    int have_get = 0;
    int rc;

    if (!repo) {
        amilog_err("AmiSnap: BENCHMARK needs REPO=<path>\n");
        return RETURN_ERROR;
    }
    if (amisnap_millis() == 0) {
        amilog_err("AmiSnap: no hardware timer available on this system -- BENCHMARK "
                   "needs one to measure anything meaningful\n");
        return RETURN_WARN;
    }

    want = (size_arg && *size_arg > 0) ? (size_t)*size_arg : AMISNAP_BENCHMARK_DEFAULT_SIZE;

    amisnap_buf_init(&sample);
    if (source) {
        benchmark_sample_ctx ctx;
        amisnap_scan_visitor visitor;
        amisnap_scan_caps caps;
        amisnap_scan_result result;

        ctx.source_root = source;
        ctx.out = &sample;
        ctx.budget = want;
        memset(&visitor, 0, sizeof(visitor));
        visitor.user = &ctx;
        visitor.on_entry = benchmark_sample_on_entry;
        visitor.on_dir_failed = NULL;
        visitor.on_link_skipped = NULL;
        visitor.wants = NULL;
        memset(&caps, 0, sizeof(caps));
        rc = amisnap_scan_volume(source, &visitor, NULL, &caps, &result);
        if (rc < 0) {
            amilog_err("AmiSnap: cannot sample SOURCE=\"%s\" (error %d)\n", source, rc);
            amisnap_buf_free(&sample);
            return RETURN_FAIL;
        }
    }
    if (sample.len == 0) {
        if (source)
            amilog("AmiSnap: no readable file content found under SOURCE=\"%s\" -- "
                   "using synthetic sample data instead\n", source);
        benchmark_fill_synthetic(&sample, want);
    }
    if (sample.len == 0) {
        amilog_err("AmiSnap: could not build a sample to benchmark with\n");
        return RETURN_FAIL;
    }

    rc = open_backend(repo, &be);
    if (rc != AMISNAP_OK) {
        amilog_err("AmiSnap: cannot open repository \"%s\" (error %d)\n", redact_url_for_log(repo), rc);
        amisnap_buf_free(&sample);
        return RETURN_FAIL;
    }

    t0 = amisnap_millis();
    rc = amisnap_backend_put(&be, AMISNAP_BENCHMARK_KEY, sample.data, sample.len);
    t1 = amisnap_millis();
    if (rc != AMISNAP_OK) {
        amilog_err("AmiSnap: cannot write benchmark data to \"%s\" (error %d)\n", redact_url_for_log(repo), rc);
        amisnap_backend_close(&be);
        amisnap_buf_free(&sample);
        return RETURN_FAIL;
    }
    put_ms = t1 - t0;

    {
        amisnap_buf back;
        t0 = amisnap_millis();
        rc = amisnap_backend_get(&be, AMISNAP_BENCHMARK_KEY, &back);
        t1 = amisnap_millis();
        if (rc == AMISNAP_OK) {
            amisnap_buf_free(&back);
            get_ms = t1 - t0;
            have_get = 1;
        }
    }

    rc = amisnap_backend_remove(&be, AMISNAP_BENCHMARK_KEY);
    if (rc != AMISNAP_OK)
        amilog_err("AmiSnap: warning: could not remove temporary benchmark data "
                   "\"" AMISNAP_BENCHMARK_KEY "\" from \"%s\" (error %d) -- a later "
                   "PRUNE will sweep it, or delete it by hand\n", redact_url_for_log(repo), rc);
    amisnap_backend_close(&be);

    t0 = amisnap_millis();
    rc = amisnap_frame_encode(AMISNAP_COMP_LZ4, sample.data, sample.len, &lz4_out);
    t1 = amisnap_millis();
    if (rc != AMISNAP_OK) {
        amilog_err("AmiSnap: LZ4 benchmark compression failed (error %d)\n", rc);
        amisnap_buf_free(&sample);
        return RETURN_FAIL;
    }
    lz4_ms = t1 - t0;

    t0 = amisnap_millis();
    rc = amisnap_frame_encode(AMISNAP_COMP_ZLIB, sample.data, sample.len, &zlib_out);
    t1 = amisnap_millis();
    if (rc != AMISNAP_OK) {
        amilog_err("AmiSnap: DEFLATE benchmark compression failed (error %d)\n", rc);
        amisnap_buf_free(&sample);
        amisnap_buf_free(&lz4_out);
        return RETURN_FAIL;
    }
    zlib_ms = t1 - t0;

    {
        uint64_t none_ms = benchmark_effective_ms(0, sample.len, sample.len, put_ms);
        uint64_t lz4_eff_ms = benchmark_effective_ms(lz4_ms, lz4_out.len, sample.len, put_ms);
        uint64_t zlib_eff_ms = benchmark_effective_ms(zlib_ms, zlib_out.len, sample.len, put_ms);
        const char *best = "NONE";
        uint64_t best_ms = none_ms;

        if (lz4_eff_ms < best_ms) { best = "LZ4"; best_ms = lz4_eff_ms; }
        if (zlib_eff_ms < best_ms) { best = "DEFLATE"; best_ms = zlib_eff_ms; }

        amilog("AmiSnap: benchmark using a %lu-byte sample (%s)\n",
               (unsigned long)sample.len,
               source ? "real content from SOURCE=" : "synthetic mixed data");
        print_kbps_line("Destination write:", sample.len, put_ms);
        if (have_get)
            print_kbps_line("Destination read:", sample.len, get_ms);
        else
            amilog("  %-18s could not read it back (error above)\n", "Destination read:");
        print_kbps_line("LZ4 compress:", sample.len, lz4_ms);
        print_kbps_line("DEFLATE compress:", sample.len, zlib_ms);
        amilog("  LZ4 ratio: %lu%% of original   DEFLATE ratio: %lu%% of original\n",
               (unsigned long)(lz4_out.len * 100u / sample.len),
               (unsigned long)(zlib_out.len * 100u / sample.len));

        amilog("AmiSnap: estimated effective throughput (compress + write combined, "
               "assumes no overlap between the two -- a conservative estimate):\n");
        print_kbps_line("NONE:", sample.len, none_ms);
        print_kbps_line("LZ4:", sample.len, lz4_eff_ms);
        print_kbps_line("DEFLATE:", sample.len, zlib_eff_ms);

        if (strcmp(best, "NONE") == 0)
            amilog("AmiSnap: recommendation: this destination is fast relative to this "
                   "CPU -- compression is not worth it here, leave the repository "
                   "uncompressed\n");
        else
            amilog("AmiSnap: recommendation: INIT REPO=\"%s\" ... COMPRESS=%s\n", redact_url_for_log(repo), best);

        amilog("AmiSnap: to compare TLS CIPHERS= choices for an https:// destination, "
               "re-run BENCHMARK once per candidate CIPHERS= value and compare the "
               "\"Destination write\" line above -- see userdocs/Performance.md\n");
    }

    amisnap_buf_free(&sample);
    amisnap_buf_free(&lz4_out);
    amisnap_buf_free(&zlib_out);
    return RETURN_OK;
}

/* --- dispatch --------------------------------------------------------- */

#define TEMPLATE "ACTION/A,SOURCE/K,REPO/K,DEST/K,SNAPID/K,SUBTREE/K,COMMENT/K,FULL/S,LOG/K,KEEP_LAST/K/N,PARANOID/S,PASSPHRASE/S,COMPRESS/K,TLS13/S,TLSINSECURE/S,CIPHERS/K,EXCLUDE/K,SIZE/K/N,NOARCHIVEBIT/S,DRYRUN/S,FORCE/S,AGAINST/K,DELETE/S,RESUME/S,KEEPOLD/S,SKIPSAME/S"
enum { ARG_ACTION, ARG_SOURCE, ARG_REPO, ARG_DEST, ARG_SNAPID, ARG_SUBTREE, ARG_COMMENT, ARG_FULL, ARG_LOG,
       ARG_KEEP_LAST, ARG_PARANOID, ARG_PASSPHRASE, ARG_COMPRESS, ARG_TLS13, ARG_TLSINSECURE, ARG_CIPHERS, ARG_EXCLUDE,
       ARG_SIZE, ARG_NOARCHIVEBIT, ARG_DRYRUN, ARG_FORCE, ARG_AGAINST, ARG_DELETE, ARG_RESUME, ARG_KEEPOLD,
       ARG_SKIPSAME,
       ARG_COUNT };

/* Second "?" at the ReadArgs() prompt prints this (RDA_ExtHelp,
 * dos/dosextens.h) before asking a third time -- the per-verb detail
 * the flat TEMPLATE keyword list alone can't convey. */
static const char exthelp[] =
    "ACTION is one of:\n"
    "  SNAPSHOT   take a new snapshot -- SOURCE, REPO required; COMMENT,\n"
    "             PARANOID, EXCLUDE optional; COMPRESS=LZ4|DEFLATE|NONE\n"
    "             overrides a compressed repository's default;\n"
    "             NOARCHIVEBIT skips setting the archive bit after\n"
    "             backing up each file (every later run does a full\n"
    "             re-read+hash instead of the usual fast path)\n"
    "  RESTORE    restore a snapshot -- REPO, DEST required; SNAPID\n"
    "             (default latest), SUBTREE optional; DRYRUN only\n"
    "             lists what would change; FORCE goes ahead though\n"
    "             DEST seems to be too full; DELETE deletes what is in\n"
    "             DEST but not in the snapshot (try DRYRUN first);\n"
    "             RESUME finishes one that was cut off; KEEPOLD keeps\n"
    "             what is replaced or deleted, for UNDO; SKIPSAME\n"
    "             doesn't write files again that look the same\n"
    "  UNDO       take back a RESTORE with KEEPOLD -- DEST required;\n"
    "             DRYRUN only lists what would change\n"
    "  COMPARE    list what changed since a snapshot -- REPO required;\n"
    "             SNAPID (default latest), SOURCE (default: where the\n"
    "             snapshot was taken), SUBTREE optional; FULL reads\n"
    "             every file; AGAINST=<id> compares two snapshots\n"
    "  LIST       list snapshots in a repository -- REPO required\n"
    "  VERIFY     check snapshot integrity -- REPO required; SNAPID\n"
    "             (default latest), FULL optional\n"
    "  PRUNE      apply retention -- REPO required; SNAPID, or KEEP_LAST\n"
    "             to keep that many snapshots of each source\n"
    "  PROTECT    keep PRUNE from deleting a snapshot -- REPO required;\n"
    "             SNAPID (default latest) optional\n"
    "  UNPROTECT  let PRUNE delete it again -- REPO, SNAPID required\n"
    "  APPLYUAEM  apply a .uaem metadata sidecar -- SOURCE required\n"
    "  INIT       create a new repository -- REPO required; PASSPHRASE\n"
    "             to encrypt it, COMPRESS=LZ4|DEFLATE to compress it\n"
    "  REKEY      change a repository's passphrase -- REPO required\n"
    "  BENCHMARK  measure this machine + destination's real compression/\n"
    "             throughput trade-off -- REPO required; SOURCE optional\n"
    "             (samples real file content instead of synthetic data),\n"
    "             SIZE=<bytes> optional (default 512KiB sample)\n"
    "  HELP       print this usage text and exit (also: --help, -h, -?)\n";

/* HELP / --help / -h / -?: the ReadArgs()-native way to see this text
 * is `AmiSnap ?` then `?` again at that prompt (RDA_ExtHelp, above) --
 * idiomatic AmigaDOS, but not what anyone coming in expecting a
 * Unix-style flag will think to try, and it doesn't work at all from a
 * script (no interactive prompt to answer). Since ACTION/A is a plain
 * positional string, `AmiSnap --help` already parses successfully with
 * ACTION="--help" -- ReadArgs has no opinion on its *content* -- so
 * this is handled as one more recognized ACTION value in dispatch
 * below, not a special pre-ReadArgs argv scan (this program has no
 * argv at all; see main()'s own signature). Prints to stdout (via
 * amilog(), so LOG= is still honored) and exits RETURN_OK, same as any
 * other successful, non-mutating command -- `--help` succeeding is the
 * expected UX, not an error. */
static void cmd_help(void)
{
    amilog("Usage: AmiSnap %s\n\n", TEMPLATE);
    amilog("%s", exthelp);
}

static int real_main(void *arg)
{
    struct RDArgs *rdargs;
    struct RDArgs *rda;
    LONG args[ARG_COUNT];
    LONG rc;
    const char *action;
    const char *logpath;

    (void)arg;

    /* Reference verstring so the compiler never discards it -- the
     * $VER cookie must survive into the binary for `version` and
     * `make dist`'s own grep. Always on plain stderr: LOG= isn't known
     * until after ReadArgs succeeds, so this banner can't respect it. */
    fprintf(stderr, "%s\n", verstring + 6);

    memset(args, 0, sizeof(args));

    /* A plain NULL third argument (as before) gives ReadArgs() no
     * struct to hang RDA_ExtHelp off of, so a self-allocated one is
     * required to get the second-"?" extended help at all. */
    rda = (struct RDArgs *)AllocDosObject(DOS_RDARGS, NULL);
    if (!rda) {
        fprintf(stderr, "AmiSnap: out of memory\n");
        return RETURN_FAIL;
    }
    rda->RDA_ExtHelp = (STRPTR)exthelp;

    rdargs = ReadArgs((STRPTR)TEMPLATE, args, rda);
    if (!rdargs) {
        fprintf(stderr, "AmiSnap: bad arguments. Template: %s\n", TEMPLATE);
        FreeDosObject(DOS_RDARGS, rda);
        return RETURN_ERROR;
    }

    /* TLS13: opt into TLS 1.3 for this run's https:// destinations
     * (open_backend()'s own comment has the full "why 1.2 by default"
     * evidence). TLSINSECURE: opt out of certificate verification
     * entirely (tls.h's own doc comment on amisnap_tls_lib_open()'s
     * `insecure` parameter has the full reasoning -- a self-signed or
     * otherwise untrusted certificate, the common case for a home-lab
     * NAS/WebDAV server). CIPHERS: force a specific cipher/list -- a
     * CPU-budget lever for accelerated hardware (PiStorm, fast
     * emulation), not a security knob (tls.h's own doc comment has the
     * measured "why", implementation-plan.md Phase 3 item 4 the full
     * numbers) -- deliberately not emphasized for a stock-speed Amiga,
     * where TLS's own bulk-transfer overhead dwarfs any difference
     * between ciphers. All three read once here, before any command
     * dispatch below can call open_backend(), same as every other
     * once-per-process global this file sets up in this function. */
    g_tls_allow_13 = args[ARG_TLS13] != 0;
    g_tls_insecure = args[ARG_TLSINSECURE] != 0;
    g_tls_ciphers = (const char *)args[ARG_CIPHERS];

    logpath = (const char *)args[ARG_LOG];
    if (logpath) {
        g_log = fopen(logpath, "w");
        if (!g_log) {
            fprintf(stderr, "AmiSnap: cannot open LOG=\"%s\" for writing\n", logpath);
            FreeArgs(rdargs);
            FreeDosObject(DOS_RDARGS, rda);
            return RETURN_FAIL;
        }
        /* Unbuffered, not stdio's default full-buffering-on-a-non-tty:
         * a run that hangs or crashes before its own fclose() must
         * never leave behind a log that's silently empty just because
         * everything written so far was still sitting in a libc buffer
         * -- exactly the kind of quiet failure principle 1 rules out,
         * and a real one hit live while debugging the WebDAV on-target
         * harness (tests/copperline/run-webdav.sh): a hang left a
         * completely empty snapshot.log with zero diagnostic value. */
        setvbuf(g_log, NULL, _IONBF, 0);
    }

    amisnap_backend_break = check_ctrl_c;
    action = (const char *)args[ARG_ACTION];

    if (str_ieq(action, "SNAPSHOT")) {
        rc = cmd_snapshot((const char *)args[ARG_SOURCE], (const char *)args[ARG_REPO],
                           (const char *)args[ARG_COMMENT], args[ARG_PARANOID] != 0,
                           (const char *)args[ARG_EXCLUDE], (const char *)args[ARG_COMPRESS],
                           args[ARG_NOARCHIVEBIT] != 0);
    } else if (str_ieq(action, "RESTORE")) {
        rc = cmd_restore((const char *)args[ARG_REPO], (const char *)args[ARG_DEST],
                          (const char *)args[ARG_SNAPID], (const char *)args[ARG_SUBTREE],
                          args[ARG_DRYRUN] != 0, args[ARG_FORCE] != 0, args[ARG_DELETE] != 0, args[ARG_RESUME] != 0,
                          args[ARG_KEEPOLD] != 0, args[ARG_SKIPSAME] != 0);
    } else if (str_ieq(action, "UNDO")) {
        rc = cmd_undo((const char *)args[ARG_DEST], args[ARG_DRYRUN] != 0);
    } else if (str_ieq(action, "COMPARE")) {
        rc = cmd_compare((const char *)args[ARG_REPO], (const char *)args[ARG_SOURCE],
                          (const char *)args[ARG_SNAPID], (const char *)args[ARG_AGAINST],
                          (const char *)args[ARG_SUBTREE], args[ARG_FULL] != 0);
    } else if (str_ieq(action, "LIST")) {
        rc = cmd_list((const char *)args[ARG_REPO]);
    } else if (str_ieq(action, "VERIFY")) {
        rc = cmd_verify((const char *)args[ARG_REPO], (const char *)args[ARG_SNAPID],
                         args[ARG_FULL] != 0);
    } else if (str_ieq(action, "PRUNE")) {
        rc = cmd_prune((const char *)args[ARG_REPO], (const char *)args[ARG_SNAPID],
                        (const LONG *)args[ARG_KEEP_LAST]);
    } else if (str_ieq(action, "PROTECT") || str_ieq(action, "UNPROTECT")) {
        rc = cmd_protect((const char *)args[ARG_REPO], (const char *)args[ARG_SNAPID],
                          str_ieq(action, "PROTECT"));
    } else if (str_ieq(action, "APPLYUAEM")) {
        rc = cmd_applyuaem((const char *)args[ARG_SOURCE]);
    } else if (str_ieq(action, "INIT")) {
        rc = cmd_init((const char *)args[ARG_REPO], args[ARG_PASSPHRASE] != 0,
                       (const char *)args[ARG_COMPRESS]);
    } else if (str_ieq(action, "REKEY")) {
        rc = cmd_rekey((const char *)args[ARG_REPO]);
    } else if (str_ieq(action, "BENCHMARK")) {
        rc = cmd_benchmark((const char *)args[ARG_REPO], (const char *)args[ARG_SOURCE],
                            (const LONG *)args[ARG_SIZE]);
    } else if (str_ieq(action, "HELP") || str_ieq(action, "--HELP") ||
               str_ieq(action, "-H") || str_ieq(action, "-?")) {
        cmd_help();
        rc = RETURN_OK;
    } else {
        amilog_err("AmiSnap: unknown ACTION \"%s\" -- expected SNAPSHOT, RESTORE, COMPARE, LIST, VERIFY, "
                       "UNDO, PRUNE, PROTECT, UNPROTECT, APPLYUAEM, INIT, REKEY, BENCHMARK, or HELP\n",
                   action ? action : "");
        rc = RETURN_ERROR;
    }

    if (g_break) {
        amilog_err("***Break: AmiSnap was stopped\n");
        if (rc < RETURN_ERROR) rc = RETURN_ERROR;
    }

    /* AmiSSL must be torn down before bsdsocket -- opened in that
     * order (open_backend()'s own TLS init runs after
     * amisnap_socket_lib_open()), so closed in reverse, and
     * amisnap_tls_lib_close()'s own CloseAmiSSL() call assumes
     * SocketBase (AmiSSL_SocketBase at open time) is still valid.
     * Previously never called on a successful run at all -- amissl.doc
     * requires every OpenAmiSSLTags() caller to close it before exit
     * (InitAmiSSLA's own documented contract), and skipping this left
     * AmiSSL's per-process Init record -- including the AmiSSL_ErrNoPtr
     * registration below, a pointer to THIS process's own &errno --
     * retained in the shared library's state for the rest of the boot
     * session. A later process's wild write through that now-dangling
     * pointer was a real, on-target-verified, intermittent memory
     * corruption (implementation-plan.md Phase 3 item 4's own
     * "root cause found" entry has the full investigation and
     * verification) -- not a TLS or cipher bug at all. */
    if (g_tls_lib_open) {
        amisnap_tls_lib_close();
        g_tls_lib_open = 0;
    }
    if (g_socket_lib_open) {
        amisnap_socket_lib_close();
        g_socket_lib_open = 0;
    }
    /* Closes the shared timer.device port opened by amisnap_random()/
     * amisnap_read_passphrase()/amisnap_millis() (entropy.h's own
     * documented contract: "the CLI front-end must call this on exit").
     * A run that never touched an encrypted repository never opened
     * it, and this is safe to call regardless (entropy.h: "safe to
     * call when nothing was ever opened"). */
    amisnap_entropy_cleanup();
    if (g_log) {
        fclose(g_log);
        g_log = NULL;
    }
    FreeArgs(rdargs);
    FreeDosObject(DOS_RDARGS, rda);
    return (int)rc;
}

int main(void)
{
    int degraded = 0;
    int rc = amisnap_stackswap_run(real_main, NULL, &degraded);

    if (degraded)
        fprintf(stderr, "AmiSnap: warning: could not allocate a larger stack; "
                         "running on the default stack (low memory?)\n");
    return rc;
}
