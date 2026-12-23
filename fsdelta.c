// libFuzzer harness for radare2's filesystem layer.
// The input is a short list of edits to a real image, aimed at its non-zero (metadata) bytes.
// Each edited image is mounted and driven through the listing, forensic, extent, range, version and command APIs.
#include <r_fs.h>
#include <r_util.h>
#include <stdarg.h>
#include <r_io.h>
#include <r_cons.h>
#include <dirent.h>
#include <sys/stat.h>

#define G 32
#define MAXB 96
typedef struct { char *name; ut8 *data; ut32 size; ut32 *gran; ut32 ngran; int fd; RIO *io; } Base;
static Base bases[MAXB];
static int nbases;
static const char *fstype;
static bool raw;
static ut8 opt;

static int cmp_name(const void *a, const void *b) { return strcmp (((const Base *)a)->name, ((const Base *)b)->name); }

static void load_bases(const char *dir) {
	DIR *d = opendir (dir);
	struct dirent *e;
	while (d && (e = readdir (d)) && nbases < MAXB) {
		char *p = r_str_newf ("%s/%s", dir, e->d_name);
		struct stat st;
		if (e->d_name[0] == '.' || stat (p, &st) || !S_ISREG (st.st_mode) || st.st_size < 512 || st.st_size > (160 << 20)) { free (p); continue; }
		Base *b = &bases[nbases];
		b->size = st.st_size;
		b->data = malloc (b->size);
		FILE *f = fopen (p, "rb");
		if (fread (b->data, 1, b->size, f) != b->size) { abort (); }
		fclose (f);
		b->gran = malloc (65536 * 4);
		ut32 i;
		static const ut8 zero[G];
		for (i = 0; i + G <= b->size && b->ngran < 65536; i += G) {
			if (memcmp (b->data + i, zero, G)) { b->gran[b->ngran++] = i; }
		}
		b->name = p;
		if (b->ngran) { nbases++; }
	}
	if (d) { closedir (d); }
	qsort (bases, nbases, sizeof (Base), cmp_name);
}

static void base_io(Base *b) {
	if (b->io) { return; }
	b->io = r_io_new ();
	char uri[64];
	snprintf (uri, sizeof (uri), "malloc://%u", b->size);
	RIODesc *desc = r_io_open_at (b->io, uri, R_PERM_RW, 0644, 0);
	if (!desc || !r_io_write_at (b->io, 0, b->data, b->size)) { abort (); }
}

static int fake_printf(RCons *c, const char *fmt, ...) {
	static char buf[8192];
	va_list ap;
	va_start (ap, fmt);
	int n = vsnprintf (buf, sizeof (buf), fmt, ap);
	va_end (ap);
	return n;
}
static bool fake_write(RCons *c, const void *p, size_t len) {
	static volatile ut8 sink;
	const ut8 *b = p;
	size_t i;
	for (i = 0; i < len; i++) { sink ^= b[i]; }
	return true;
}
static bool on_range(const RFSRange *r, void *u) { return --*(int *)u > 0; }

typedef struct { RFS *fs; RFSVersionRef refs[8]; int n, left; } Vers;
static bool on_version(const RFSVersion *v, void *u) {
	Vers *s = u;
	if (v->name) { fake_printf (NULL, "%s", v->name); }
	if (v->mount_options) { fake_printf (NULL, "%s", v->mount_options); }
	if (v->ref.mount_id && s->n < 8) { s->refs[s->n++] = v->ref; }
	return --s->left > 0;
}

static void use_file(RFS *fs, RFSFile *f) {
	if (!f) { return; }
	int left = 2000;
	if (opt & 1) { r_fs_extents (f, on_range, &left); }
	if (f->size) {
		int n = R_MIN (f->size, 20000);
		r_fs_read (fs, f, 0, n);
		if (f->size > 5000) { r_fs_read (fs, f, f->size - 4097, 5000); r_fs_read (fs, f, f->size / 2 + 3, 4099); }
	}
	left = 2000;
	r_fs_extents (f, on_range, &left);
	r_fs_close (fs, f);
	r_fs_file_free (f);
}

static void versions(RFS *fs, const char *path, ut64 id) {
	Vers v = { .fs = fs, .left = 200 };
	r_fs_versions (fs, path, id, on_version, &v, NULL);
	int i;
	for (i = 0; i < v.n; i++) { use_file (fs, r_fs_open_version (fs, &v.refs[i])); }
}

static void walk(RFS *fs, const char *dir, ut64 id, int view, int depth, int *budget) {
	if (depth > 4 || *budget <= 0) { return; }
	RList *list = r_fs_dir (fs, dir, id, view);
	RListIter *it;
	RFSFile *f;
	r_list_foreach (list, it, f) {
		if (--*budget <= 0) { break; }
		if (!f->name || !*f->name || !strcmp (f->name, ".") || !strcmp (f->name, "..")) { continue; }
		RFSFileEvidence *ev = r_fs_file_evidence (f);
		if (ev) { fake_printf (NULL, "%s%s", f->name, ev->comment? ev->comment: ""); }
		char *p = id == UT64_MAX? r_str_newf ("%s/%s", dir, f->name): NULL;
		if (f->type == 'd') {
			if (f->id != UT64_MAX && (opt & 2)) { walk (fs, "/m", f->id, view, depth + 1, budget); }
			else if (p) { walk (fs, p, UT64_MAX, view, depth + 1, budget); }
		} else {
			if (p && !(f->flags & R_FS_FILE_DELETED)) {
				use_file (fs, r_fs_open (fs, p, false));
				if (opt & 4) { versions (fs, p, UT64_MAX); }
			}
			if (f->id != UT64_MAX) {
				static const ut32 modes[] = { 0, 2, 1, 4, 6, 3 };
				use_file (fs, r_fs_open_id (fs, "/m", f->id, modes[((opt >> 3) + depth + *budget) % 6]));
				if (opt & 4) { versions (fs, "/m", f->id); }
			}
		}
		free (p);
	}
	r_list_free (list);
}

static const char *cmds_amiga[] = { "bootj", "boot", "carvej", "carve", "cachej", "cache", "slackj", "slack", "timelinej", "timeline", NULL };
static const char *cmds_ext2[] = { "journalj", "journal", "journal-inodesj", "journal-namesj 2", "journal-namesj 3", "journal-inodej 2 12", "journal-inodej 3 13",
	"journal-recover 2 12 - free", "journal-recover 3 13 - free", "journal-recover 4 12 -", "journal-namesj 5", NULL };
static const char *cmds_btrfs[] = { "historyj /a", "history /big", "sharedj /big", "historyj /s/b", "sharedj /a", NULL };

static void drive(RIO *io) {
	RFS *fs = r_fs_new ();
	r_io_bind (io, &fs->iob);
	fs->csb.cb_printf = fake_printf;
	fs->csb.cb_write = fake_write;
	const char *mo = NULL;
	if (!strcmp (fstype, "btrfs")) {
		static const char *o[] = { NULL, NULL, "backup=0", "verify", "backup=1", NULL, "subvolid=256", NULL };
		mo = o[(opt >> 5) & 7];
	}
	RFSRoot *root = r_fs_mount_with_options (fs, fstype, "/m", 0, mo);
	if (root) {
		if (opt & 16) { r_fs_batch (fs, true); }
		int budget = 40;
		walk (fs, "/m", UT64_MAX, R_FS_VIEW_ALL, 0, &budget);
		budget = 40;
		walk (fs, "/m", 0, R_FS_VIEW_FORENSIC, 3, &budget);
		walk (fs, "/m", UT64_MAX, R_FS_VIEW_FORENSIC, 2, &budget);
		static const ut32 rf[] = { 1, 2, 4, 8, 16, 128, 256, 0x1ff & ~(32 | 64 | 128), 7 };
		int left = 5000;
		r_fs_ranges (fs, "/m", rf[(opt >> 2) % 9], on_range, &left);
		r_fs_ranges (fs, "/m", 256, on_range, &left);
		if (root->p->details) { RStrBuf *sb = r_strbuf_new (""); root->p->details (root, sb); r_strbuf_free (sb); }
		const char **c = !strcmp (fstype, "ffs") || !strcmp (fstype, "ofs")? cmds_amiga: !strcmp (fstype, "ext2")? cmds_ext2: !strcmp (fstype, "btrfs")? cmds_btrfs: NULL;
		if (c) {
			int n = 0;
			while (c[n]) { n++; }
			r_fs_cmd_at (fs, "/m", c[opt % n]);
			r_fs_cmd_at (fs, "/m", c[(opt / n + 3) % n]);
		}
		if ((opt & 0x60) == 0x60) { r_list_free (r_fs_find_off (fs, "/m", 0x5000, R_FS_VIEW_DELETED)); }
		if (opt & 16) { r_fs_batch (fs, false); }
		r_fs_umount (fs, "/m");
	}
	r_fs_free (fs);
}

int LLVMFuzzerInitialize(int *argc, char ***argv) {
	fstype = getenv ("R2FS_TYPE");
	raw = getenv ("R2FS_RAW") != NULL;
	r_log_set_quiet (true);
	r_log_set_level (0);
	if (!raw) {
		load_bases (getenv ("R2FS_BASES"));
		fprintf (stderr, "%d bases for %s\n", nbases, fstype);
		if (!nbases) { exit (3); }
		// report which bases mount at all, so an unusable corpus is visible
		int i;
		for (i = 0; i < nbases; i++) {
			base_io (&bases[i]);
			RFS *fs = r_fs_new ();
			r_io_bind (bases[i].io, &fs->iob);
			RFSRoot *r = r_fs_mount (fs, fstype, "/m", 0);
			RList *l = r? r_fs_dir (fs, "/m", UT64_MAX, R_FS_VIEW_ALL): NULL;
			if (getenv ("R2FS_SHOW")) { fprintf (stderr, "BASE %d %s size %u gran %u mount %d entries %d\n", i, bases[i].name, bases[i].size, bases[i].ngran, r != NULL, l? r_list_length (l): -1); }
			r_list_free (l);
			r_fs_free (fs);
		}
	}
	return 0;
}

static void partitions(RIO *io, const ut8 *data, size_t size) {
	RFS *fs = r_fs_new ();
	r_io_bind (io, &fs->iob);
	int i;
	const char *n;
	for (i = 0; (n = r_fs_partition_type_get (i)); i++) { r_list_free (r_fs_partitions (fs, n, 0)); }
	free (r_fs_name (fs, 0));
	r_fs_free (fs);
}

static int run_raw(const ut8 *data, size_t size) {
	if (size < 16 || size > (1 << 20)) { return 0; }
	opt = data[size - 1];
	RIO *io = r_io_new ();
	char uri[64];
	snprintf (uri, sizeof (uri), "malloc://%u", (ut32)size);
	if (r_io_open_at (io, uri, R_PERM_RW, 0644, 0) && r_io_write_at (io, 0, data, size)) {
		if (!strcmp (fstype, "parts")) {
			partitions (io, data, size);
		} else {
			drive (io);
			RFS *fs = r_fs_new ();
			r_io_bind (io, &fs->iob);
			RBuffer *b = r_buf_new_with_bytes (data, size);
			r_list_free (r_fs_dir_bins (fs, b));
			r_unref (b);
			r_fs_free (fs);
		}
	}
	r_io_free (io);
	return 0;
}

int LLVMFuzzerTestOneInput(const ut8 *data, size_t size) {
	if (raw) { return run_raw (data, size); }
	if (size < 2) { return 0; }
	Base *b = &bases[data[0] % nbases];
	opt = data[1];
	base_io (b);
	struct { ut32 at, len; } undo[40];
	int nu = 0;
	size_t i;
	for (i = 2; i + 8 <= size && nu < 40; i += 8) {
		const ut8 *r = data + i;
		ut32 at = b->gran[(r[1] | r[2] << 8) % b->ngran] + (r[3] & (G - 1));
		ut32 v = r_read_le32 (r + 4);
		ut8 w[64];
		ut32 len = 0;
		ut64 x = (r[0] & 8)? (ut64)(st64)(st32)v: v;
		switch (r[0] & 7) {
		case 0: w[0] = v; len = 1; break;
		case 1: r_write_le16 (w, v); len = 2; break;
		case 2: r_write_be16 (w, v); len = 2; break;
		case 3: r_write_le32 (w, v); len = 4; break;
		case 4: r_write_be32 (w, v); len = 4; break;
		case 5: r_write_le64 (w, x); len = 8; break;
		case 6: r_write_be64 (w, x); len = 8; break;
		case 7: {
			ut32 from = b->gran[(v & 0xffff) % b->ngran] + (r[3] & (G - 1));
			len = 4 << ((v >> 16) & 3);
			if (from + len > b->size) { continue; }
			memcpy (w, b->data + from, len);
			break; }
		}
		if (at + len > b->size) { continue; }
		r_io_write_at (b->io, at, w, len);
		undo[nu].at = at;
		undo[nu++].len = len;
	}
	const char *dump = getenv ("R2FS_DUMP");
	if (dump) {
		ut8 *img = malloc (b->size);
		r_io_read_at (b->io, 0, img, b->size);
		FILE *f = fopen (dump, "wb");
		fwrite (img, 1, b->size, f);
		fclose (f);
		free (img);
		fprintf (stderr, "DUMP base %s opt 0x%02x edits %d\n", b->name, opt, nu);
	}
	drive (b->io);
	while (nu--) { r_io_write_at (b->io, undo[nu].at, b->data + undo[nu].at, undo[nu].len); }
	return 0;
}
