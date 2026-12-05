// libFuzzer harness: mount the input as filesystem $R2FS_TYPE with radare2's RFS and walk it.
#include <r_fs.h>
#include <r_io.h>
#include <stdlib.h>
#include <stdio.h>
#include <unistd.h>

static const char *fstype;
static char path[64];

static void walk(RFS *fs, const char *dir, int depth, int *budget) {
	if (depth > 4 || *budget <= 0) {
		return;
	}
	RList *list = r_fs_dir (fs, dir, UT64_MAX, R_FS_VIEW_ALL);
	if (!list) {
		return;
	}
	RListIter *it;
	RFSFile *f;
	r_list_foreach (list, it, f) {
		if (--*budget <= 0) {
			break;
		}
		if (!f->name || !*f->name || !strcmp (f->name, ".") || !strcmp (f->name, "..")) {
			continue;
		}
		char *p = r_str_newf ("%s/%s", dir, f->name);
		if (f->type == 'd') {
			walk (fs, p, depth + 1, budget);
		} else {
			RFSFile *rf = r_fs_open (fs, p, false);
			if (rf) {
				int n = rf->size > 4096 ? 4096 : (int)rf->size;
				if (n > 0) {
					r_fs_read (fs, rf, 0, n);
				}
				r_fs_close (fs, rf);
				r_fs_file_free (rf);
			}
		}
		free (p);
	}
	r_list_free (list);
}

int LLVMFuzzerInitialize(int *argc, char ***argv) {
	fstype = getenv ("R2FS_TYPE");
	if (!fstype) {
		fstype = "ext2";
	}
	r_log_set_quiet (true);
	snprintf (path, sizeof (path), "/dev/shm/r2fsfuzz.%d", (int)getpid ());
	return 0;
}

int LLVMFuzzerTestOneInput(const ut8 *data, size_t size) {
	if (size < 64 || size > (4 << 20)) {
		return 0;
	}
	FILE *fp = fopen (path, "wb");
	if (!fp) {
		return 0;
	}
	fwrite (data, 1, size, fp);
	fclose (fp);
	RIO *io = r_io_new ();
	RFS *fs = r_fs_new ();
	r_io_bind (io, &fs->iob);
	if (r_io_open (io, path, R_PERM_R, 0)) {
		if (r_fs_mount (fs, fstype, "/m", 0)) {
			int budget = 256;
			walk (fs, "/m", 0, &budget);
			r_fs_umount (fs, "/m");
		}
	}
	r_fs_free (fs);
	r_io_free (io);
	return 0;
}
