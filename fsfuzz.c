// libFuzzer harness: mount the input as filesystem $R2FS_TYPE with radare2's RFS and walk it.
#include <r_fs.h>
#include <r_io.h>
#include <stdlib.h>
#include <stdio.h>
#include <unistd.h>
#include <string.h>
#include <stdint.h>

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

// ---- btrfs: re-fix CRC32C after mutation so mutated images get past the checksum gates ----
size_t LLVMFuzzerMutate(uint8_t *Data, size_t Size, size_t MaxSize);
static uint32_t crc32c_tab[256];
static void crc32c_init(void) {
	for (uint32_t i = 0; i < 256; i++) {
		uint32_t c = i;
		for (int k = 0; k < 8; k++) c = (c >> 1) ^ (0x82F63B78u & (0u - (c & 1)));
		crc32c_tab[i] = c;
	}
}
static void btrfs_fix_block(uint8_t *p, size_t len) {
	uint32_t c = 0xFFFFFFFFu;
	for (size_t i = 32; i < len; i++) c = crc32c_tab[(c ^ p[i]) & 0xFF] ^ (c >> 8);
	c = ~c;
	p[0] = c; p[1] = c >> 8; p[2] = c >> 16; p[3] = c >> 24;
}
void btrfs_fix_all(uint8_t *d, size_t n) {
	if (!crc32c_tab[1]) crc32c_init ();
	const size_t SB = 0x10000;
	if (n < SB + 4096) return;
	uint8_t *sb = d + SB;
	uint32_t ns = sb[148] | sb[149] << 8 | sb[150] << 16 | (uint32_t)sb[151] << 24;
	if (ns < 4096 || ns > 65536 || (ns & (ns - 1))) ns = 16384;
	btrfs_fix_block (sb, 4096);
	for (size_t off = 0; off + ns <= n; off += 4096) {
		if (off >= SB && off < SB + 4096) continue;
		if (off % ns && off % 4096) continue;
		if (!memcmp (d + off + 32, sb + 32, 16) && off >= 4096 * 2) btrfs_fix_block (d + off, ns);
	}
}
size_t LLVMFuzzerCustomMutator(uint8_t *Data, size_t Size, size_t MaxSize, unsigned int Seed) {
	if (fstype && !strcmp (fstype, "btrfs") && Size > 0x11000) {
		// aim mutations at real metadata blocks (superblock + tree nodes), not the empty 4MB
		uint8_t *sb = Data + 0x10000;
		uint32_t ns = sb[148] | sb[149] << 8 | sb[150] << 16 | (uint32_t)sb[151] << 24;
		if (ns < 4096 || ns > 65536 || (ns & (ns - 1))) ns = 4096;
		size_t cand[512]; int nc = 0;
		cand[nc++] = 0x10000;
		for (size_t off = 0x20000; off + ns <= Size && nc < 512; off += 4096) {
			if (!memcmp (Data + off + 32, sb + 32, 16)) cand[nc++] = off;
		}
		if ((Seed & 3) != 0) {
			size_t o = cand[(Seed >> 2) % nc];
			size_t len = o == 0x10000 ? 4096 : ns;
			// bias toward the used head of the block
			LLVMFuzzerMutate (Data + o + 32, len - 32 > 256 ? 256 : len - 32, len - 32);
			btrfs_fix_all (Data, Size);
			return Size;
		}
		size_t n = LLVMFuzzerMutate (Data, Size, MaxSize);
		btrfs_fix_all (Data, n);
		return n;
	}
	return LLVMFuzzerMutate (Data, Size, MaxSize);
}
