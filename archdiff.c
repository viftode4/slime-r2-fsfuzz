// differential: for arch plugins sharing a base name (arm / arm.cs / arm.gnu ...), decode the same
// random words with each and report cases where both accept but disagree on instruction size.
#include <r_core.h>
#include <stdlib.h>
#include <stdio.h>
static RCore *core;
static unsigned long long s = 88172645463325252ULL;
static unsigned long long rnd(void){ s ^= s<<13; s ^= s>>7; s ^= s<<17; return s; }
static int dec(const char *a, int bits, int be, const ut8 *buf, int len, char *txt, size_t tl) {
	r_core_cmdf (core, "e asm.arch=%s", a);
	r_core_cmdf (core, "e asm.bits=%d", bits);
	r_core_cmdf (core, "e cfg.bigendian=%s", be ? "true" : "false");
	r_core_cmd0 (core, "e asm.cpu=");
	RAnalOp op; memset (&op, 0, sizeof (op)); r_anal_op_init (&op);
	int r = r_asm_disassemble (core->rasm, &op, buf, len);
	txt[0] = 0;
	if (r > 0 && op.mnemonic) snprintf (txt, tl, "%s", op.mnemonic);
	r_anal_op_fini (&op);
	return r;
}
int main(int argc, char **argv) {
	long N = argc > 1 ? atol (argv[1]) : 20000;
	r_sys_clearenv ();
	r_log_set_quiet (true);
	core = r_core_new ();
	r_core_cmd0 (core, "e scr.color=0");
	char *l = r_core_cmd_str (core, "e asm.arch=?");
	RList *lines = r_str_split_list (l, "\n", 0);
	RListIter *it; char *ln;
	char *names[512]; int nn = 0;
	r_list_foreach (lines, it, ln) {
		r_str_trim (ln); if (!*ln) continue;
		char *sp = strchr (ln, ' '); if (sp) *sp = 0;
		if (nn < 512) names[nn++] = strdup (ln);
	}
	const int bitsv[] = { 16, 32, 64 };
	int groups = 0;
	for (int i = 0; i < nn; i++) for (int j = i + 1; j < nn; j++) {
		const char *x = names[i], *y = names[j];
		size_t bx = strcspn (x, "."), by = strcspn (y, ".");
		if (bx != by || strncmp (x, y, bx)) continue;
		groups++;
		for (int bi = 0; bi < 3; bi++) for (int be = 0; be < 2; be++) {
			int bits = bitsv[bi];
			long agree = 0, szdiff = 0, onlyx = 0, onlyy = 0, shown = 0;
			for (long k = 0; k < N; k++) {
				ut8 buf[16];
				for (int q = 0; q < 16; q++) buf[q] = rnd () >> 11;
				char tx[256], ty[256];
				int rx = dec (x, bits, be, buf, 16, tx, sizeof tx);
				int ry = dec (y, bits, be, buf, 16, ty, sizeof ty);
				if (rx > 0 && ry > 0) {
					if (rx == ry) agree++;
					else {
						szdiff++;
						if (shown++ < 3) {
							printf ("DIFF %s vs %s bits=%d be=%d: %d vs %d  bytes=", x, y, bits, be, rx, ry);
							for (int q = 0; q < 8; q++) printf ("%02x", buf[q]);
							printf ("  '%s' | '%s'\n", tx, ty);
						}
					}
				} else if (rx > 0) onlyx++; else if (ry > 0) onlyy++;
			}
			printf ("PAIR %s %s bits=%d be=%d agree=%ld sizediff=%ld onlyx=%ld onlyy=%ld\n", x, y, bits, be, agree, szdiff, onlyx, onlyy);
			fflush (stdout);
		}
	}
	printf ("groups %d of %d plugins\n", groups, nn);
	return 0;
}
