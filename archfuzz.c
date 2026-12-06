// libFuzzer harness: disassemble + analyse + ESIL-step raw bytes with a chosen r2 arch plugin.
// input = [arch idx][bits idx][endian][code...]. upstream fuzz_anal.c covers only 7 arches.
#include <r_core.h>
#include <stdlib.h>
#include <stdio.h>

static char **arches;
static int narch;
static RCore *core;
static const int bitsv[] = { 8, 16, 32, 64, 4, 24 };

int LLVMFuzzerInitialize(int *argc, char ***argv) {
	r_sys_clearenv ();
	r_sandbox_enable (true);
	r_sandbox_grain (R_SANDBOX_GRAIN_NONE);
	r_log_set_quiet (true);
	core = r_core_new ();
	r_core_cmd0 (core, "e cfg.sandbox=true");
	r_core_cmd0 (core, "e scr.interactive=false");
	r_core_cmd0 (core, "e scr.color=0");
	char *l = r_core_cmd_str (core, "e asm.arch=?");
	RList *lines = r_str_split_list (l, "\n", 0);
	RListIter *it;
	char *ln;
	arches = calloc (4096, sizeof (char *));
	const char *only = getenv ("R2ARCH");
	r_list_foreach (lines, it, ln) {
		r_str_trim (ln);
		if (!*ln) continue;
		char *sp = strchr (ln, ' ');
		if (sp) *sp = 0;
		if (only && strcmp (only, ln)) continue;
		if (narch < 4000) arches[narch++] = strdup (ln);
	}
	free (l);
	fprintf (stderr, "archs: %d\n", narch);
	return 0;
}

int LLVMFuzzerTestOneInput(const ut8 *d, size_t n) {
	if (n < 8 || n > 4096 || !narch) return 0;
	const char *a = arches[d[0] % narch];
	int bits = bitsv[d[1] % 6];
	r_core_cmdf (core, "e asm.arch=%s", a);
	r_core_cmdf (core, "e asm.bits=%d", bits);
	r_core_cmdf (core, "e cfg.bigendian=%s", (d[2] & 1) ? "true" : "false");
	r_core_cmd0 (core, "e asm.cpu=");
	r_core_cmd0 (core, "e esil.stack.depth=64");
	d += 3; n -= 3;
	r_core_cmdf (core, "o malloc://%d", (int)n);
	r_io_write_at (core->io, 0, d, n);
	r_core_cmd0 (core, "s 0");
	r_core_cmdf (core, "pdj %d @ 0", (int)(n / 2 + 1));
	r_core_cmdf (core, "pd %d @ 0", (int)(n / 2 + 1));
	r_core_cmdf (core, "aoj %d @ 0", 8);
	r_core_cmd0 (core, "aoe 4 @ 0");
	r_core_cmd0 (core, "aei; aeim; aeip");
	r_core_cmd0 (core, "aes; aes; aes; aes");
	r_core_cmd0 (core, "aei-");
	r_core_cmd0 (core, "o-*");
	return 0;
}
