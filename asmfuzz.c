// cve: text-input harness. input=[arch][bits][endian][mode] + ASCII. mode0: r_asm_assemble(text); mode1: ESIL parse/run of text; mode2: "wa" + "ae" cmds.
#include <r_core.h>
static char **arches; static int narch; static RCore *core;
static const int bitsv[] = { 8, 16, 32, 64, 4, 24 };
int LLVMFuzzerInitialize(int *argc, char ***argv) {
	r_sys_clearenv (); r_sandbox_enable (true); r_sandbox_grain (R_SANDBOX_GRAIN_NONE); r_log_set_quiet (true);
	core = r_core_new ();
	r_core_cmd0 (core, "e cfg.sandbox=true"); r_core_cmd0 (core, "e scr.interactive=false"); r_core_cmd0 (core, "e scr.color=0");
	char *l = r_core_cmd_str (core, "e asm.arch=?");
	RList *lines = r_str_split_list (l, "\n", 0); RListIter *it; char *ln;
	arches = calloc (4096, sizeof (char *));
	r_list_foreach (lines, it, ln) { r_str_trim (ln); if (!*ln) continue; char *sp = strchr (ln, ' '); if (sp) *sp = 0; if (narch < 4000) arches[narch++] = strdup (ln); }
	free (l); fprintf (stderr, "archs: %d\n", narch); return 0;
}
int LLVMFuzzerTestOneInput(const ut8 *d, size_t n) {
	if (n < 6 || n > 512 || !narch) return 0;
	r_core_cmdf (core, "e asm.arch=%s", arches[d[0] % narch]);
	r_core_cmdf (core, "e asm.bits=%d", bitsv[d[1] % 6]);
	r_core_cmdf (core, "e cfg.bigendian=%s", (d[2] & 1) ? "true" : "false");
	r_core_cmd0 (core, "e asm.cpu=");
	int mode = d[3] % 3;
	char *t = r_str_ndup ((const char *)d + 4, n - 4);
	for (char *p = t; *p; p++) if (*p == '\n' || (mode && strchr ("`;|><@~$!#&\"'\\", *p))) *p = ' '; /* modes 1,2: keep text a plain operand, no command-injection into r2 shell */
	if (mode == 0) {
		RAsmCode *ac = r_asm_assemble (core->rasm, t);
		if (ac) r_asm_code_free (ac);
	} else if (mode == 1) {
		r_core_cmd0 (core, "aei; aeim; aeip");
		r_core_cmdf (core, "ae %s", t);
		r_core_cmd0 (core, "aei-");
	} else {
		r_core_cmd0 (core, "o malloc://64");
		r_core_cmdf (core, "wa %s @ 0", t);
		r_core_cmd0 (core, "pd 4 @ 0"); r_core_cmd0 (core, "o-*");
	}
	free (t);
	return 0;
}
