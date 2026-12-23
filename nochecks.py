# Fuzzing build only: accept any checksum, so edits reach the parsers behind it. Crashes are replayed on unpatched code.
import re, sys, pathlib
p = pathlib.Path(sys.argv[1]) / 'libr/fs/p'
def body(f, name):
    s = (p/f).read_text(); n = re.sub(r'(static bool %s\([^{]*\) \{\n)' % re.escape(name), r'\1\treturn true;\n', s, count=1)
    assert n != s, (f, name); (p/f).write_text(n)
def rep(f, a, b, cnt=1):
    s = (p/f).read_text(); assert s.count(a) == cnt, (f, a, s.count(a)); (p/f).write_text(s.replace(a, b))
body('fs_apfs.c','apfs_checksum'); body('fs_amiga.c','checksum'); body('fs_btrfs.c','btrfs_check_csum'); body('fs_ubifs.c','ubifs_checksum')
body('fs_ext_journal.inc.c','ext_journal_metadata_crc')
e='fs_ext2_forensic.inc.c'
rep(e, ' || ext2_crc32c (UT32_MAX, sb, 1020) != r_read_le32 (sb + 1020)', '')
rep(e, 'ok = actual == expected;', 'ok = true;')
rep(e, 'if (actual != expected) {', 'if (0) {', 2)
rep(e, ' || ext2_crc32c (seed, data, tail) != r_read_le32 (data + tail)', '')
rep(e, '\n\t\t\t\t|| ext2_crc32c (ext2_inode_seed (g, id, inode), buf, end - 12) != r_read_le32 (tail + 8)', '')
j='fs_ext_journal.inc.c'
rep(j, ' || expected != ext_journal_crc (super, sizeof (super))', '')
rep(j, 'if ((j->features & 16? actual: actual & 0xffff) != checksum) {', 'if (0) {')
rep(j, ' || r_read_be32 (header + 16) != crc', '')
h='fs_hfsplus_forensic.inc.c'
rep(h, 'return ~checksum == expected;', 'return true;')
rep(h, ' && ~hfs_checksum (0, header, 32) == expected', '')
rep(h, ' || ~hfs_checksum (0, header, 44) != expected', '')
print('checksums off')
