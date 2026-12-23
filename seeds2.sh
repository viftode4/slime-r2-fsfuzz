#!/bin/bash
# Gather and decompress real images of one filesystem type into a base dir the harness edits.
set -u
FS="$1"; TB="$2"; OUT="$3"; mkdir -p "$OUT"
cp_gz(){ for f in "$@"; do [ -e "$f" ] || continue; case "$f" in *.gz) gunzip -c "$f" > "$OUT/$(basename "${f%.gz}")";; *) cp "$f" "$OUT/";; esac; done; }
case "$FS" in
  ofs|ffs) cp_gz "$TB"/amiga/*.adf;;
  ntfs) cp_gz "$TB"/ntfs.img "$TB"/ntfs-resident-oob.img "$TB"/ntfs-forensic/*.img.gz;;
  ext2) cp_gz "$TB"/ext2.img "$TB"/ext3.img "$TB"/ext4.img "$TB"/ext4_advanced.img \
          "$TB"/ext2-forensic/*.img.gz "$TB"/ext2-large/*.img.gz "$TB"/ext2-reuse/*.img.gz \
          "$TB"/ext4-forensic/*.img.gz "$TB"/ext4-unwritten/*.img.gz "$TB"/ext-journal/*.img.gz;;
  apfs) cp_gz "$TB"/apfs.img "$TB"/apfs_evil.img.gz;;
  hfs)  cp_gz "$TB"/hfs.img "$TB"/hfs-oobread.img "$TB"/hfs-forensic/*.img.gz;;
  hfsplus) cp_gz "$TB"/hfsplus-forensic/*.img.gz;;
  fat)  cp_gz "$TB"/fat.img "$TB"/fat_deleted/*.img "$TB"/fat/*.img.gz;;
  ubifs) cp_gz "$TB"/ubifs.img "$TB"/ubifs-index-cycle.img "$TB"/ubifs-oversize.img;;
  btrfs)
    for sz in 114294784; do
      img="$OUT/btrfs-$sz.img"; truncate -s "$sz" "$img"
      mkdir -p /tmp/bseed/d; head -c 40000 /dev/urandom > /tmp/bseed/d/a; printf 'hello' > /tmp/bseed/d/b
      mkfs.btrfs -q -f -r /tmp/bseed "$img" 2>/dev/null || { rm -f "$img"; mkfs.btrfs -q -f "$img" 2>/dev/null; }
    done;;
  parts) cp_gz "$TB"/gpt.img "$TB"/apfs.img "$TB"/fat.img;;
  *) echo "no seed rule for $FS" >&2;;
esac
ls -la "$OUT" | tail -n +2
