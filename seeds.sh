#!/bin/bash
# seeds.sh FS TBDIR OUT : copy matching test images, generate small ones with mkfs tools
fs=$1; tb=$2; out=$3
cp_m() { for f in "$@"; do [ -f "$f" ] && [ "$(stat -c%s "$f")" -le 6000000 ] && cp "$f" "$out/" ; done; }
case $fs in
ext2) cp_m $tb/ext2.img $tb/ext3.img $tb/ext4.img $tb/ext4_advanced.img; for d in $tb/ext*-*; do cp_m $d/*; done
      truncate -s 1M $out/g.img && mkfs.ext2 -q -b 1024 $out/g.img && echo ;;
ntfs) cp_m $tb/ntfs*.img $tb/ntfs-forensic/* ;;
hfs) cp_m $tb/hfs*.img $tb/hfs-forensic/* ;;
hfsplus) cp_m $tb/hfs*.img $tb/hfsplus-forensic/* ;;
iso9660) cp_m $tb/iso*.img $tb/*.iso; mkdir -p d && echo hi > d/a && genisoimage -quiet -R -J -o $out/g.iso d ;;
fat) cp_m $tb/fat.img $tb/fat/* $tb/fat_deleted/*; truncate -s 512K $out/g.img && mkfs.vfat $out/g.img > /dev/null ;;
apfs) cp_m $tb/apfs.img; [ -f $tb/apfs_evil.img.gz ] && gunzip -c $tb/apfs_evil.img.gz > $out/evil.img ;;
bfs) cp_m $tb/haiku.bfs $tb/bfs-*.img ;;
sfs) cp_m $tb/sfs-*.img ;;
ubifs) cp_m $tb/ubifs*.img ;;
udf) cp_m $tb/udf.img ;;
reiserfs) cp_m $tb/reiserfs*.img ;;
xfs) cp_m $tb/xfs*.img ;;
squashfs) mkdir -p d/s && echo hello > d/a && echo x > d/s/b && ln -sf a d/l && mksquashfs d $out/g.sq -quiet -noappend > /dev/null && mksquashfs d $out/g2.sq -quiet -noappend -comp xz > /dev/null || true ;;
minix) truncate -s 256K $out/g.img && mkfs.minix $out/g.img > /dev/null; truncate -s 256K $out/g3.img && mkfs.minix -3 $out/g3.img > /dev/null || true ;;
tar) mkdir -p d/s && echo hello > d/a && echo x > d/s/b && tar cf $out/g.tar d && tar --format=gnu -cf $out/g2.tar d && tar --format=pax -cf $out/g3.tar d ;;
zip) mkdir -p d/s && echo hello > d/a && echo x > d/s/b && zip -qr $out/g.zip d && zip -qr0 $out/g0.zip d ;;
btrfs) cp_m $tb/btrfs*.img $tb/btrfs*/*
      mkdir -p bd/s && echo hello > bd/a && head -c 20000 /dev/urandom > bd/big && echo x > bd/s/b && ln -sf a bd/l
      for o in "" "--csum xxhash"; do n=$(echo "$o" | tr -dc a-z); truncate -s 20M gb.img && mkfs.btrfs -q -M -f $o -r bd gb.img > /dev/null 2>&1 && head -c 4194304 gb.img > $out/gb$n.img; done ;;
ufs|ufs2) cp_m $tb/ufs*.img $tb/ufs*/* $tb/*.ufs ;;
jfs) cp_m $tb/jfs*.img $tb/jfs*/*; truncate -s 16M $out/g.img && mkfs.jfs -q $out/g.img > /dev/null 2>&1 || true ;;
cpio) mkdir -p d/s && echo hello > d/a && echo x > d/s/b && (cd d && find . | cpio -o -H newc > ../$out/g.cpio 2>/dev/null; find . | cpio -o -H odc > ../$out/g2.cpio 2>/dev/null; find . | cpio -o > ../$out/g3.cpio 2>/dev/null) ;;
fossil|sep64|omflib|fatmacho) cp_m $tb/$fs* $tb/$fs*/* ;;
esac
# keep everything generic too: tiny random-ish seed so the corpus is never empty
head -c 4096 /dev/zero > $out/zero
ls $out | wc -l
