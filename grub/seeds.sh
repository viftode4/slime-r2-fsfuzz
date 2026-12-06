#!/bin/bash
# usage: seeds.sh FS OUTDIR  -> small populated image(s) in OUTDIR
fs=$1; out=$2; mkdir -p $out; img=$out/$fs.img; mnt=$(mktemp -d)
size=${SIZE:-4}
case $fs in
 ntfs) dd if=/dev/zero of=$img bs=1M count=$size 2>/dev/null; mkfs.ntfs -F -Q $img >/dev/null;;
 reiserfs) dd if=/dev/zero of=$img bs=1M count=40 2>/dev/null; mkfs.reiserfs -f -q $img >/dev/null;;
 hfsplus) dd if=/dev/zero of=$img bs=1M count=$size 2>/dev/null; mkfs.hfsplus $img >/dev/null;;
 xfs) dd if=/dev/zero of=$img bs=1M count=300 2>/dev/null; mkfs.xfs -q $img;;
 btrfs) dd if=/dev/zero of=$img bs=1M count=120 2>/dev/null; mkfs.btrfs -q $img >/dev/null;;
 f2fs) dd if=/dev/zero of=$img bs=1M count=64 2>/dev/null; mkfs.f2fs -q $img >/dev/null;;
 ext2) dd if=/dev/zero of=$img bs=1M count=$size 2>/dev/null; mkfs.ext2 -q $img;;
 ext4) dd if=/dev/zero of=$img bs=1M count=$size 2>/dev/null; mkfs.ext4 -q $img;;
 jfs) dd if=/dev/zero of=$img bs=1M count=16 2>/dev/null; mkfs.jfs -q $img >/dev/null;;
 nilfs2) dd if=/dev/zero of=$img bs=1M count=16 2>/dev/null; mkfs.nilfs2 -q $img >/dev/null;;
 exfat) dd if=/dev/zero of=$img bs=1M count=$size 2>/dev/null; mkfs.exfat $img >/dev/null;;
 fat) dd if=/dev/zero of=$img bs=1M count=$size 2>/dev/null; mkfs.vfat $img >/dev/null;;
 erofs) mkdir $mnt/s; mkdir $mnt/s/dir; echo hello > $mnt/s/hello.txt; seq 1 3000 > $mnt/s/dir/big.txt; for i in 1 2 3 4; do echo f$i > $mnt/s/dir/file_$i; done; mkfs.erofs $img $mnt/s >/dev/null 2>&1; exit 0;;
 squash4) mkdir $mnt/s; mkdir $mnt/s/dir; echo hello > $mnt/s/hello.txt; seq 1 3000 > $mnt/s/dir/big.txt; ln -s hello.txt $mnt/s/lnk; mksquashfs $mnt/s $img -quiet -noappend >/dev/null; exit 0;;
 iso9660) mkdir $mnt/s; mkdir $mnt/s/dir; echo hello > $mnt/s/hello.txt; seq 1 3000 > $mnt/s/dir/big.txt; genisoimage -R -J -o $img $mnt/s >/dev/null 2>&1; exit 0;;
esac
sudo mount -o loop $img $mnt 2>/dev/null || { echo mountfail; exit 1; }
sudo sh -c "echo hello > $mnt/hello.txt; mkdir $mnt/dir; seq 1 3000 > $mnt/dir/big.txt; ln -s hello.txt $mnt/lnk; for i in 1 2 3 4 5 6 7 8; do echo f\$i > $mnt/dir/file_with_longer_name_\$i; done"
sudo umount $mnt
